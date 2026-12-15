#!/usr/bin/env python3
"""End-to-end release gates for atomicrypt in the Kinoite lab VM.

Drives the VM created by test/vm/lab.sh:
  * boot prompts (LUKS passphrase / TPM2 PIN) are answered on the serial
    console (TCP 127.0.0.1:$ATOMICRYPT_LAB_SERIAL_PORT),
  * atomicrypt runs over SSH in a real PTY (pexpect) in --accessible mode,
  * every change is followed by a real reboot that must unlock with the new
    secret.

Run from the repo root inside a toolbox/distrobox that shares the host
network: python3 -I test/e2e/e2e.py --binary ./atomicrypt
Requires python3-pexpect. Never touches host disks: everything happens in
the VM.
"""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time

import pexpect

LAB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vm", "lab.sh")
STATE = os.path.join(os.environ.get("XDG_DATA_HOME", os.path.expanduser("~/.local/share")), "atomicrypt-lab")
KEY = os.path.join(STATE, "id_lab")
SSH_PORT = os.environ.get("ATOMICRYPT_LAB_SSH_PORT", "2222")
SERIAL_PORT = int(os.environ.get("ATOMICRYPT_LAB_SERIAL_PORT", "4555"))
SSH = ["ssh", "-i", KEY, "-p", SSH_PORT, "-o", "StrictHostKeyChecking=no",
       "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
       "-o", "ConnectTimeout=5", "root@127.0.0.1"]

RESULTS = []


def log(msg):
    print(f"[e2e {time.strftime('%H:%M:%S')}] {msg}", flush=True)


def lab(*args, check=True):
    return subprocess.run(["host-spawn", "bash", LAB, *args], check=check,
                          capture_output=True, text=True)


def ssh(cmd, check=True, timeout=120):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"ssh {cmd!r} failed ({r.returncode}): {r.stderr.strip()}")
    return r


# --------------------------------------------------------------- serial console

BOOT_PROMPT = re.compile(rb"(?i)please enter ([^\r\n]*?)(passphrase|pin)[^\r\n]*:")


def answer_boot(secret, expect_kind, timeout=600):
    """Wait for the boot-time unlock prompt on the serial console, check it
    asks for expect_kind ("passphrase" or "pin"), and type secret."""
    deadline = time.time() + timeout
    buf = b""
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", SERIAL_PORT), timeout=5)
            break
        except OSError:
            time.sleep(1)
    else:
        raise RuntimeError("serial console not reachable")
    s.settimeout(5)
    try:
        while time.time() < deadline:
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                continue
            if not chunk:
                raise RuntimeError("serial console closed")
            buf = (buf + chunk)[-8192:]
            m = BOOT_PROMPT.search(buf)
            if m:
                kind = m.group(2).decode().lower()
                log(f"boot prompt: {m.group(0).decode(errors='replace').strip()!r}")
                if kind != expect_kind:
                    raise RuntimeError(f"boot asked for {kind}, expected {expect_kind}")
                time.sleep(1.0)
                # Type slowly: the serial line drops characters sent in a burst
                # while the password agent switches the terminal to raw mode.
                for ch in secret.encode():
                    s.sendall(bytes([ch]))
                    time.sleep(0.08)
                s.sendall(b"\r")
                return
    finally:
        s.close()
    raise RuntimeError("no boot unlock prompt seen")


def wait_ssh(timeout=600):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if ssh("true", check=False, timeout=15).returncode == 0:
                return
        except subprocess.TimeoutExpired:
            pass
        time.sleep(3)
    raise RuntimeError("VM did not come up on SSH")


def boot(secret, kind):
    lab("start")
    answer_boot(secret, kind)
    wait_ssh()
    log("VM booted and reachable")


def reboot(secret, kind):
    ssh("systemctl reboot", check=False)
    time.sleep(5)
    answer_boot(secret, kind)
    wait_ssh()
    log(f"rebooted, unlocked with {kind}")


# --------------------------------------------------------------- atomicrypt driver

def type_with_echo(child, text, tries=4):
    """Type text into a systemd password prompt and press Enter only once the
    bullets show it was received; retype if the agent flushed the input."""
    for attempt in range(tries):
        child.send(text)
        try:
            child.expect("\u2022" * len(text), timeout=4)
            log("secret echoed; pressing Enter")
            child.send("\r")
            return
        except pexpect.TIMEOUT:
            log(f"no echo for typed secret (attempt {attempt + 1}), retyping")
            child.send("\x15")  # Ctrl-U: clear anything partially received
            time.sleep(1.0)
    raise RuntimeError("password prompt never echoed the typed secret")


OPTIONAL = "optional"
ECHOES = "echoes"  # systemd prompts echo one bullet per typed character


def run_atomicrypt(args, steps, timeout=300):
    """Run atomicrypt over SSH in a PTY and answer prompts STRICTLY IN ORDER.
    steps: list of (regex, reply[, OPTIONAL][, ECHOES]). reply is a string,
    None (only wait for the pattern) or a callable(match) returning either.
    OPTIONAL: the prompt may not appear. ECHOES: see type_with_echo.
    Returns (exit code, transcript)."""
    child = pexpect.spawn(SSH[0], SSH[1:] + ["-tt", "atomicrypt --accessible " + args],
                          encoding="utf-8", timeout=timeout, codec_errors="replace")
    if os.environ.get("E2E_RAWLOG"):
        # raw terminal bytes for post-mortem debugging (throwaway VM secrets only)
        child.logfile_read = open(os.environ["E2E_RAWLOG"], "a", encoding="utf-8")
        child.logfile_read.write(f"\n===== {time.strftime('%H:%M:%S')} atomicrypt {args}\n")
    out = []
    try:
        i = 0
        while i < len(steps):
            step = steps[i]
            optional = OPTIONAL in step[2:]
            pat, reply = step[0], step[1]
            if optional and i + 1 < len(steps):
                # e.g. systemd-cryptenroll reuses a passphrase cached in the
                # kernel keyring for ~150 s and then does not prompt at all
                k = child.expect([pat, steps[i + 1][0]])
                if k == 1:
                    log(f"optional prompt {pat!r} did not appear (cached?)")
                    i += 1
                    step = steps[i]
                    pat, reply = step[0], step[1]
            else:
                child.expect(pat)
            out.append(child.before + child.after)
            if callable(reply):
                reply = reply(child.match)
            if reply is not None:
                # Prompt programs flush pending input when they switch the
                # terminal to no-echo mode (TCSAFLUSH): wait before typing.
                time.sleep(1.0)
                if ECHOES in step[2:]:
                    type_with_echo(child, reply)
                else:
                    child.sendline(reply)
            i += 1
        child.expect(pexpect.EOF)
        out.append(child.before)
    except (pexpect.TIMEOUT, pexpect.EOF) as e:
        out.append(child.before or "")
        raise RuntimeError(f"waiting for {pat!r}: {type(e).__name__}\n" + "".join(out)[-2500:])
    finally:
        child.close()
    return child.exitstatus, "".join(out)


# cryptsetup / systemd-cryptenroll prompts (start of line)
P_ENTER_PASS = r"(?im)^\s*enter [^\n]*passphrase[^\n]*: "
P_VERIFY_PASS = r"(?im)^\s*verify passphrase[^\n]*: "
P_CURRENT = r"(?im)please enter current passphrase[^\n]*\(press TAB for no echo\)"
P_PIN = r"(?im)please enter (?:the )?(?:new )?TPM2? PIN[^\n]*\(press TAB for no echo\)"
P_TOKEN_PIN = r"(?im)enter token \d+ PIN: "
P_WORDS = r"(?m)^((?:[bcdefghjknprstuvx]+ ){8}[bcdefghjknprstuvx]+)\r?$"
P_TYPE_BACK = r"Type it back \(try \d of \d\): "
P_MODHEX = r"([cbdefghijklnrtuv]{8}(?:-[cbdefghijklnrtuv]{8}){7})"


def gate(name):
    def deco(fn):
        def run(*a, **kw):
            log(f"=== GATE {name}")
            try:
                result = fn(*a, **kw)
                RESULTS.append((name, "PASS", ""))
                log(f"=== PASS {name}")
                return result
            except Exception as e:  # report and stop: later gates depend on state
                RESULTS.append((name, "FAIL", str(e)))
                log(f"=== FAIL {name}: {e}")
                raise
        return run
    return deco


CONFIRM = (r"Type yes to apply this plan[^\n]*: ", "yes")
REVIEWED = (r"Type yes to confirm you reviewed[^\n]*: ", "yes")


def status_json():
    r = ssh("atomicrypt status --json")
    return json.loads(r.stdout)


def slot_kinds(st):
    vols = st["volumes"]
    assert len(vols) == 1, f"expected one volume, got {len(vols)}"
    return sorted(s["kind"] for s in vols[0]["slots"])


# --------------------------------------------------------------- gates

@gate("status: root volume, TPM, Secure Boot")
def g_status():
    st = status_json()
    log(json.dumps(st.get("facts", {}), indent=None)[:400])
    assert slot_kinds(st) == ["password"], slot_kinds(st)


@gate("passphrase change (typed) + reboot unlock")
def g_pass_typed(old, new):
    code, out = run_atomicrypt("passphrase change", [
        CONFIRM,
        (P_ENTER_PASS, old),        # luksAddKey: current passphrase
        (P_ENTER_PASS, new),        # new passphrase
        (P_VERIFY_PASS, new),       # new passphrase again
        (P_ENTER_PASS, new),        # verify step: type the new one
    ])
    assert code == 0, f"exit {code}\n{out[-2000:]}"
    reboot(new, "passphrase")


@gate("passphrase change --generate (words) + reboot unlock")
def g_pass_generated(old):
    holder = {}

    code, out = run_atomicrypt("passphrase change --generate", [
        CONFIRM,
        (P_WORDS, lambda m: (holder.__setitem__("secret", m.group(1)), log(f"lab secret (throwaway VM): {m.group(1)!r}"))[0]),
        (P_TYPE_BACK, lambda m: holder["secret"]),
        (P_ENTER_PASS, old),                              # luksAddKey: current
        (P_ENTER_PASS, lambda m: holder["secret"]),       # verify step
    ])
    assert code == 0, f"exit {code}\n{out[-2000:]}"
    reboot(holder["secret"], "passphrase")
    return holder["secret"]


@gate("recovery add (key shown by systemd, typed back)")
def g_recovery(current):
    holder = {}

    def grab(match):
        holder["key"] = match.group(1)
        log(f"lab recovery key (throwaway VM): {holder['key']}")
        return None

    code, out = run_atomicrypt("recovery add", [
        CONFIRM,
        (P_CURRENT, current, OPTIONAL, ECHOES),
        (P_MODHEX, grab),
        (P_ENTER_PASS, lambda m: holder["key"]),
    ])
    assert code == 0, f"exit {code}\n{out[-2000:]}"
    assert "recovery" in slot_kinds(status_json())


@gate("tpm enroll (PIN) + reboot unlock with PIN")
def g_tpm_enroll(current, pin):
    code, out = run_atomicrypt("tpm enroll", [
        CONFIRM,
        (P_CURRENT, current, OPTIONAL, ECHOES),
        (P_PIN, pin, ECHOES),
        (P_PIN, pin, ECHOES),
        (P_TOKEN_PIN, pin),
    ])
    assert code == 0, f"exit {code}\n{out[-2000:]}"
    reboot(pin, "pin")


@gate("tpm change-pin + reboot unlock with new PIN")
def g_tpm_change_pin(current, pin):
    code, out = run_atomicrypt("tpm change-pin", [
        CONFIRM,
        (P_CURRENT, current, OPTIONAL, ECHOES),
        (P_PIN, pin, ECHOES),
        (P_PIN, pin, ECHOES),
        (P_TOKEN_PIN, pin),
    ])
    assert code == 0, f"exit {code}\n{out[-2000:]}"
    kinds = slot_kinds(status_json())
    assert kinds.count("tpm2") == 1, kinds
    reboot(pin, "pin")


@gate("power loss during passphrase change -> resume")
def g_power_loss(current, pin):
    child = pexpect.spawn(SSH[0], SSH[1:] + ["-tt", "atomicrypt --accessible passphrase change"],
                          encoding="utf-8", timeout=120)
    child.expect(CONFIRM[0]); child.sendline("yes")
    child.expect(P_ENTER_PASS); time.sleep(1); child.sendline(current)
    child.expect(P_ENTER_PASS); time.sleep(1); child.sendline("powerloss-test-9876")
    child.expect(P_VERIFY_PASS); time.sleep(1); child.sendline("powerloss-test-9876")
    child.expect(P_ENTER_PASS)   # verify step: new slot exists, old not yet removed
    log("hard power-off at the verify prompt")
    lab("kill")
    child.close(force=True)
    time.sleep(3)
    boot(pin, "pin")
    st = status_json()
    assert any("intent" in json.dumps(f).lower() or "resume" in json.dumps(f).lower()
               for f in st.get("findings", [])), "no intent finding after power loss"
    r = ssh("atomicrypt passphrase change --dry-run", check=False)
    assert r.returncode == 2, f"mutation not refused while intent pending (exit {r.returncode})"
    code, out = run_atomicrypt("resume --clear", [REVIEWED])
    assert code == 0, f"resume --clear exit {code}\n{out[-1500:]}"


# --------------------------------------------------------------- data disk gates (v0.2)

VM_NAME = os.environ.get("ATOMICRYPT_LAB_NAME", "atomicrypt-lab")
DATA_DEV = "/dev/vdb"  # the lab's 2G second disk (test/vm/lab.sh create)
DATA_PASS = "Datapass-Lab-1357"
VIRSH = ["host-spawn", "virsh", "--connect", "qemu:///session"]


def data_uuid():
    return ssh(f"cryptsetup luksUUID {DATA_DEV}").stdout.strip()


def format_data_disk():
    """Lab setup only (the throwaway VM's empty second disk): a LUKS2 data
    disk with one passphrase, as a desktop partition manager would leave it."""
    # printf, not a here-string: the key must not end with a newline
    ssh(f"printf %s {DATA_PASS!r} | cryptsetup -q luksFormat --type luks2 --pbkdf pbkdf2 "
        f"--pbkdf-force-iterations 1000 {DATA_DEV} -")
    log(f"data disk formatted, UUID {data_uuid()}")


def sha(path):
    return ssh(f"sha256sum {path} 2>/dev/null || echo none").stdout.split()[0]


def mapper_active(name):
    # SSH can be up before a data disk unlocks: trying a key file against each
    # Argon2id keyslot takes ~3 s in the lab VM. Wait for boot to finish
    # (the lab reports "degraded", hence check=False).
    ssh("systemctl is-system-running --wait", check=False, timeout=300)
    return ssh(f"test -b /dev/mapper/{name}", check=False).returncode == 0


@gate("datadisk auto-unlock, no crypttab line (case A) + reboot unlock")
def g_datadisk_a(root_secret):
    uuid = data_uuid()
    name = f"luks-{uuid}"
    code, out = run_atomicrypt("datadisk auto-unlock", [
        CONFIRM,
        (P_ENTER_PASS, DATA_PASS),  # luksAddKey: an existing data-disk passphrase
    ])
    assert code == 0, f"exit {code}\n{out[-2000:]}"
    tab = ssh("cat /etc/crypttab").stdout
    assert re.search(rf"(?m)^{re.escape(name)}\s+UUID={uuid}\s+none\s+nofail,headless=true\s*$", tab), tab
    mode = ssh(f"stat -c %a /etc/cryptsetup-keys.d/{name}.key").stdout.strip()
    assert mode == "400", f"keyfile mode {mode}"
    reboot(root_secret, "passphrase")
    assert mapper_active(name), "data disk not unlocked at boot"
    return name, out


def undo_from_output(out, name):
    """Run the undo commands atomicrypt printed (proves they are correct)."""
    kill = re.search(r"cryptsetup luksKillSlot \S+ \d+", out)
    assert kill, "no luksKillSlot undo command printed"
    backup = re.search(r"/etc/crypttab\.atomicrypt-\S+", out)
    assert backup, "no crypttab backup path printed"
    ssh(f"cryptsetup close {name}")
    ssh(kill.group(0) + " -q")
    ssh(f"rm /etc/cryptsetup-keys.d/{name}.key")
    ssh(f"cp {backup.group(0)} /etc/crypttab")
    log("case A undone with the printed commands")


@gate("datadisk auto-unlock, existing 'none' crypttab line (case B) + reboot unlock")
def g_datadisk_b(root_secret):
    uuid = data_uuid()
    ssh(f"echo 'data UUID={uuid} none discard,nofail' >> /etc/crypttab")
    before = sha("/etc/crypttab")
    code, out = run_atomicrypt("datadisk auto-unlock", [
        CONFIRM,
        (P_ENTER_PASS, DATA_PASS),
    ])
    assert code == 0, f"exit {code}\n{out[-2000:]}"
    assert sha("/etc/crypttab") == before, "crypttab changed in case B"
    assert ssh("stat -c %a /etc/cryptsetup-keys.d/data.key").stdout.strip() == "400"
    reboot(root_secret, "passphrase")
    assert mapper_active("data"), "data disk not unlocked at boot"


@gate("boot with the data disk detached completes (nofail)")
def g_datadisk_missing(root_secret):
    ssh("systemctl poweroff", check=False)
    for _ in range(60):
        r = subprocess.run(VIRSH + ["domstate", VM_NAME], capture_output=True, text=True)
        if "shut off" in r.stdout:
            break
        time.sleep(2)
    subprocess.run(VIRSH + ["detach-disk", VM_NAME, "vdb", "--config"], check=True,
                   capture_output=True, text=True)
    try:
        boot(root_secret, "passphrase")
        t0 = time.time()
        # sshd is up before the boot finishes: wait for the boot to settle
        # (a missing nofail device would block it or end in emergency mode).
        r = ssh("timeout 300 systemctl is-system-running --wait", check=False, timeout=320)
        state = r.stdout.strip()
        log(f"system state {state!r} {time.time() - t0:.0f}s after SSH")
        assert state in ("running", "degraded"), f"system state {state!r}"
        if state == "degraded":
            log("failed units: " + ssh("systemctl --failed --no-legend", check=False).stdout.strip())
        target = ssh("systemctl get-default").stdout.strip()
        r = ssh(f"systemctl is-active {target}", check=False)
        assert r.stdout.strip() == "active", f"default target {target} is {r.stdout.strip()}"
        assert ssh("systemctl is-active emergency.target", check=False).stdout.strip() != "active"
    finally:
        ssh("systemctl poweroff", check=False)
        for _ in range(60):
            r = subprocess.run(VIRSH + ["domstate", VM_NAME], capture_output=True, text=True)
            if "shut off" in r.stdout:
                break
            time.sleep(2)
        img = os.path.expanduser(f"~/.local/share/libvirt/images/{VM_NAME}-1.qcow2")
        subprocess.run(VIRSH + ["attach-disk", VM_NAME, img, "vdb", "--driver", "qemu",
                                "--subdriver", "qcow2", "--targetbus", "virtio", "--config"],
                       check=True, capture_output=True, text=True)
        log("data disk re-attached (config)")


# --------------------------------------------------------------- datadisk create gates (v0.3)

@gate("datadisk create refuses the system disk and a disk with a signature")
def g_create_refusals():
    for dev in ("/dev/vda", "/dev/vda3"):
        r = ssh(f"atomicrypt datadisk create {dev}", check=False)
        assert r.returncode == 2, f"{dev}: exit {r.returncode}\n{r.stdout[-800:]}{r.stderr[-800:]}"
    ssh(f"mkfs.btrfs -f -q {DATA_DEV}")  # lab setup: a file system signature
    r = ssh(f"atomicrypt datadisk create {DATA_DEV}", check=False)
    assert r.returncode == 2, f"signature not refused: exit {r.returncode}"
    assert "not blank" in r.stdout + r.stderr, r.stdout[-800:]
    ssh(f"wipefs -a -q {DATA_DEV}")  # lab setup: blank again
    log("refusals as expected; data disk wiped for the next gate")


@gate("datadisk create on a blank disk (typed passphrase, size confirmation)")
def g_create():
    size = ssh(f"lsblk -bdno SIZE {DATA_DEV}").stdout.strip()
    code, out = run_atomicrypt(f"datadisk create {DATA_DEV}", [
        CONFIRM,
        (r"type its size in bytes[^\n]*: ", size),
        (P_ENTER_PASS, DATA_PASS),   # luksFormat: new passphrase
        (P_VERIFY_PASS, DATA_PASS),  # and again
        (P_ENTER_PASS, DATA_PASS),   # verify step
    ])
    assert code == 0, f"exit {code}\n{out[-2000:]}"
    slots = ssh(f"cryptsetup luksDump --dump-json-metadata {DATA_DEV}").stdout
    keyslots = json.loads(slots)["keyslots"]
    assert list(keyslots) == ["0"], f"keyslots {list(keyslots)}"
    log(f"created LUKS2 on {DATA_DEV}, UUID {data_uuid()}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--initial", default=os.environ.get("ATOMICRYPT_LAB_PASSPHRASE", "labpass-old"))
    ap.add_argument("--gates", choices=["v01", "datadisk", "datadisk-missing", "create"], default="v01")
    args = ap.parse_args()

    boot(args.initial, "passphrase")
    subprocess.run(["scp", "-i", KEY, "-P", SSH_PORT, "-o", "StrictHostKeyChecking=no",
                    "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                    args.binary, "root@127.0.0.1:/usr/local/bin/atomicrypt"], check=True)
    ssh("chmod 0755 /usr/local/bin/atomicrypt && atomicrypt version")

    try:
        if args.gates == "datadisk-missing":  # rerun the last gate on the current VM state
            g_datadisk_missing(args.initial)
            return 0 if all(r == "PASS" for _, r, _ in RESULTS) else 1
        if args.gates == "create":  # create, then auto-unlock it and reboot
            g_create_refusals()
            g_create()
            g_datadisk_a(args.initial)
            return 0 if all(r == "PASS" for _, r, _ in RESULTS) else 1
        if args.gates == "datadisk":
            format_data_disk()
            name, out = g_datadisk_a(args.initial)
            undo_from_output(out, name)
            g_datadisk_b(args.initial)
            g_datadisk_missing(args.initial)
            return 0 if all(r == "PASS" for _, r, _ in RESULTS) else 1
        g_status()
        typed = "Labpass-Typed-2468"
        g_pass_typed(args.initial, typed)
        words = g_pass_generated(typed)
        g_recovery(words)
        g_tpm_enroll(words, "135790")
        g_tpm_change_pin(words, "246801")
        g_power_loss(words, "246801")
    finally:
        print("\nRESULTS")
        for name, res, why in RESULTS:
            print(f"  {res:4}  {name}" + (f"  -- {why[:200]}" if why else ""))
    return 0 if all(r == "PASS" for _, r, _ in RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
