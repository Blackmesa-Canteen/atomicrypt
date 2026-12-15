# atomicrypt — Design

Status: draft v0.2 (2026-12-13), revised after adversarial review ·
Prototype: [`../prototype/*.sh`](../prototype/)

atomicrypt manages LUKS2 unlock methods on systemd-based Linux, Fedora Atomic
first: passphrase rotation, TPM2+PIN, recovery keys and keyfile
auto-unlock for data disks. Every change is atomic in the user-visible sense:
it completes and is verified, or the volume is left as it was.

It never implements cryptography. Keyslot operations are delegated to
`cryptsetup` and `systemd-cryptenroll`; atomicrypt plans, orders, verifies,
records and explains them.

---

## 1. Goals and non-goals

### Goals
1. **No lockouts.** No supported operation may leave a volume without a
   human-usable unlock method that was proven in the same run (§3, I4).
2. **Read-only first.** `atomicrypt status` explains volumes, keyslots, TPM,
   boot integration and findings before anything changes.
3. **Easy and friendly.** Guided prompts that always say which secret is
   wanted; scriptable subcommands; accessible line mode.
4. **Generic core, Atomic-first support.** Requires LUKS2, systemd ≥ 253,
   systemd-cryptsetup in the initramfs. Supported and tested: Fedora Atomic
   (Silverblue, Kinoite, Aurora, Bluefin, Bazzite) and Fedora Workstation.
5. **Verifiable releases.** Reproducible, signed, with build provenance.

### Non-goals
- Destroying or converting encryption (`reencrypt`, header restore, wiping),
  and formatting anything that is not provably blank. The only creation path
  is `datadisk create` on a blank, non-system disk (§5.6).
- FIDO2 / PKCS#11 enrollment (detected and preserved only).
- systemd-pcrlock, signed PCR policies, UKIs (detected; refused).
- Fleet management / key escrow (cf. luksmith for Ubuntu fleets).
- LUKS1; initramfs without systemd (Ubuntu initramfs-tools cannot TPM2-unlock
  root, LP #1980018).

## 2. Scope by release

| Release | Commands | Interface |
|---|---|---|
| **v0.1** | `status [--json]`, `passphrase change [--generate]`, `recovery add`, `tpm enroll`, `tpm change-pin`, `resume [--clear]` | CLI with guided huh prompts; accessible line mode |
| v0.2 | `datadisk auto-unlock` (§5.5); full-screen dashboard (§6.1) | CLI + TUI |
| v0.3 | `datadisk create DEVICE`: LUKS2 on a provably blank, non-system disk (§5.6) | CLI |
| later | translations (zh-CN first), COPR / Fedora package, Universal Blue `ujust` recipe | — |

Single-maintainer rule: a release ships only when its release-gate tests (§8.2)
pass. Everything not in the row is deferred, not half-built.

Global flags: `--device DEV` (default: the only LUKS2 device, else required),
`--dry-run` (print plan, exit 0), `--yes` (skip plan confirmation only),
`--accessible`.

## 3. Safety model

Enforced by the planner (§7.3) on simulated state, and re-checked by the
executor on real state after every step.

**I1 — No home-made crypto.** Keyslots change only through `cryptsetup` /
`systemd-cryptenroll`. Generated secrets use `crypto/rand`.

**I2 — Read-only by default.** Mutations show a Plan (steps, exact commands,
before/after slot table) and need confirmation. `--yes` never skips secret
prompts or safety checks.

**I3 — Add, verify, remove.** A replacement is: create the new method → prove
it with the secret the user will really use → only then remove the old one.

**I4 — Proven human floor.** Before any step that removes or replaces an
unlock method, at least one *human* method (passphrase or recovery key) must
have been **proven by typing in this run** (`--test-passphrase --key-slot N`),
and it must survive the operation. "It existed before" does not count; a
forgotten passphrase is the most common lockout. TPM2, FIDO2 and keyfiles
never satisfy the floor and are never used to authorize enrollments
(`--unlock-tpm2-device` etc. are not used). There is no escape hatch: no flag,
no header backup, overrides the floor.

**I5 — Boot-reality checks.** A secret proven at the desktop is only useful if
it can be typed at boot, and a TPM policy proven at runtime is only useful if
it unseals at next boot:
- *Keymap*: the boot keymap is determined per bootable deployment: kernel
  cmdline `rd.vconsole.keymap=` / `vconsole.keymap=`, else the initramfs's
  `etc/vconsole.conf`, else `us` (no vconsole.conf in the initramfs means the
  kernel default). The host's `/etc/vconsole.conf` is NOT what the initramfs
  uses on Fedora Atomic. Typed passphrase + mismatch → warn. Generated
  passphrase → refuse when a boot keymap is unknown or outside the
  QWERTY/QWERTZ/AZERTY families the alphabet is stable across, unless the user
  confirms they tested typing at the boot prompt. Non-ASCII in a typed
  passphrase → warn.
- *PCRs*: allowlist {0, 1, 2, 3, 5, 7, 14}. PCRs that change per deployment or
  per boot on Fedora (4, 8, 9, 11, 12, 13, 15, …) are refused unless
  `--expert`. PCR 7 is refused while Secure Boot is off.

**I6 — Scope fence.** Each step declares the slots, tokens and files it may
touch. After the step, the real state must equal the step's *expected
post-state* exactly; anything else (including changes made by another tool in
between) aborts the run.

**I7 — Durable intent, fail safe.** Before every mutation an intent record is
written and fsynced to `/var/lib/atomicrypt/pending.json` (operation, device
UUID, step, slots involved, rollback/finish command; never secrets). On
failure before the removal step → automatic rollback. On failure after →
stop, keep the record. `status` and `atomicrypt resume` detect a leftover
record after a crash or power loss and show the state with the commands to
finish or revert; `resume --clear` removes the record after confirmation.
atomicrypt never runs the finish or revert itself.

**I8 — Secret hygiene (best effort, stated honestly).**
- Typed secrets (current passphrase, PIN, the new passphrase in verification)
  go directly to `cryptsetup` / `systemd-cryptenroll` on the TTY; atomicrypt
  never reads them.
- Recovery keys are printed by `systemd-cryptenroll` directly to the TTY and
  never pass through atomicrypt (§5.3).
- The only secret atomicrypt holds is a generated passphrase / keyfile: kept in
  `[]byte`, never in a `string`, passed on fd 3 via a pipe, cleared after use.
  Display uses a dedicated alternate screen that is cleared on exit; in line
  mode the user is told to clear scrollback, and screen-reader users are
  warned that the secret will be spoken. When the user types it back, rich
  mode masks the input with `*` and Tab shows or hides it; line mode reads
  without echo.
- Never in argv, environment, files (except the data-disk keyfile itself),
  logs or the intent record.
- Process: `mlockall(MCL_CURRENT|MCL_FUTURE|MCL_ONFAULT)` (a failure only warns), `PR_SET_DUMPABLE=0`,
  `RLIMIT_CORE=0`, `umask 077`. Go's runtime may still copy memory; the
  threat model says so.

**I9 — TPM lockout budget.** Every TPM PIN check uses `--tries=1`; at most two
PIN attempts per run. Before PIN steps, read `TPM2_PT_LOCKOUT_COUNTER` and
`TPM2_PT_MAX_AUTH_FAIL` (via `tpm2_getcap` when present) and refuse when fewer
than 3 attempts remain or the TPM is locked out.

**I10 — Transactional config edits (v0.2).** Only `/etc/crypttab` is edited,
and only by appending (§5.5): re-read and compare with the plan → timestamped
backup → temp + fsync + rename + fsync dir → `restorecon`. New data-disk
lines always have `nofail`. `/etc/fstab` is never edited.

**I11 — Environment.** Refuse inside containers (toolbox, distrobox, podman)
with a `host-spawn` hint. Require root. Run tools by absolute path; environment
reduced to `PATH=/usr/sbin:/usr/bin`, `LC_ALL=C.UTF-8`, `TERM`; all `SYSTEMD_*` and
`CRYPTSETUP_*` variables removed. Warn if the atomicrypt binary or any parent
directory is writable by a non-root user. A global `flock` on
`/run/atomicrypt.lock` serialises atomicrypt runs; I6 catches other tools.

## 4. Domain model

A keyslot has a **set of properties**, not a single kind:

| Property | Meaning | Source |
|---|---|---|
| `token:<type>` | bound to a LUKS2 token (systemd-tpm2, systemd-recovery, systemd-fido2, systemd-pkcs11, other) | JSON metadata |
| `human` | unlocked by something a person types (passphrase, recovery key) | no token, or recovery token |
| `file-backed` | its secret is stored in a file referenced by crypttab (e.g. GNOME Disks `/etc/luks-keys/`, our keyfiles) | `--test-passphrase --key-file` (read-only) |
| `proven` | typed successfully in this run | runtime |

A GNOME Disks slot is `human + file-backed`: it is the user's passphrase *and*
it is on disk in plaintext. The planner reasons over properties, so such a slot
is never mistaken for a disposable keyfile.

TPM2 token details parsed: `tpm2-pin`; PIN format `argon2id` (all three
`tpm2_argon2id_*` fields + `tpm2_salt`; unlockable by systemd ≥ 262 only) or
`pbkdf2` (`tpm2_salt` only; ≥ 253); `tpm2-pcrs`, `tpm2-pcr-bank`;
`tpm2_pcrlock`, `tpm2_pubkey_pcrs` (unsupported → refuse to modify).

## 5. Features

### 5.1 `status` (v0.1)
Read-only. Per volume: slot table with properties; TPM2 details; root-volume
detection; per-deployment boot facts (booted, staged, rollback, pinned
ostree deployments: initramfs systemd version, TPM2 token plugin and tss2 libs
present, keymap); crypttab/fstab entries; intent record if any; findings.
System: systemd/cryptsetup versions, TPM present (`systemd-analyze has-tpm2`),
Secure Boot state, DA lockout counter (best effort), last boot's unlock method
from the journal (best effort). `--json` with a versioned schema.

Findings, each with a suggested command: no recovery key · single human method
· TPM2 without PIN · PCR 7 bound with Secure Boot off · PCRs outside allowlist
· boot keymap differs from desktop · plaintext passphrase in `/etc/luks-keys` ·
keyfile permissions/SELinux label wrong · data-disk fstab without `nofail` ·
mapper in fstab without crypttab · keyfile included in an initramfs ·
initramfs (any deployment) lacks TPM2 support · Argon2id token while a
rollback deployment has systemd < 262 · DA lockout counter > 0 · last boot
fell back to passphrase although TPM2 is enrolled (PCR drift).

### 5.2 `passphrase change [--generate] [--slot N]` (v0.1)
1. Select the human passphrase slot (must be unambiguous).
2. `luksAddKey` with the old passphrase typed into cryptsetup → new slot
   (typed twice, or generated via fd 3). Typing the old passphrase here proves
   it (I4).
3. Verify the new slot by typing (`--tries=1`, up to 3 attempts; on failure
   roll back the new slot).
4. `luksKillSlot -q` the old slot (no passphrase prompt — the floor was
   proven in step 3, so the user is not asked for "any remaining passphrase").
5. Post-check against expected state.

**Generated passphrase**, two formats (maintainer decision 2026-12-13); both
use only the layout-stable letters below:
- `--generate` (default, *words*): 9 words drawn uniformly from the 408 words
  of the EFF Large Wordlist that consist only of those letters, separated by
  single spaces (space is layout-stable and part of the secret), e.g.
  `shrug fence street keg truce subdued rupture seventh greeter` ≈ 78 bits —
  ample behind LUKS2 Argon2id; easier to transcribe and type than letters.
  Not BIP39: its list uses layout-unstable letters, and wallet-shaped phrases
  attract seed-phrase-scanning malware.
- `--generate=letters`: 28
lowercase letters from the layout-stable alphabet `bcdefghjknprstuvx` (17
letters: excludes look-alikes and every key that moves between QWERTY, QWERTZ
and AZERTY — a q w y z m — and digits, which need Shift on AZERTY) ≈ 114 bits.
It is *displayed* in 7 groups of 4 separated by spaces
(`kfth rxvb pdne sgcu jtkx bhvr nfpd`) but the secret is the letters only: no
separator is typed, because '-' moves between layouts (review finding). Lowercase
avoids Shift and Caps Lock at the boot prompt. Non-QWERTY-family layouts
(Dvorak, Colemak) are handled by the keymap check (I5), not the alphabet.

### 5.3 `recovery add` (v0.1)
1. Prove a human method (typed).
2. `systemd-cryptenroll --recovery-key` prints the key straight to the TTY
   (with QR code); atomicrypt does not capture it.
3. The user records it, then types the **full** key into
   `cryptsetup open --test-passphrase --key-slot NEW` — proving it was recorded
   correctly and is typeable. Failure → wipe the new slot.
4. With `--replace`: wipe the old recovery slot only after step 3.

### 5.4 `tpm enroll` / `tpm change-pin` (v0.1)
1. Preconditions: TPM present; root-volume initramfs (booted *and* staged
   deployments) contains TPM2 support, else refuse with the platform fix; PCRs
   pass I5; lockout budget I9.
2. `systemd-cryptenroll` (exact argv §7.5) — prompts for the current
   passphrase or recovery key (proves the floor) and the new PIN twice.
3. Identify the new slot as the keyslot of the single new systemd-tpm2 token,
   and require exactly one new keyslot.
4. Verify: `cryptsetup open --test-passphrase --tries=1 --token-only
   --token-id T` (new PIN; at most 2 attempts). Failure → wipe the new slot.
5. Wipe old TPM2 slots (`systemd-cryptenroll --wipe-slot=…`; removes their
   tokens).

Defaults: PCRs = existing enrollment's; first enrollment: platform profile
(`fedora-atomic` with Universal Blue: `0+7+14`, matching `ujust toggle-tpm2`;
generic: `7`). PIN format: `yes` (Argon2id) only if every bootable deployment's
initramfs has systemd ≥ 262, else `direct`. Argon2id memory is capped
(`--tpm2-argon2id-memory`, value fixed in M1) so initramfs unlock stays fast.
`change-pin` = enroll with identical PCRs.

**systemd 262 replaces an identical-policy slot itself** (found in the VM lab,
`cryptenroll-tpm2.c`): when an existing TPM2+PIN token has the same PCR policy
hash (same PCR selection *and current PCR values*), systemd verifies the new
sealed object by unsealing it with the new PIN, adds the new slot, then wipes
that one old slot in the same invocation. Whether this happens is only known
at run time (PCR drift prevents it). So the enroll step declares
`Expect.MayRemove` (old TPM2+PIN slots with the same PCR set, at most one may
vanish); if one does, the step becomes the point of no return (the old slot
cannot be restored; the passphrase/recovery floor is unaffected), and the
later wipe step only removes the old slots that are still present
(`ExceptRemovedBy`), or is skipped.

Argon2id memory: `--tpm2-argon2id-memory=1G` when the PIN mode is `yes`,
systemd ≥ 262 and RAM ≥ 4 GiB (systemd's default is up to 50% of RAM, paid on
every boot in the initramfs); below 4 GiB systemd's own choice is kept (the
3.7 GiB lab VM used 1.85 GiB and unlocked fine).

The plan states plainly what the verify step does **not** prove: that PCRs will
match at the next boot. Allowlisted PCRs make that likely; the first reboot is
the real test, and the passphrase prompt is the fallback.

### 5.5 `datadisk auto-unlock [DEVICE]` (v0.2)

One job: make an already encrypted, non-system LUKS2 disk unlock at boot
without typing, using a keyfile stored on the (encrypted) system disk. The
existing passphrase slot is never touched, so the disk can always still be
unlocked by hand. Trade-off stated in every plan: whoever can unlock the
system disk (including via TPM2) can unlock the data disk.

**Device.** `DEVICE` (positional) or the global `--device`; both given and
different → refuse. Neither: the LUKS2 devices that are not the system disk
(`probe.LUKSDevice.IsRoot` false). One → use it (still shown in the plan and
confirmed). Several → a picker (path, UUID, mapper name) in rich mode; in
accessible mode or with `--yes`, refuse and list them.

**Refusals (precondition).** System disk (`IsRoot`); LUKS1; no human slot
(passphrase or recovery key: `luksAddKey` needs one typed); no free keyslot;
the keyfile path already exists (hint: the `rm` command, after checking it);
`/etc/cryptsetup-keys.d` exists but is not a root-owned directory without
group/other write; any crypttab situation not listed below; a device lsblk
does not list as LUKS (it cannot be told apart from the system disk);
another LUKS device with the same UUID; a header UUID that differs from
lsblk's.

**Name.** The crypttab name of an existing matching line, else the active
mapper name, else `luks-<UUID>`. If an existing line's name and the active
mapper name differ → refuse. Names must match `^[A-Za-z0-9._-]+$` and not be
`.` or `..`. Keyfile path: `/etc/cryptsetup-keys.d/<name>.key`.

**crypttab — exactly three cases.** A line *matches* the device when its
second field is `UUID=<uuid>` (case-insensitive) or a path or
`PARTUUID=`/`LABEL=`/`PARTLABEL=` spec that resolves (via `/dev/disk/by-*`
symlinks) to the same block device.

| Found | Action |
|---|---|
| A. No line matches, and no line uses the name | Append `# atomicrypt <date>: key in /etc/cryptsetup-keys.d/<name>.key` and `<name> UUID=<uuid> none nofail,headless=true` |
| B. Exactly one line matches; key field absent, `none` or `-`; options only from {`luks`, `discard`, `nofail`, `headless`, `headless=`…, `x-systemd.device-timeout=`…, `timeout=`…} | crypttab unchanged: systemd-cryptsetup loads `/etc/cryptsetup-keys.d/<name>.key` automatically for such lines (crypttab(5)). Warn if the line has no `nofail` |
| C. Anything else (key file set, other options such as `noauto` or `tpm2-device=`, several matching lines, a name clash, a line that cannot be parsed) | Refuse; print the relevant lines; change nothing |

`headless=true` stops a boot-time prompt for the data disk (where a user might
type the system-disk secret) when the key file is missing; `nofail` keeps the
boot going when the disk is absent.

**Order of operations.**
1. Plan, render, confirm (as v0.1).
2. Write the keyfile: 64 bytes from `crypto/rand`, directory created 0700 if
   missing, file `O_CREAT|O_EXCL` 0400, fsync file and directory,
   `restorecon` when present. The bytes are zeroed after the write.
3. Executor (journal, I6 fence, rollback as v0.1):
   `add-keyfile` → `verify-keyfile`. Rolled back or failed → the keyfile is
   deleted. Interrupted → the keyfile and the intent record are kept; the
   record's revert command names both the slot and the file.
4. Case A only: transactional crypttab append (I10): re-read and require the
   content seen at plan time, write a backup
   `/etc/crypttab.atomicrypt-<UTC timestamp>` with the same mode, temp file
   in `/etc`, fsync, rename, fsync `/etc`, `restorecon`. A new file is 0600.
   Failure here leaves a proven keyfile slot and an unchanged crypttab —
   harmless; exit 1 with the line to add by hand and the undo commands.
5. Print the result, the undo commands (`cryptsetup luksKillSlot DEV N`,
   `rm` of the keyfile, restoring the backup) and, when no `/etc/fstab` line
   names `/dev/mapper/<name>`, a suggested fstab line
   (`/dev/mapper/<name> /MOUNTPOINT auto nofail,x-systemd.device-timeout=10s 0 2`)
   — fstab is never edited.

What the run proves: the keyfile on disk opens the new slot. What it does not
prove: the unlock at next boot (release gate).

Not in v0.2: formatting disks, editing fstab, migrating GNOME Disks'
`/etc/luks-keys` or KDE/KWallet setups (a KWallet-remembered passphrase keeps
working), undo command.

### 5.6 `datadisk create DEVICE` (v0.3)

One job: put LUKS2 on a disk or partition that is **provably blank**, set its
first passphrase, and prove that passphrase. It is the only command that
destroys data, so it is built to refuse rather than to guess. No filesystem
is created and auto-unlock is not chained: the run ends by printing the next
commands (`cryptsetup open`, `mkfs`, `atomicrypt datadisk auto-unlock`).

**Device.** `DEVICE` is required (positional; the global `--device` is
refused for this command). No picker, no default, not offered in the
dashboard.

**Refusals (precondition), all checked at plan time and again immediately
before formatting (same `dev_t`, same answers):**
- not a block device; not reported by lsblk as `disk` or `part`; read-only;
  smaller than 64 MiB;
- **not blank:** any signature reported by `wipefs --no-act --json DEV` or
  `blkid --probe DEV` (partition table, filesystem, swap, RAID/LVM member,
  LUKS), or lsblk `FSTYPE`/`PTTYPE` set, or any child partition;
- **in use:** any holder (`/sys/class/block/<dev>/holders`), any mountpoint,
  or an active swap on the device;
- **on the system disk:** the top-level disk that contains `DEVICE` (lsblk
  parent chain) has any mounted, swapped, held or LUKS-active descendant, or
  holds the root LUKS UUID from the kernel cmdline. This refuses blank
  partitions on the system disk too; that case is out of scope;
- referenced by `/etc/crypttab` or `/etc/fstab` (any line that resolves to
  the same block device), or the crypttab file cannot be parsed.

**Confirmation.** The plan shows path, kernel name, model, serial, size in
bytes and human units, and `/dev/disk/by-id` names. After the normal plan
confirmation the user must type the disk's **serial number**, or the **size
in bytes** when the disk reports no serial (virtual disks). Three wrong
tries → abort, nothing changed. `--yes` and `--dry-run` never skip this
(`--dry-run` stops before it).

**Passphrase.** Typed by default (cryptsetup asks twice); `--generate` /
`--generate=letters` as in §5.2 (shown, typed back before anything is
written, passed on fd 3). Keymap checks as for `passphrase change` (I5).

**Steps.**
1. `format` — `cryptsetup luksFormat -q --type luks2 --verify-passphrase DEV`
   (typed) or `cryptsetup luksFormat -q --type luks2 DEV /dev/fd/3`
   (generated). `-q` skips cryptsetup's own "YES" prompt only; atomicrypt's
   typed serial/size confirmation replaces it. **Point of no return**: no
   rollback exists. Intent record written first.
2. `verify` — `cryptsetup open --test-passphrase --disable-external-tokens
   --tries=1 --key-slot 0 DEV`, typed (I4: proves the human slot). Up to 3
   attempts. If it never succeeds the run ends interrupted (exit 4) with the
   advice to run `create` again after `wipefs -a DEV` — the disk held no
   data, so re-formatting loses nothing.

Executor fence for `format`: the "before" state is "no LUKS header"; the
expected post-state is a LUKS2 header with exactly one password slot (0) and
no tokens. The volume reader must therefore accept a device without a header
for this op only.

**Interrupted runs.** A power loss during `format` can leave a partial
header. `status` shows the intent record; `resume` explains that the disk
must be wiped (`wipefs -a DEV`, after checking it is the right disk) and
`create` run again. atomicrypt never wipes anything itself.

**Not in v0.3:** filesystems, partitioning, wiping, choosing cipher/PBKDF
options, chaining auto-unlock, dashboard integration, LUKS1.

## 6. User experience

- Guided flow (v0.1, huh prompts): status summary → choose action → Plan →
  confirmation → steps with a banner before every external prompt:
  `cryptsetup will ask for: your CURRENT disk passphrase (not the TPM PIN)`.
- Plan shows the before/after slot table, the exact commands, what is proven
  and what is not, and the rollback point.
- Colour never carries meaning alone. `ACCESSIBLE=1` / `--accessible` / non-TTY
  → line mode.
- Exit codes: 0 ok · 1 error · 2 refused by safety check · 3 aborted by user ·
  4 interrupted, intent record kept (see `atomicrypt resume`).
- Audit log `/var/log/atomicrypt.log`: timestamp, device UUID, step, command
  (no secrets), exit status.
- English only; user-facing strings live in `internal/ui` for later translation.

### 6.1 Dashboard (v0.2)

A thin full-screen view over the same engine; it adds no safety logic.

- **Start:** `atomicrypt` with no subcommand, when stdin and stdout are
  terminals and line mode is not requested. Otherwise (pipe, `--accessible`,
  `ACCESSIBLE=1`, `TERM=dumb`) it prints the help as before. Requires root and the same
  environment checks as every other command (I11).
- **Layout:** left, the LUKS volumes (system disk / data disk, active mapper);
  right, the selected volume's status — the same report as `status`: slots,
  tokens, TPM, Secure Boot, findings, a pending intent record if any.
  Keys: arrows/`j` `k` select, `enter` opens the action menu, `r` re-reads,
  `?` help, `q`/`esc`/`ctrl+c` quit. A narrow terminal stacks the panes.
- **Actions:** the menu lists only the commands that apply to the selected
  volume (system disk: passphrase change, passphrase change --generate,
  recovery add, tpm enroll, tpm change-pin; data disk: passphrase change,
  passphrase change --generate, datadisk auto-unlock). Choosing one leaves the
  alternate screen, clears the screen, prints the equivalent command line and
  runs exactly the CLI flow (`mutate`: plan, confirm, external prompts on the
  raw TTY). Clearing matters: the flow probes the disks for seconds before it
  prints anything, and the output of the previous action must not look like
  its result. After it ends the user presses Enter and the dashboard returns
  with freshly read state; a line says the disks are being read meanwhile.
  While an intent record is pending, the menu offers only `resume`.
- **Read-only until an action is chosen.** The dashboard itself runs only the
  probes `status` runs.
- Not in v0.2: mouse, themes, configuration, editing secrets inside the TUI.

## 7. Architecture

### 7.1 Technology
Go, static binary (`CGO_ENABLED=0`).

| Need | Choice |
|---|---|
| Prompts (v0.1) | huh v2 (`charm.land/huh/v2`), accessible mode |
| TUI (v0.2) | Bubble Tea v2, Lip Gloss v2; for each action the program quits, the CLI flow runs on the normal terminal, and the dashboard restarts afterwards |
| CLI | `spf13/cobra` |
| Tests | `testing`, `pgregory.net/rapid`, `creack/pty` (integration), `charmbracelet/x/exp/teatest/v2` (v0.2) |
| System calls | `golang.org/x/sys/unix` (mlockall, prctl, flock) |

No crypto or TPM libraries. TPM facts via `systemd-analyze` and optional
`tpm2_getcap`. Metadata via `cryptsetup luksDump --dump-json-metadata`
(stable since cryptsetup 2.4). systemd 262's varlink `io.systemd.CryptEnroll`
is a candidate for later.

### 7.2 Packages
```
cmd/atomicrypt/      cobra commands, wiring
internal/luks/       LUKS2 JSON model, slot properties
internal/probe/      read-only facts: versions, TPM, Secure Boot, keymaps,
                     deployments + initramfs contents, journal
internal/platform/   profiles: fedora-atomic, fedora, generic (PCR defaults,
                     initramfs checks, fix hints)
internal/plan/       PURE planner: (State, Facts, Request) -> Plan | Refusal
internal/execute/    step runner, intent journal, expected-state checks,
                     rollback, audit log
internal/runner/     exec abstraction: absolute paths, clean env, TTY hand-off,
                     fd-3 secrets; fake runner for tests
internal/secret/     generators, zeroing, mlock helpers
internal/status/     status report and findings
internal/sysconf/    crypttab/fstab (v0.2)
internal/ui/         prompts, plan rendering, user-facing strings; tui/ dashboard (v0.2)
```

### 7.3 Planner
`Plan(state, facts, req) (Plan, error)` is pure. A plan is an ordered list of
steps; each step has an action, an exact argv template, a fence, an expected
post-state, a rollback (or "point of no return"), and the secrets/prompts it
involves. Invariants I3–I6, I9 are checked on the simulated state after every
step at plan time.

### 7.4 Executor
Per step: write intent → re-read state, require it equals the previous step's
expected post-state → run → re-read → require expected post-state → log.
Failure → rollbacks in reverse until the point of no return, else exit 4 with
the intent record kept.

### 7.5 Exact commands (golden-tested argv)

| Step | argv | stdin / prompts |
|---|---|---|
| read | `cryptsetup luksDump --dump-json-metadata DEV` | — |
| prove human | `cryptsetup open --test-passphrase --disable-external-tokens --tries=1 --key-slot N DEV` | TTY |
| add typed passphrase | `cryptsetup luksAddKey --disable-external-tokens --key-slot OLD --new-key-slot NEW DEV` | TTY: old, new ×2 (interactive mode verifies the new one by default; `--verify-passphrase` would also ask for the old one twice) |
| add generated passphrase / keyfile | `cryptsetup luksAddKey --disable-external-tokens --key-slot OLD --new-key-slot NEW DEV /dev/fd/3` | TTY: old; fd 3: secret bytes, **no trailing newline** (positional new key — `--key-file` would mean the *existing* key) |
| kill slot | `cryptsetup luksKillSlot -q DEV N` | — (only after I4 holds) |
| TPM enroll | `systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=P [--tpm2-pcrlock=] --tpm2-public-key= --tpm2-with-pin=yes\|direct [--tpm2-argon2id-memory=1G] DEV` (`--tpm2-pcrlock=` only on systemd ≥ 255; `direct` only on ≥ 262) | TTY: passphrase (may be skipped: keyring cache), PIN ×2 |
| TPM verify | `cryptsetup open --test-passphrase --tries=1 --token-only --token-id T DEV` | TTY: PIN |
| wipe | `systemd-cryptenroll --wipe-slot=A[,B] DEV` | /dev/null |
| recovery | `systemd-cryptenroll --recovery-key DEV` | TTY (key shown by systemd) |
| add keyfile (v0.2) | `cryptsetup luksAddKey --disable-external-tokens --new-key-slot NEW DEV PATH` | TTY: an existing passphrase or recovery key (no `--key-slot`: any human slot may authorize; nothing is removed) |
| format (v0.3) | `cryptsetup luksFormat -q --type luks2 --verify-passphrase DEV` / `cryptsetup luksFormat -q --type luks2 DEV /dev/fd/3` | TTY: new passphrase ×2 / fd 3: generated secret |
| blank check (v0.3) | `wipefs --no-act --json DEV`; `blkid --probe DEV` (exit 2 = nothing found) | — |
| keyfile verify (v0.2) | `cryptsetup open --test-passphrase --disable-external-tokens --tries=1 --key-file PATH --key-slot NEW DEV` | — |

`--tpm2-pcrlock=` and `--tpm2-public-key=` (empty) disable systemd's automatic
use of `pcrlock.json` and signed-policy files (man page, systemd 262).

## 8. Testing

### 8.1 Layers
| Layer | What | Where |
|---|---|---|
| Unit | JSON parsing with real fixtures (systemd 262 Argon2id + pbkdf2 TPM2 tokens, pcrlock, recovery, FIDO2, GNOME Disks layout) | CI |
| Property | Random states × requests: no plan breaches I4/I6; plans reach the requested state | CI (`rapid`) |
| Fault injection | Fake runner fails or "loses power" at every step → rollback or correct intent record | CI |
| argv golden | Every step's exact argv and fd/stdin wiring | CI |
| CLI | Go tests in `cmd/atomicrypt` with a fake runner, plus PTY tests in `test/integration`: plans, refusals, exit codes | CI |
| Integration | Real `cryptsetup` on 32 MiB LUKS2 file images (pbkdf2, 1000 iter) | CI (Fedora container) |
| Crash | SIGKILL atomicrypt and cryptsetup mid-step on file images → `status`/`resume` recover | CI |
| TPM (enroll) | swtpm socket + explicit `--tpm2-device=swtpm:path=…`, unprivileged: enroll, change-pin, token JSON, planted `pcrlock.json` ignored, DA counter via `tpm2_getcap -T swtpm:…` | CI |
| TPM (verify) | The cryptsetup systemd-tpm2 plugin ignores `SYSTEMD_TPM2_DEVICE` and auto-detects `/sys/class/tpmrm` (systemd v262 `luks2-tpm2.c` → `tpm2_find_device_auto`), so PIN verification needs a real TPM device: tested in the VM (libvirt vTPM appears as `/dev/tpmrm0`); in CI only via the fake runner | VM |
| E2E | QEMU VM, Fedora Kinoite, UEFI Secure Boot, swtpm vTPM, root + data disk: reboot unlock | before release |

### 8.2 Release gates (must pass in the VM)
- Reboot unlock with TPM2+PIN after `tpm enroll` and after `change-pin`.
- Boot with a **non-US keymap** (e.g. `de`) after `passphrase change --generate`.
- rpm-ostree upgrade, then rollback, with an Argon2id token: falls back to the
  passphrase cleanly (or is refused by the planner).
- PIN entered wrong twice: DA counter rises by exactly 2.
- Power-off (VM hard reset) during each mutating step → `resume` recovers.
- v0.2: `datadisk auto-unlock` on a data disk without a crypttab line
  (case A) → reboot → unlocked without a prompt; on a disk with a
  `none` crypttab line (case B) → reboot → unlocked; then boot with the
  data disk detached → boot completes (`nofail`).

## 9. Release and distribution

| Phase | Deliverable |
|---|---|
| P0 personal | `go build`, install to `/usr/local/bin` |
| P1 public | GoReleaser v2: static linux/amd64 + arm64, checksums, cosign keyless, GitHub artifact attestations, SBOM, reproducible flags |
| P2 | COPR |
| P3 | Fedora package, Universal Blue `ujust` recipe |

Install to a root-owned path only (`/usr/local/bin` = `/var/usrlocal/bin` on
Atomic). No Homebrew tap: its prefix is user-writable, which turns a root tool
into a privilege-escalation path. No Flatpak / container image: the tool needs
host devices, the host TPM, and host tool versions that match the initramfs.

## 10. Open-source hygiene
Apache-2.0 · concise README with badges and an AI-assisted development note ·
SECURITY.md (private advisories) · CONTRIBUTING.md (DCO, conventional commits)
· CODEOWNERS · issue/PR templates · `docs/threat-model.md` · golangci-lint v2 ·
`go test -race` · govulncheck (CI + weekly) · Renovate, actions pinned by
digest · OpenSSF Scorecard. Best Practices badge after v0.1.

## 11. Threat model (summary)

Protects against: a powered-off lost or stolen machine; weak or reused boot
passphrases; lockouts caused by mistakes during key changes; plaintext
passphrases left by GUI tools.

Does not protect against: root on the running system (can read keyfiles and
the volume key from memory); cold-boot attacks; malicious firmware.

Stated plainly to users:
- **Fedora with GRUB has an unsigned initrd and kernel cmdline on plain
  `/boot`.** PCRs 0+7+14 do not measure them. An attacker with two visits can
  replace the initrd, capture or use the PIN as you type it, and the TPM will
  unseal. TPM2+PIN raises the bar against casual theft; it is not protection
  against a targeted evil-maid attack on this boot chain.
- systemd asks for the PIN before the TPM evaluates PCRs; do not reuse it.
- PCR 7 is meaningful only with Secure Boot on; PCR 0 changes with firmware
  updates (TPM unlock falls back to the passphrase until `tpm enroll`).
- Rotating a passphrase does not rotate the volume key; old header backups
  keep opening the volume with the old passphrase.
- Deleting a plaintext key file does not erase it from SSD/CoW storage or old
  deployments; only rotation revokes it.
- Data-disk keyfiles are exactly as safe as the root volume.
- Secret zeroing in Go is best effort.

## 12. Milestones

| M | Content | Exit criteria |
|---|---|---|
| M0 | Bash prototypes (done; review fixes applied: `--tries=1`, pcrlock/public-key pickup disabled) | file-image tests |
| M1 | VM lab, fixture capture, swtpm-in-container spike, resolve §13 | fixtures committed, spike documented |
| M2 | `luks`, `probe`, `runner`, `status` | matches prototypes on the VM |
| M3 | planner, executor, intent journal, `passphrase change`, `recovery add` | property, fault, crash tests green |
| M4 | `tpm enroll`, `tpm change-pin` | swtpm CI + release gates → **v0.1.0** |
| M5 | `datadisk auto-unlock` → v0.2 | VM gates |
| M6 | TUI dashboard → v0.2 | teatest goldens |

## 13. Open items (resolve in M1)
1. ~~Stock Kinoite initramfs: TPM2 token unlock of root without
   `rpm-ostree initramfs --enable`?~~ — resolved: the stock Kinoite 45
   initramfs ships `libcryptsetup-token-systemd-tpm2.so` and the tss2 libs,
   and has no `etc/vconsole.conf` (boot keymap = kernel default `us` unless
   `vconsole.keymap=` is on the cmdline).
11. New (found in the VM lab): systemd-cryptenroll reuses a passphrase cached
    in the kernel keyring for ~150 s and then does not prompt. Prompt banners
    must say the prompt may not appear; the I4 floor never relies on it.
12. New (VM lab): password agents switch the terminal with TCSAFLUSH, so input
    typed before the switch is discarded. Humans are unaffected; test
    harnesses must wait for the prompt to settle.
13. Found in v0.2.0 (fixed in v0.2.1): huh's confirm submits on "y", so a
    habitual Enter reached the next cryptsetup prompt as an empty secret,
    and Bubble Tea's input reader could outlive its program on a shared
    stdin and swallow later keys. Every huh form and dashboard run now uses
    a private `/dev/tty` handle that is closed afterwards; after each
    answer atomicrypt waits briefly and discards unread input, and the
    runner discards it again right before starting a program that prompts.
2. `--tpm2-public-key=` empty accepted by systemd-cryptenroll 262.
3. `--test-passphrase --token-only --tries=1` prompts for the PIN on a TTY
   with Argon2id tokens; confirm one prompt = one DA failure.
4. systemd < 262 meeting an Argon2id token: clean fallback to passphrase?
5. ~~swtpm TCTI with systemd-cryptenroll and the cryptsetup plugin~~ —
   resolved 2026-12-13: enrollment works unprivileged against swtpm via an
   explicit TCTI; the cryptsetup plugin cannot be pointed at swtpm (see §8.1).
6. Journal markers for "unlocked by TPM2" vs "passphrase typed".
7. KDE/Plasma desktop-session unlock storage (KWallet?) — not needed for
   v0.2: unknown crypttab setups are refused (§5.5 case C), KWallet is not
   touched.
8. Reliable desktop-vs-boot keymap comparison on Wayland sessions
   (`localectl`, KDE/GNOME settings).
9. ~~`--tpm2-argon2id-memory` value format and a sane cap~~ — resolved: bytes
   with K/M/G suffixes (man page, systemd 262); cap 1G on ≥ 4 GiB RAM (§5.4).
10. Does `systemd-cryptenroll --recovery-key` print to the TTY when stdout is
    the TTY under huh/Bubble Tea hand-off (expected yes).
