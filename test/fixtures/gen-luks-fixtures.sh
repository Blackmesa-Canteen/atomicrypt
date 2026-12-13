#!/usr/bin/env bash
# Regenerates the REAL LUKS2 metadata fixtures in internal/luks/testdata/.
#
# Everything happens on 32 MiB image FILES in a private temp dir; TPM2 tokens
# are enrolled against a private swtpm emulator. No block device, no host TPM
# and no root privileges are involved.
#
# Requires: cryptsetup, systemd-cryptenroll, swtpm, tpm2-tss.
# Usage:    test/fixtures/gen-luks-fixtures.sh [outdir]
# The synthetic-*.json fixtures are derived from the real ones by editing JSON
# (see the python step at the end); they are NOT real systemd output.
set -euo pipefail

out=${1:-"$(dirname "$(readlink -f "$0")")/../../internal/luks/testdata"}
out=$(readlink -f "$out")
D=$(mktemp -d "${TMPDIR:-/tmp}/atomicrypt-fixtures.XXXXXX")

cleanup() {
	# Stop swtpm through its pid file only (never pkill by pattern).
	if [[ -f $D/swtpm.pid ]]; then
		kill "$(cat "$D/swtpm.pid")" 2>/dev/null || true
	fi
	rm -rf "$D"
}
trap cleanup EXIT

PW='fixture-passphrase'
PW2='second-passphrase'
printf %s "$PW" >"$D/key"
printf %s "$PW2" >"$D/key2"

mkdir "$D/tpm"
swtpm socket --tpm2 --tpmstate "dir=$D/tpm" \
	--server "type=unixio,path=$D/tpm.sock" \
	--ctrl "type=unixio,path=$D/tpm.sock.ctrl" \
	--flags startup-clear,not-need-init \
	--pid "file=$D/swtpm.pid" --daemon
TPM="swtpm:path=$D/tpm.sock"

new_img() { # <name>: fresh LUKS2 image file with one password slot
	local img=$D/$1.img
	truncate -s 32M "$img"
	cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 \
		--pbkdf-force-iterations 1000 "$img" "$D/key"
	echo "$img"
}

recovery() { PASSWORD=$PW systemd-cryptenroll --recovery-key "$1" >/dev/null 2>&1; }

tpm2() { # <img> <pcrs> [pin]
	local img=$1 pcrs=$2 pin=${3:-}
	local args=(--tpm2-device="$TPM" --tpm2-pcrs="$pcrs" --tpm2-pcrlock= --tpm2-public-key=)
	if [[ -n $pin ]]; then
		PASSWORD=$PW NEWPIN=$pin systemd-cryptenroll "${args[@]}" --tpm2-with-pin=yes "$img" >/dev/null 2>&1
	else
		PASSWORD=$PW systemd-cryptenroll "${args[@]}" "$img" >/dev/null 2>&1
	fi
}

dump() { cryptsetup luksDump --dump-json-metadata "$D/$1.img" | python3 -I -m json.tool >"$out/$1.json"; }

img=$(new_img password-only); dump password-only

img=$(new_img password-recovery); recovery "$img"; dump password-recovery

img=$(new_img password-tpm2-pin); tpm2 "$img" 7 123456; dump password-tpm2-pin

img=$(new_img password-tpm2-nopin); tpm2 "$img" 7; dump password-tpm2-nopin

img=$(new_img password-tpm2-pin-recovery)
tpm2 "$img" 0+7+14 123456; recovery "$img"; dump password-tpm2-pin-recovery

img=$(new_img two-passwords)
cryptsetup luksAddKey -q --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
	--key-file "$D/key" "$img" "$D/key2"
dump two-passwords

# Synthetic fixtures: real metadata with hand-edited tokens (systemd 262 /
# pcrlock / signed-policy / FIDO2 / odd layouts that this container cannot make).
OUT=$out python3 -I - <<'PY'
import copy, json, os
out = os.environ["OUT"]
load = lambda n: json.load(open(f"{out}/{n}.json"))
def save(n, d):
    json.dump(d, open(f"{out}/synthetic-{n}.json", "w"), indent=4)
    open(f"{out}/synthetic-{n}.json", "a").write("\n")

base = load("password-tpm2-pin")          # slot 0 password, slot 1 tpm2+pin
def tpm(d): return d["tokens"]["0"]

d = copy.deepcopy(base)
tpm(d).update({"tpm2_argon2id_memcost": 65536, "tpm2_argon2id_iterations": 4,
               "tpm2_argon2id_lanes": 4})
save("argon2id-pin", d)

d = copy.deepcopy(base); tpm(d)["tpm2_pcrlock"] = True
save("pcrlock", d)

d = copy.deepcopy(base)
tpm(d).update({"tpm2_pubkey": "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0=",
               "tpm2_pubkey_pcrs": [11]})
save("signed-policy", d)

d = copy.deepcopy(load("password-recovery"))
d["tokens"] = {"0": {"type": "systemd-fido2", "keyslots": ["1"],
                     "fido2-credential": "AAAA", "fido2-salt": "AAAA",
                     "fido2-rp": "io.systemd.cryptsetup", "fido2-clientPin-required": False,
                     "fido2-up-required": True, "fido2-uv-required": False}}
save("fido2", d)

d = copy.deepcopy(base); tpm(d)["keyslots"] = ["0", "1"]   # one token, two slots
d["tokens"]["1"] = {"type": "systemd-recovery", "keyslots": ["1"]}  # slot 1 shared
save("shared-slot", d)

d = copy.deepcopy(base)
d["tokens"] = {"0": {"type": "vendor-frobnicator", "keyslots": ["1"], "blob": "AAAA"}}
save("unknown-token", d)
PY

echo "fixtures written to $out"
