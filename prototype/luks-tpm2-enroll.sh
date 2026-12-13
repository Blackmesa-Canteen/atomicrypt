#!/usr/bin/env bash
# luks-tpm2-enroll.sh
#
# Enroll or re-enroll TPM2 (+PIN) unlock on a LUKS2 volume, or change only the
# TPM PIN. Never touches passphrase, recovery-key, FIDO2 or PKCS#11 slots.
#
# Safe ordering: enroll a NEW TPM2 slot -> verify it unlocks with the new PIN
# -> only then wipe the old TPM2 slot(s). If verification fails the new slot
# is removed and the old enrollment stays as it was.
#
# Usage (on the HOST, not inside toolbox/distrobox):
#   sudo ./luks-tpm2-enroll.sh --check          # read-only analysis
#   sudo ./luks-tpm2-enroll.sh --change-pin     # new PIN, same PCRs
#   sudo ./luks-tpm2-enroll.sh                  # (re-)enroll, e.g. after a
#                                               # firmware/Secure Boot change
#   sudo ./luks-tpm2-enroll.sh --pcrs 7         # (re-)enroll with other PCRs
#
# Options:
#   --device DEV        LUKS2 device (auto-detected when there is only one)
#   --pcrs LIST         PCRs to seal against, e.g. 0+7+14. Default: keep the
#                       existing enrollment's PCRs, or 0+7+14 (Aurora's
#                       `ujust toggle-tpm2` default) for a first enrollment.
#   --pin-mode MODE     yes (default; Argon2id-hardened PIN on systemd >= 262)
#                       or direct (PBKDF2, readable by systemd >= 253).
#
# No crypttab/initramfs change is made: systemd-cryptsetup in the initramfs
# picks up systemd-tpm2 tokens automatically (this is how Aurora's own
# toggle-tpm2 works).
#
# From inside a distrobox/toolbox container:
#   host-spawn sudo "$PWD/luks-tpm2-enroll.sh" --check

set -euo pipefail

DEVICE=""
PCRS=""
PIN_MODE="yes"
CHECK_ONLY=0
CHANGE_PIN=0
DEFAULT_PCRS="0+7+14"

die()  { printf '\e[31mERROR:\e[0m %s\n' "$*" >&2; exit 1; }
warn() { printf '\e[33mWARN:\e[0m  %s\n' "$*" >&2; }
info() { printf '\e[36m==>\e[0m %s\n' "$*"; }

usage() {
    sed -n '2,/^$/{s/^# \{0,1\}//;p}' "$0"
    exit "${1:-0}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --check)       CHECK_ONLY=1 ;;
        --change-pin)  CHANGE_PIN=1 ;;
        --device)      DEVICE="${2:?--device needs a value}"; shift ;;
        --pcrs)        PCRS="${2:?--pcrs needs a value}"; shift ;;
        --pin-mode)    PIN_MODE="${2:?--pin-mode needs a value}"; shift ;;
        -h|--help)     usage 0 ;;
        *)             warn "unknown argument: $1"; usage 1 ;;
    esac
    shift
done

[[ $PIN_MODE == yes || $PIN_MODE == direct ]] || die "--pin-mode must be 'yes' or 'direct'"
[[ -z $PCRS || $PCRS =~ ^[0-9]+(\+[0-9]+)*$ ]] || die "--pcrs must look like 7 or 0+7+14"
[[ $CHANGE_PIN -eq 1 && -n $PCRS ]] && die "--change-pin keeps the existing PCRs; don't combine it with --pcrs"

# ---------------------------------------------------------------- environment
if [[ -e /run/.containerenv || -e /.dockerenv ]]; then
    die "running inside a container. Run on the host, e.g.:
       host-spawn sudo $(realpath "$0") $*"
fi
[[ $EUID -eq 0 ]] || die "must run as root (use sudo)"
for cmd in cryptsetup systemd-cryptenroll jq lsblk; do
    command -v "$cmd" >/dev/null || die "missing required command: $cmd"
done
[[ -e /dev/tpmrm0 ]] || die "no TPM2 device (/dev/tpmrm0) found"

# ---------------------------------------------------------------- device
if [[ -z $DEVICE ]]; then
    mapfile -t found < <(lsblk -rpno NAME,FSTYPE | awk '$2 == "crypto_LUKS" {print $1}')
    case ${#found[@]} in
        0) die "no LUKS device found" ;;
        1) DEVICE=${found[0]} ;;
        *) die "multiple LUKS devices found (${found[*]}); pick one with --device" ;;
    esac
fi
[[ -b $DEVICE ]] || die "$DEVICE is not a block device"
cryptsetup isLuks --type luks2 "$DEVICE" || die "$DEVICE is not a LUKS2 device"

dump_json() { cryptsetup luksDump --dump-json-metadata "$DEVICE"; }

# One line per keyslot: "<slot>\t<kind>\t<details>"
# kind = "password" when no token references the slot, else the token type.
slot_table() {
    jq -r '
        .tokens as $t
        | .keyslots | keys_unsorted | sort_by(tonumber) | .[] as $k
        | ([$t | to_entries[] | select((.value.keyslots // []) | index($k))] | first) as $e
        | if $e == null then "\($k)\tpassword\t"
          elif $e.value.type == "systemd-tpm2" then
              ($e.value) as $tok
              | "\($k)\tsystemd-tpm2\ttoken=\($e.key) pin=\($tok["tpm2-pin"] // false) pcrs=\((($tok["tpm2-pcrs"] // []) | map(tostring) | join("+")) | if . == "" then "none" else . end)"
                + (if ($tok["tpm2-pcrlock"] // $tok.tpm2_pcrlock // false) then " pcrlock" else "" end)
                + (if (($tok["tpm2-pubkey-pcrs"] // $tok.tpm2_pubkey_pcrs // []) | length) > 0 then " signed-policy" else "" end)
          else "\($k)\t\($e.value.type)\ttoken=\($e.key)" end
    ' <<<"$1"
}

show_table() {
    printf '  %-5s %-18s %s\n' SLOT KIND DETAILS
    while IFS=$'\t' read -r s k d; do
        printf '  %-5s %-18s %s\n' "$s" "$k" "$d"
    done <<<"$1"
}

JSON=$(dump_json)
TABLE=$(slot_table "$JSON")
UUID=$(cryptsetup luksUUID "$DEVICE")

mapfile -t TPM_SLOTS   < <(awk -F'\t' '$2 == "systemd-tpm2" {print $1}' <<<"$TABLE")
mapfile -t OTHER_SLOTS < <(awk -F'\t' '$2 != "systemd-tpm2" {print $1}' <<<"$TABLE")
mapfile -t UNLOCKERS   < <(awk -F'\t' '$2 == "password" || $2 == "systemd-recovery" {print $1}' <<<"$TABLE")

echo
info "Device: $DEVICE  (UUID $UUID)"
show_table "$TABLE"
echo
info "systemd: $(systemd-cryptenroll --version | head -1)"
info "TPM2 devices:"
systemd-cryptenroll --tpm2-device=list 2>&1 | sed 's/^/  /'
if grep -q "$UUID" /proc/cmdline; then
    info "This is the boot (root) LUKS device (found in kernel cmdline)."
fi
echo

# ---------------------------------------------------------------- decide PCRs
if grep -qE $'\tsystemd-tpm2\t.*(pcrlock|signed-policy)' <<<"$TABLE"; then
    die "an existing TPM2 enrollment uses pcrlock or a signed PCR policy; this script only handles plain PCR binding"
fi

mapfile -t EXISTING_PCRS < <(grep -oP $'\tsystemd-tpm2\t.*pcrs=\\K\\S+' <<<"$TABLE" | sort -u)

if [[ $CHANGE_PIN -eq 1 ]]; then
    [[ ${#TPM_SLOTS[@]} -gt 0 ]] || die "--change-pin needs an existing TPM2 enrollment; there is none"
    [[ ${#EXISTING_PCRS[@]} -eq 1 ]] || die "existing TPM2 slots use different PCR sets (${EXISTING_PCRS[*]}); re-enroll with --pcrs instead"
    PCRS=${EXISTING_PCRS[0]}
elif [[ -z $PCRS ]]; then
    case ${#EXISTING_PCRS[@]} in
        0) PCRS=$DEFAULT_PCRS ;;
        1) PCRS=${EXISTING_PCRS[0]} ;;
        *) die "existing TPM2 slots use different PCR sets (${EXISTING_PCRS[*]}); choose one with --pcrs" ;;
    esac
fi
[[ $PCRS == none ]] && die "existing enrollment has no PCR binding; pass --pcrs explicitly"

if [[ ${#UNLOCKERS[@]} -eq 0 ]]; then
    die "no passphrase or recovery-key slot found; one is needed to authorize enrollment and as a fallback"
fi

if [[ ${#TPM_SLOTS[@]} -gt 0 ]]; then
    action=$([[ $CHANGE_PIN -eq 1 ]] && echo "change TPM PIN" || echo "re-enroll TPM2")
    info "Plan ($action): add new TPM2+PIN slot (PCRs $PCRS, pin-mode $PIN_MODE),"
    info "      verify it, then wipe old TPM2 slot(s): ${TPM_SLOTS[*]}."
else
    info "Plan (first enrollment): add TPM2+PIN slot (PCRs $PCRS, pin-mode $PIN_MODE) and verify it."
fi
info "Untouched: passphrase / recovery / other slots: ${OTHER_SLOTS[*]:-none}."

if [[ $CHECK_ONLY -eq 1 ]]; then
    info "--check: read-only mode, no changes made."
    exit 0
fi

echo
warn "Wrong PIN entries count toward the TPM's dictionary-attack lockout."
warn "If the TPM ever fails at boot you get the normal passphrase prompt; no data is lost."
read -r -p "Proceed? Type YES to continue: " ans
[[ $ans == "YES" ]] || die "aborted by user"

mapfile -t TOKENS_BEFORE < <(jq -r '.tokens | to_entries[] | select(.value.type == "systemd-tpm2") | .key' <<<"$JSON")

# ---------------------------------------------------------------- 1. enroll
echo
info "Step 1/3: enroll new TPM2 slot."
info "You will be asked for the current LUKS passphrase (or recovery key),"
info "then the NEW TPM PIN twice. Any characters work, not just digits."
# Empty --tpm2-pcrlock= / --tpm2-public-key= switch off systemd's automatic
# pickup of pcrlock.json and signed-PCR policy files, so only $PCRS applies.
systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs="$PCRS" \
    --tpm2-pcrlock= --tpm2-public-key= \
    --tpm2-with-pin="$PIN_MODE" "$DEVICE" \
    || die "enrollment failed; nothing was changed"

JSON_MID=$(dump_json)
mapfile -t NEW_TOKENS < <(jq -r '.tokens | to_entries[] | select(.value.type == "systemd-tpm2") | .key' <<<"$JSON_MID" \
    | grep -vxF -f <(printf '%s\n' "${TOKENS_BEFORE[@]}" "__none__"))
[[ ${#NEW_TOKENS[@]} -eq 1 ]] || die "could not identify the new TPM2 token (found: ${NEW_TOKENS[*]:-none}); inspect with: cryptsetup luksDump $DEVICE"
NEW_TOKEN=${NEW_TOKENS[0]}
NEW_SLOT=$(jq -r --arg t "$NEW_TOKEN" '.tokens[$t].keyslots[0]' <<<"$JSON_MID")
info "New TPM2 enrollment: token $NEW_TOKEN, keyslot $NEW_SLOT."

rollback() {
    warn "rolling back: wiping new TPM2 slot $NEW_SLOT"
    systemd-cryptenroll --wipe-slot="$NEW_SLOT" "$DEVICE" </dev/null
    die "$1; old enrollment unchanged"
}

# ---------------------------------------------------------------- 2. verify
echo
info "Step 2/3: verify the new TPM2 slot really unlocks (enter the NEW PIN)."
tries=0
# --tries=1: cryptsetup defaults to 3 prompts per call; every wrong PIN counts
# toward the TPM dictionary-attack lockout, so this loop allows 2 PINs total.
until cryptsetup open --test-passphrase --tries=1 --token-only \
        --token-id "$NEW_TOKEN" "$DEVICE"; do
    tries=$((tries + 1))
    [[ $tries -lt 2 ]] || rollback "TPM2 verification failed twice"
    warn "verification failed, one more try (wrong PIN?)"
done
info "TPM2 + new PIN verified."

# ---------------------------------------------------------------- 3. wipe old
if [[ ${#TPM_SLOTS[@]} -gt 0 ]]; then
    echo
    info "Step 3/3: wipe old TPM2 slot(s): ${TPM_SLOTS[*]}."
    systemd-cryptenroll --wipe-slot="$(IFS=,; echo "${TPM_SLOTS[*]}")" "$DEVICE" </dev/null \
        || die "wiping old TPM2 slot(s) failed; both old and new TPM2 enrollments currently work.
       Retry manually: sudo systemd-cryptenroll --wipe-slot=$(IFS=,; echo "${TPM_SLOTS[*]}") $DEVICE"
else
    info "Step 3/3: nothing to wipe (first enrollment)."
fi

# ---------------------------------------------------------------- final check
TABLE_AFTER=$(slot_table "$(dump_json)")
echo
info "Keyslots after change:"
show_table "$TABLE_AFTER"

ok=1
for s in "${OTHER_SLOTS[@]}"; do
    grep -q "^$s"$'\t' <<<"$TABLE_AFTER" || { warn "non-TPM slot $s is missing!"; ok=0; }
done
for s in "${TPM_SLOTS[@]}"; do
    grep -q "^$s"$'\t' <<<"$TABLE_AFTER" && { warn "old TPM2 slot $s still present"; ok=0; }
done
grep -qE "^$NEW_SLOT"$'\tsystemd-tpm2\t.*pin=true' <<<"$TABLE_AFTER" || { warn "new TPM2+PIN slot $NEW_SLOT not found"; ok=0; }

echo
if [[ $ok -eq 1 ]]; then
    info "Done. Passphrase/recovery slots unchanged; TPM2+PIN enrollment replaced."
    info "Next: reboot and confirm the new PIN unlocks the disk."
    [[ $PIN_MODE == yes ]] && info "Note: booting an older deployment with systemd < 262 (rpm-ostree rollback) cannot use this PIN format and will ask for the passphrase instead."
else
    die "post-change check found problems; review the table above"
fi
