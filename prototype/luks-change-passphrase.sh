#!/usr/bin/env bash
# luks-change-passphrase.sh
#
# Replace the LUKS2 *passphrase* keyslot with a new (stronger) passphrase while
# leaving every token-bound keyslot untouched: systemd-tpm2 (+PIN),
# systemd-recovery, systemd-fido2, systemd-pkcs11.
#
# Safe ordering: add the new passphrase in a new slot -> verify it -> only then
# wipe the old slot. If anything fails before the wipe, the old passphrase
# still works.
#
# Usage (on the HOST, not inside toolbox/distrobox):
#   sudo ./luks-change-passphrase.sh --check            # read-only analysis
#   sudo ./luks-change-passphrase.sh                    # do the change
#   sudo ./luks-change-passphrase.sh --device /dev/nvme0n1p3 --slot 0
#   sudo ./luks-change-passphrase.sh --backup-header /root/luks-hdr.img
#   sudo ./luks-change-passphrase.sh --generate         # random grouped passphrase
#
# --generate creates a FileVault-recovery-key style passphrase:
#   6 groups of 4 chars, e.g. K7QM-R4XP-9WHT-3NCF-VB2D-ZJ6S (dashes are part
#   of it). Alphabet: A-Z + 2-9 without look-alikes 0 O 1 I L (31 symbols,
#   ~119 bits). Same keys on any US-layout keyboard at the boot prompt.
#
# From inside a distrobox/toolbox container:
#   host-spawn sudo "$PWD/luks-change-passphrase.sh" --check

set -euo pipefail

DEVICE=""
OLD_SLOT=""
CHECK_ONLY=0
BACKUP_FILE=""
GENERATE=0
NEW_PASS=""

die()  { printf '\e[31mERROR:\e[0m %s\n' "$*" >&2; exit 1; }
warn() { printf '\e[33mWARN:\e[0m  %s\n' "$*" >&2; }
info() { printf '\e[36m==>\e[0m %s\n' "$*"; }

usage() {
    sed -n '2,/^$/{s/^# \{0,1\}//;p}' "$0"
    exit "${1:-0}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --check)          CHECK_ONLY=1 ;;
        --device)         DEVICE="${2:?--device needs a value}"; shift ;;
        --slot)           OLD_SLOT="${2:?--slot needs a value}"; shift ;;
        --backup-header)  BACKUP_FILE="${2:?--backup-header needs a value}"; shift ;;
        --generate)       GENERATE=1 ;;
        -h|--help)        usage 0 ;;
        *)                warn "unknown argument: $1"; usage 1 ;;
    esac
    shift
done

# ---------------------------------------------------------------- environment
if [[ -e /run/.containerenv || -e /.dockerenv ]]; then
    die "running inside a container. Run on the host, e.g.:
       host-spawn sudo $(realpath "$0") $*"
fi
[[ $EUID -eq 0 ]] || die "must run as root (use sudo)"
for cmd in cryptsetup jq lsblk; do
    command -v "$cmd" >/dev/null || die "missing required command: $cmd"
done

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

# FileVault-style passphrase: 6 groups x 4 chars from a 31-symbol alphabet.
# Rejection sampling (accept bytes < 248 = 31*8) keeps every symbol equally
# likely; a plain "byte % 31" would be biased.
gen_passphrase() {
    local alphabet=ABCDEFGHJKMNPQRSTUVWXYZ23456789 out="" n=0 b
    while (( n < 24 )); do
        for b in $(od -An -v -tu1 -N64 /dev/urandom); do
            (( b < 248 )) || continue
            (( n > 0 && n % 4 == 0 )) && out+="-"
            out+=${alphabet:b%31:1}
            (( ++n == 24 )) && break
        done
    done
    printf '%s' "$out"
}

dump_json() { cryptsetup luksDump --dump-json-metadata "$DEVICE"; }

# One line per keyslot: "<slot>\t<kind>\t<details>"
# kind = "password" when no token references the slot, else the token type.
slot_table() {
    jq -r '
        .tokens as $t
        | .keyslots | keys_unsorted | sort_by(tonumber) | .[] as $k
        | ([$t[]? | select((.keyslots // []) | index($k))] | first) as $tok
        | if $tok == null then "\($k)\tpassword\t"
          elif $tok.type == "systemd-tpm2" then
              "\($k)\tsystemd-tpm2\tpin=\($tok["tpm2-pin"] // false) pcrs=\((($tok["tpm2-pcrs"] // []) | map(tostring) | join("+")) | if . == "" then "none" else . end)\(if ($tok["tpm2-pcrlock"] // $tok.tpm2_pcrlock // false) then " pcrlock" else "" end)"
          else "\($k)\t\($tok.type)\t" end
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

mapfile -t PW_SLOTS  < <(awk -F'\t' '$2 == "password"     {print $1}' <<<"$TABLE")
mapfile -t TPM_SLOTS < <(awk -F'\t' '$2 == "systemd-tpm2" {print $1}' <<<"$TABLE")
mapfile -t REC_SLOTS < <(awk -F'\t' '$2 == "systemd-recovery" {print $1}' <<<"$TABLE")

echo
info "Device: $DEVICE  (UUID $UUID)"
show_table "$TABLE"
echo

if [[ -r /etc/crypttab ]] && grep -q "$UUID" /etc/crypttab 2>/dev/null; then
    info "/etc/crypttab entry:"
    grep "$UUID" /etc/crypttab | sed 's/^/  /'
fi
if grep -qo 'rd\.luks\.[a-z]*=[^ ]*' /proc/cmdline; then
    info "Kernel cmdline LUKS options: $(grep -o 'rd\.luks\.[a-z]*=[^ ]*' /proc/cmdline | tr '\n' ' ')"
fi
echo

[[ ${#TPM_SLOTS[@]} -gt 0 ]] || warn "no systemd-tpm2 keyslot found; nothing TPM-related to preserve"
[[ ${#REC_SLOTS[@]} -gt 0 ]] || warn "no recovery key enrolled. Consider adding one later:
       sudo systemd-cryptenroll --recovery-key $DEVICE"

# ---------------------------------------------------------------- pick slot
case ${#PW_SLOTS[@]} in
    0) die "no passphrase keyslot found (all slots are token-bound); nothing to change" ;;
    1) : "${OLD_SLOT:=${PW_SLOTS[0]}}" ;;
    *) [[ -n $OLD_SLOT ]] || die "multiple passphrase slots (${PW_SLOTS[*]}); choose one with --slot N" ;;
esac
printf '%s\n' "${PW_SLOTS[@]}" | grep -qx -- "$OLD_SLOT" \
    || die "slot $OLD_SLOT is not a passphrase slot (passphrase slots: ${PW_SLOTS[*]})"

NEW_SLOT=""
for i in $(seq 0 31); do
    if ! jq -e --arg k "$i" '.keyslots | has($k)' <<<"$JSON" >/dev/null; then
        NEW_SLOT=$i; break
    fi
done
[[ -n $NEW_SLOT ]] || die "no free keyslot available"

info "Plan: passphrase slot $OLD_SLOT -> new slot $NEW_SLOT, then wipe slot $OLD_SLOT."
info "Untouched: every token-bound slot (TPM2: ${TPM_SLOTS[*]:-none}, recovery: ${REC_SLOTS[*]:-none})."

if [[ $CHECK_ONLY -eq 1 ]]; then
    info "--check: read-only mode, no changes made."
    exit 0
fi

# Refuse to proceed if the passphrase is the ONLY way in and there's no backup.
if [[ $(wc -l <<<"$TABLE") -eq 1 && -z $BACKUP_FILE ]]; then
    die "the passphrase is the only keyslot; re-run with --backup-header FILE for a safety net"
fi

echo
read -r -p "Proceed? Type YES to continue: " ans
[[ $ans == "YES" ]] || die "aborted by user"

# ---------------------------------------------------------------- generate
if [[ $GENERATE -eq 1 ]]; then
    NEW_PASS=$(gen_passphrase)
    trap 'NEW_PASS=""' EXIT
    echo
    info "Your new LUKS passphrase (dashes included, uppercase):"
    echo
    printf '        \e[1m%s\e[0m\n' "$NEW_PASS"
    echo
    info "Write it down / store it in your password manager NOW."
    info "Nothing has been changed on disk yet."
    tries=0
    until read -r -p "Type it back to confirm you recorded it: " typed \
            && [[ $typed == "$NEW_PASS" ]]; do
        tries=$((tries + 1))
        [[ $tries -lt 3 ]] || die "confirmation failed 3 times; aborted, nothing changed"
        warn "does not match, try again ($tries/3)"
    done
    unset typed
    info "Confirmed. You may clear the terminal later (clear; and close the window) to drop it from scrollback."
fi

# ---------------------------------------------------------------- backup
if [[ -n $BACKUP_FILE ]]; then
    [[ -e $BACKUP_FILE ]] && die "$BACKUP_FILE already exists"
    (umask 077; cryptsetup luksHeaderBackup "$DEVICE" --header-backup-file "$BACKUP_FILE")
    info "Header backup written to $BACKUP_FILE (mode 600)."
    warn "that backup still accepts the OLD passphrase. Store it offline or delete it
       (shred -u $BACKUP_FILE) once you have rebooted successfully."
fi

# ---------------------------------------------------------------- 1. add
echo
info "Step 1/3: add the new passphrase to slot $NEW_SLOT."
info "(Not the TPM PIN; the PIN is not affected by this script.)"
# --disable-external-tokens: never let the systemd-tpm2 plugin prompt for the
# TPM PIN here; we want the passphrase prompt only.
if [[ -n $NEW_PASS ]]; then
    info "You will be asked for the CURRENT passphrase (slot $OLD_SLOT) only."
    # The generated passphrase is fed through an in-memory pipe (never a file
    # on disk). Key-file bytes without a trailing newline are identical to
    # typing the same passphrase at the boot prompt.
    cryptsetup luksAddKey --disable-external-tokens \
        --key-slot "$OLD_SLOT" --new-key-slot "$NEW_SLOT" \
        "$DEVICE" <(printf '%s' "$NEW_PASS") \
        || die "adding the new passphrase failed; nothing was changed"
else
    info "You will be asked for the CURRENT passphrase (slot $OLD_SLOT), then the NEW one twice."
    cryptsetup luksAddKey --disable-external-tokens \
        --key-slot "$OLD_SLOT" --new-key-slot "$NEW_SLOT" \
        --verify-passphrase "$DEVICE" \
        || die "adding the new passphrase failed; nothing was changed"
fi

# ---------------------------------------------------------------- 2. verify
echo
info "Step 2/3: verify the new passphrase (slot $NEW_SLOT)."
info "Type it by hand, exactly as you will at boot."
tries=0
until cryptsetup open --disable-external-tokens --test-passphrase --tries=1 \
        --key-slot "$NEW_SLOT" "$DEVICE"; do
    tries=$((tries + 1))
    if [[ $tries -ge 3 ]]; then
        warn "could not verify the new passphrase; rolling back (removing slot $NEW_SLOT)"
        cryptsetup luksKillSlot -q "$DEVICE" "$NEW_SLOT"
        die "rolled back; the old passphrase is unchanged"
    fi
    warn "wrong passphrase, try again ($tries/3)"
done
info "New passphrase verified."

# ---------------------------------------------------------------- 3. wipe old
echo
info "Step 3/3: wipe old passphrase slot $OLD_SLOT."
info "When asked for a 'remaining passphrase', enter the NEW passphrase."
cryptsetup luksKillSlot "$DEVICE" "$OLD_SLOT" \
    || die "wiping slot $OLD_SLOT failed; both old and new passphrases currently work.
       Retry manually: sudo cryptsetup luksKillSlot $DEVICE $OLD_SLOT"

# ---------------------------------------------------------------- final check
JSON_AFTER=$(dump_json)
TABLE_AFTER=$(slot_table "$JSON_AFTER")
echo
info "Keyslots after change:"
show_table "$TABLE_AFTER"

ok=1
for s in "${TPM_SLOTS[@]}" "${REC_SLOTS[@]}"; do
    grep -q "^$s"$'\t' <<<"$TABLE_AFTER" || { warn "token slot $s is missing!"; ok=0; }
done
grep -q "^$OLD_SLOT"$'\t' <<<"$TABLE_AFTER" && { warn "old slot $OLD_SLOT still present"; ok=0; }
grep -q "^$NEW_SLOT"$'\tpassword' <<<"$TABLE_AFTER" || { warn "new slot $NEW_SLOT not found"; ok=0; }

echo
if [[ $ok -eq 1 ]]; then
    info "Done. TPM2/recovery slots unchanged; passphrase replaced."
    info "No initramfs rebuild or crypttab change is needed (passphrases are not stored there)."
    info "Next: reboot and confirm the TPM PIN prompt still unlocks the disk."
else
    die "post-change check found problems; review the table above"
fi
