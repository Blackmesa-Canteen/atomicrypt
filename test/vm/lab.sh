#!/usr/bin/env bash
# lab.sh — throwaway Fedora Kinoite VM for atomicrypt end-to-end tests.
#
# Runs on the HOST as your normal user (libvirt session mode: qemu:///session,
# no root needed; networking via passt with SSH forwarded to localhost).
# From a toolbox/distrobox: host-spawn bash test/vm/lab.sh <cmd>
#
#   create    network-install the VM via kickstart (UEFI Secure Boot, vTPM 2.0,
#             20G system disk + 2G data disk, both thin-provisioned)
#   start     boot it; the LUKS prompt waits on the serial console
#             (127.0.0.1:$SERIAL_PORT), answered by test/e2e/e2e.py
#   ssh       ssh into the VM as root (localhost:$SSH_PORT)
#   save TAG / restore TAG   copy disks, UEFI vars and vTPM state (VM shut off)
#   stop      graceful shutdown;  kill = hard power-off
#   destroy   remove the VM and its disks
#
# Never touches host disks: VM storage lives in ~/.local/share/libvirt/images.

set -euo pipefail

NAME=${ATOMICRYPT_LAB_NAME:-atomicrypt-lab}
RELEASE=${ATOMICRYPT_LAB_RELEASE:-45}
LUKS_PASSPHRASE=${ATOMICRYPT_LAB_PASSPHRASE:-labpass-old}
STATE=${XDG_DATA_HOME:-$HOME/.local/share}/atomicrypt-lab
KEY=$STATE/id_lab
SERIAL_PORT=${ATOMICRYPT_LAB_SERIAL_PORT:-4555}
SSH_PORT=${ATOMICRYPT_LAB_SSH_PORT:-2222}
# Prefer a local, checksum-verified netinst ISO (network --location installs
# are fragile on flaky mirrors); fall back to the online install tree.
# A glob, not `ls | tail`: with no ISO, ls fails and pipefail + set -e would
# end the script silently, before the help or the fallback.
latest_iso() {
    local isos=("$STATE"/Fedora-Everything-netinst-x86_64-"$RELEASE"-*.iso)
    if [[ -e ${isos[0]} ]]; then printf '%s\n' "${isos[${#isos[@]}-1]}"; fi
}
ISO=${ATOMICRYPT_LAB_ISO:-$(latest_iso)}
LOCATION=${ISO:-"https://dl.fedoraproject.org/pub/fedora/linux/releases/$RELEASE/Everything/x86_64/os/"}
VIRSH=(virsh --connect qemu:///session)
HERE=$(cd "$(dirname "$0")" && pwd)

die() { echo "lab: $*" >&2; exit 1; }

case "${1:-}" in
create)
    mkdir -p "$STATE"
    [[ -f $KEY ]] || ssh-keygen -q -t ed25519 -N '' -C atomicrypt-lab -f "$KEY"
    "${VIRSH[@]}" dominfo "$NAME" >/dev/null 2>&1 && die "$NAME already exists"
    ks=$STATE/ks.cfg
    sed -e "s|@LUKS_PASSPHRASE@|$LUKS_PASSPHRASE|" \
        -e "s|@FEDORA_RELEASE@|$RELEASE|" \
        -e "s|@SSH_PUBKEY@|$(cat "$KEY.pub")|" "$HERE/ks.cfg.in" > "$ks"
    virt-install --connect qemu:///session \
        --name "$NAME" --osinfo fedora-unknown \
        --memory 4096 --vcpus 2 \
        --disk size=20,format=qcow2,bus=virtio \
        --disk size=2,format=qcow2,bus=virtio \
        --network "passt,portForward0.proto=tcp,portForward0.range0.start=$SSH_PORT,portForward0.range0.to=22" \
        --boot uefi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=yes,firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=yes \
        --tpm backend.type=emulator,backend.version=2.0,model=tpm-crb \
        --location "$LOCATION" \
        --initrd-inject "$ks" \
        --extra-args "inst.ks=file:/ks.cfg console=ttyS0,115200 inst.text" \
        --serial "tcp,host=127.0.0.1:$SERIAL_PORT,mode=bind,protocol.type=raw" \
        --graphics none --noautoconsole --wait -1
    echo "lab: install finished; VM is powered off. Next: $0 save fresh"
    ;;
start)   "${VIRSH[@]}" start "$NAME" ;;
stop)    "${VIRSH[@]}" shutdown "$NAME" ;;
kill)    "${VIRSH[@]}" destroy "$NAME" ;;
ssh)     shift; exec ssh -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
             -o LogLevel=ERROR -p "$SSH_PORT" root@127.0.0.1 "$@" ;;
save|restore)
    # Copy disks + UEFI vars + vTPM state (libvirt internal snapshots do not
    # support UEFI pflash). VM must be shut off. Uses reflinks when possible.
    tag=${2:?usage: $0 save|restore TAG}
    "${VIRSH[@]}" domstate "$NAME" | grep -q 'shut off' || die "shut the VM down first"
    uuid=$("${VIRSH[@]}" domuuid "$NAME")
    files=("$HOME/.local/share/libvirt/images/$NAME.qcow2"
           "$HOME/.local/share/libvirt/images/$NAME-1.qcow2"
           "$HOME/.config/libvirt/qemu/nvram/${NAME}_VARS.qcow2")
    tpm="$HOME/.config/libvirt/qemu/swtpm/$uuid"
    dst="$STATE/saved/$tag"
    if [[ $1 == save ]]; then
        rm -rf "$dst"; mkdir -p "$dst"
        for f in "${files[@]}"; do cp --reflink=auto --sparse=always "$f" "$dst/"; done
        cp -a "$tpm" "$dst/swtpm"
    else
        [[ -d $dst ]] || die "no saved state $tag"
        for f in "${files[@]}"; do cp --reflink=auto --sparse=always "$dst/$(basename "$f")" "$f"; done
        rm -rf "$tpm"; cp -a "$dst/swtpm" "$tpm"
    fi
    echo "lab: $1 $tag done" ;;
destroy) "${VIRSH[@]}" destroy "$NAME" 2>/dev/null || true
         "${VIRSH[@]}" undefine "$NAME" --nvram --tpm --remove-all-storage ;;
*)       sed -n '2,/^$/{s/^# \{0,1\}//;p}' "$0"; exit 1 ;;
esac
