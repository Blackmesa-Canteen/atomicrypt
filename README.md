# atomicrypt

**Change disk-encryption passphrases, TPM2 PINs and data-disk auto-unlock on Linux without locking yourself out.**

[![CI](https://github.com/Blackmesa-Canteen/atomicrypt/actions/workflows/ci.yml/badge.svg)](https://github.com/Blackmesa-Canteen/atomicrypt/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Blackmesa-Canteen/atomicrypt/badge)](https://scorecard.dev/viewer/?uri=github.com/Blackmesa-Canteen/atomicrypt)
[![License](https://img.shields.io/github/license/Blackmesa-Canteen/atomicrypt)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/Blackmesa-Canteen/atomicrypt)](go.mod)
[![Release](https://img.shields.io/github/v/release/Blackmesa-Canteen/atomicrypt?include_prereleases)](https://github.com/Blackmesa-Canteen/atomicrypt/releases/latest)

atomicrypt is a command-line tool and terminal dashboard for Linux machines encrypted with LUKS2 and booted with systemd. It is built first for Fedora Atomic desktops (Silverblue, Kinoite, Aurora, Bluefin, Bazzite).

It runs `cryptsetup` and `systemd-cryptenroll` for you. Before every change it shows you the plan. It then tests the new unlock method with the secret you will actually type, and removes the old one only after that test passes.

![Dashboard: enabling boot-time unlock for a data disk](docs/demo/dashboard.gif)

## What it does

| You want to | Command |
|---|---|
| See your encrypted disks, keyslots, TPM state and problems (read-only) | `sudo atomicrypt status` |
| Switch to a strong passphrase, typed by you or generated as easy-to-type words | `sudo atomicrypt passphrase change [--generate]` |
| Unlock at boot with the TPM2 chip plus a short PIN | `sudo atomicrypt tpm enroll` |
| Change that PIN | `sudo atomicrypt tpm change-pin` |
| Add a recovery key | `sudo atomicrypt recovery add` |
| Unlock an encrypted data disk at boot automatically | `sudo atomicrypt datadisk auto-unlock` |
| Encrypt a new, empty data disk (refuses anything that is not provably blank and unused) | `sudo atomicrypt datadisk create DEVICE` |
| Do the above from a full-screen view (except `datadisk create`, which is CLI only) | `sudo atomicrypt` |

Add `--dry-run` to any command to see the plan without changing anything.

## Why not just run cryptsetup?

You can; atomicrypt runs exactly those commands and shows each one. What it adds is the care that is easy to skip by hand:

- **Add, verify, remove.** The old passphrase or PIN is removed only after the new one has been tested in the same run.
- **You always keep a way in.** Nothing is removed unless you have typed a working passphrase or recovery key in the same run.
- **Safe to interrupt.** Each step is recorded before it runs. After a crash or power loss, `atomicrypt resume` shows exactly where it stopped.
- **Checks what happens at boot.** It warns or refuses when the boot keyboard layout cannot type your passphrase, when you pick unstable TPM measurements (PCRs), or when the TPM is close to locking you out.
- **No crypto of its own.** All keys are handled by `cryptsetup` and `systemd`.

![CLI: changing the TPM2 PIN](docs/demo/cli.gif)

## Quick start

Download the archive from the [latest release](https://github.com/Blackmesa-Canteen/atomicrypt/releases/latest), verify it, and install it to a root-owned path:

```sh
gh attestation verify --owner Blackmesa-Canteen atomicrypt_<version>_linux_amd64.tar.gz
tar xzf atomicrypt_<version>_linux_amd64.tar.gz
sudo install -m 0755 atomicrypt /usr/local/bin/

sudo atomicrypt status          # read-only: start here
```

From a toolbox or distrobox container, run it on the host: `host-spawn sudo atomicrypt ...` (it refuses to run inside a container).

<details>
<summary>Verify with cosign instead of gh</summary>

```sh
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/Blackmesa-Canteen/atomicrypt/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum --ignore-missing -c checksums.txt
```
</details>

There is deliberately no Homebrew formula: its prefix is user-writable, which would turn a tool that runs as root into a privilege-escalation path.

## Uninstall

atomicrypt is not needed at boot. Everything it set up is ordinary `cryptsetup` and systemd configuration and keeps working without it. First make sure no operation is unfinished: `sudo atomicrypt status` must not report an intent record (otherwise run `sudo atomicrypt resume`). Then:

```sh
sudo rm /usr/local/bin/atomicrypt
sudo rmdir /var/lib/atomicrypt      # refuses if an intent record is still there
sudo rm -f /var/log/atomicrypt.log  # audit log; keep it if you want the history
```

`/run/atomicrypt.lock` disappears at the next reboot. `datadisk auto-unlock` keeps a backup of the previous crypttab as `/etc/crypttab.atomicrypt-<time>`; delete it once you no longer need it.

Uninstalling does not undo changes to your disks. Passphrase, TPM2+PIN and recovery-key slots, and data-disk key files with their crypttab lines, stay in place. To remove a data disk's auto-unlock, run the undo commands that `datadisk auto-unlock` printed.

## What it does not do

- Remove encryption, wipe, partition or create file systems. The only thing it formats is a provably blank, unused disk or partition (`datadisk create`); anything else is refused.
- Edit `/etc/fstab`. `datadisk auto-unlock` only adds a line to `/etc/crypttab` and prints a suggested fstab line.
- FIDO2 keys, smart cards, signed PCR policies or `systemd-pcrlock`. Existing ones are detected and left alone.
- Manage fleets or escrow keys.

## Supported platforms

Requires LUKS2, systemd 253 or newer, and systemd-cryptsetup in the initramfs.

- **Tested end to end** (real reboots, UEFI Secure Boot, TPM 2.0): Fedora Kinoite 45 in the [VM lab](test/vm/).
- **Expected to work, not yet release-tested:** the other Fedora Atomic desktops and Fedora Workstation. Reports welcome.
- **Unsupported:** Ubuntu root-volume TPM2 unlock (initramfs-tools cannot use systemd TPM2 tokens).

**Status: early 0.x releases.** Keep a backup and a recovery key before changing a real disk.

## Documentation

- [Design and safety model](docs/design.md)
- [Threat model](docs/threat-model.md): what TPM2+PIN does and does not protect against
- [Release test records](docs/release-gates/)
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## AI-assisted development

Much of the code was written with AI assistance. The maintainer reviews it and relies on the test suite (unit, property, fault-injection, integration, VM release gates) and the [design document](docs/design.md) rather than on trust.

## License

[Apache-2.0](LICENSE)
