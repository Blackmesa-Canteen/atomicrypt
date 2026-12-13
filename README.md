# atomicrypt

Safely manage LUKS2 unlock methods (passphrase, recovery key, TPM2+PIN) on Fedora Atomic and other systemd-based Linux.

[![CI](https://github.com/Blackmesa-Canteen/atomicrypt/actions/workflows/ci.yml/badge.svg)](https://github.com/Blackmesa-Canteen/atomicrypt/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Blackmesa-Canteen/atomicrypt/badge)](https://scorecard.dev/viewer/?uri=github.com/Blackmesa-Canteen/atomicrypt)
[![License](https://img.shields.io/github/license/Blackmesa-Canteen/atomicrypt)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/Blackmesa-Canteen/atomicrypt)](go.mod)
[![Release](https://img.shields.io/github/v/release/Blackmesa-Canteen/atomicrypt?include_prereleases)](https://github.com/Blackmesa-Canteen/atomicrypt/releases/latest)

**Status: pre-release, v0.1 in development.**

## Why

- **Add, verify, remove.** A new unlock method is created and proven with the secret you will really type before the old one is touched.
- **A proven human fallback.** No operation removes or replaces a method unless a passphrase or recovery key was typed successfully in the same run.
- **No home-made crypto.** It only plans, orders and verifies calls to `cryptsetup` and `systemd-cryptenroll`.
- **Fedora Atomic first.** Aware of ostree deployments, initramfs contents and boot keymaps.

## Features

- `status [--json]`: read-only report of volumes, keyslots, TPM, boot integration and findings
- `passphrase change [--generate]`: rotate the passphrase, optionally with a generated one
- `recovery add`: add a recovery key and prove it was recorded correctly
- `tpm enroll`: enroll TPM2+PIN
- `tpm change-pin`: change the TPM2 PIN
- `datadisk auto-unlock [DEVICE]`: unlock an encrypted data disk (never the system disk) at boot with a key file kept on the encrypted system disk; the passphrase keeps working, and `/etc/crypttab` is only appended to, never rewritten

## Install

Download the archive for your architecture from the [latest release](https://github.com/Blackmesa-Canteen/atomicrypt/releases/latest), then verify it before installing:

```sh
gh attestation verify --owner Blackmesa-Canteen atomicrypt_<version>_linux_amd64.tar.gz

# or, with cosign (keyless), verify the signed checksum file and check the archive against it
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/Blackmesa-Canteen/atomicrypt/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum --ignore-missing -c checksums.txt

tar xzf atomicrypt_<version>_linux_amd64.tar.gz
sudo install -m 0755 atomicrypt /usr/local/bin/
```

There is deliberately no Homebrew formula: its prefix is user-writable, which would turn a tool that runs as root into a privilege-escalation path. Install to a root-owned path only.

## Usage

```sh
sudo atomicrypt status
sudo atomicrypt passphrase change --generate
sudo atomicrypt tpm change-pin
sudo atomicrypt datadisk auto-unlock /dev/sdb1
```

Every change shows a plan first. Use `--dry-run` to only print it.

`sudo atomicrypt` with no arguments opens a full-screen dashboard over the same commands.

From a toolbox or distrobox container (atomicrypt refuses to run inside one): `host-spawn sudo atomicrypt ...`

## Safety

Read-only by default, every mutation is planned, confirmed, verified and recorded so an interrupted run can be resumed. See the [safety model](docs/design.md#3-safety-model) and the [threat model](docs/threat-model.md), including what TPM2+PIN does not protect against.

## Supported platforms

Requires LUKS2, systemd 253 or newer, and systemd-cryptsetup in the initramfs.

- **Tested end to end** (real reboots, UEFI Secure Boot, vTPM 2.0): Fedora Kinoite 45 in the VM lab (`test/vm/`, `test/e2e/`).
- **Expected to work, not yet release-tested:** the other Fedora Atomic desktops (Silverblue, Aurora, Bluefin, Bazzite) and Fedora Workstation; reports welcome.
- **Unsupported:** Ubuntu root-volume TPM2 unlock (initramfs-tools cannot use systemd TPM2 tokens).

## AI-assisted development

Much of the code was written with AI assistance. The maintainer reviews it and relies on the test suite (unit, property, fault-injection, integration, VM release gates) and the [design document](docs/design.md) rather than on trust.

## License

[Apache-2.0](LICENSE)
