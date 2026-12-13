# atomicrypt threat model

Status: v0.2. Companion to [design.md](design.md) sections 3 and 11.

atomicrypt changes how a LUKS2 volume is unlocked. It does not add new
cryptography, so this document covers two things: what disk encryption with
these unlock methods can and cannot do, and what atomicrypt itself must not make
worse.

## Assets

| Asset | Why it matters |
|---|---|
| Data on the encrypted volume | Confidentiality when the machine is off |
| Access to that data | A lockout is a total loss; availability is a first-class goal |
| Passphrases, recovery keys, TPM PIN | Anyone holding one can unlock the volume (PIN: with the TPM) |
| LUKS2 header and keyslots | Define who can unlock; header backups keep old slots valid |
| Volume key (in kernel memory while unlocked) | Gives access to everything |
| Boot chain (firmware, shim, bootloader, kernel, initramfs, cmdline) | Where secrets are typed or released |
| The atomicrypt binary and its release artifacts | Runs as root |

## Attackers

| Attacker | Capability |
|---|---|
| A: opportunistic thief | Gets a powered-off machine once |
| B: remote or local unprivileged | Runs code as a normal user on a running system |
| C: evil maid | Physical access to the machine at least twice, can modify unsigned boot files |
| D: root-level attacker | Root on the running, unlocked system |
| E: advanced physical attacker | Cold-boot, bus sniffing, firmware implants |
| F: supply-chain attacker | Tampers with source, dependencies, CI or release artifacts |
| G: the user | Typos, forgotten secrets, wrong keymap, power loss mid-operation |

## In scope

- **A.** A strong passphrase and TPM2+PIN (with limited guesses) protect data on a lost or stolen powered-off machine.
- **G.** Lockouts from mistakes during key changes: add-verify-remove, a human method proven in the same run, a durable intent record, crash recovery, a TPM lockout budget, boot keymap and PCR sanity checks.
- **B, F, plaintext leftovers.** atomicrypt avoids secrets in argv, environment, files (except the data-disk key file itself, point 6), logs and core dumps; runs tools by absolute path with a reduced environment; refuses containers; warns if its binary is user-writable; ships signed, attested, reproducible-flag releases with an SBOM; flags plaintext passphrases left by GUI tools.

## Out of scope

- **D.** Root on a running system can read keyfiles, key material in memory and anything on the unlocked volume.
- **E.** Cold-boot attacks, hardware implants, malicious firmware and TPM hardware attacks.
- Coercion, shoulder surfing, keyloggers on a compromised machine.
- Flaws in `cryptsetup`, `systemd`, the kernel or the TPM; report those upstream.
- Creating or destroying encryption (`luksFormat`, `reencrypt`); FIDO2/PKCS#11 enrollment (detected and preserved only).

## Stated plainly

1. **Fedora with GRUB has an unsigned initrd and a kernel cmdline on plain `/boot`.** PCRs 0+7+14 do not measure them. An attacker with two visits (C) can replace the initrd, capture the PIN as you type it, or use it, and the TPM will unseal. TPM2+PIN raises the bar against casual theft; it is not protection against a targeted evil-maid attack on this boot chain. Mitigation: physical custody, and a strong passphrase if this attacker matters to you.
2. **The PIN is entered before the TPM evaluates PCRs.** A PIN typed into a tampered boot environment is exposed regardless of PCR state. Do not reuse the PIN anywhere else.
3. **PCR 7 is meaningful only with Secure Boot on.** atomicrypt refuses it while Secure Boot is off. **PCR 0 changes with firmware updates:** after one, TPM unlock falls back to the passphrase until you run `tpm enroll` again. Keep the passphrase working.
4. **Rotating a passphrase does not rotate the volume key.** Old header backups still open the volume with the old passphrase. Destroy old backups; re-encrypting is out of scope.
5. **Deleting a plaintext key file does not erase it** from SSD or copy-on-write storage, and older ostree deployments keep their own `/etc` copy. Only rotating the secret revokes it.
6. **Data-disk keyfiles are exactly as safe as the root volume.** Anyone who unlocks root can read the keys for the other disks (v0.2). Deleting such a key file does not revoke it (point 5); removing its keyslot (`cryptsetup luksKillSlot`) does.
7. **Secret zeroing in Go is best effort.** The runtime may copy memory before it is cleared. atomicrypt holds only generated secrets, locks memory, disables core dumps and clears buffers, but cannot guarantee that no copy exists.
8. **TPM2 proof at runtime does not prove next boot.** The verify step shows the PIN and token work now, not that PCRs will match after the next boot or update. The first reboot is the real test, and the passphrase prompt is the fallback.

## Residual risks

- A bug in atomicrypt's planner or executor could still cause a lockout. Mitigations: pure, property-tested planner, fault injection, golden argv tests, VM release gates, and the proven-human-floor invariant that no flag overrides.
- A typed passphrase can work on the desktop and fail at boot because of keymap differences. Checked and warned about, but only a test at the boot prompt proves it.
- Compromise of the maintainer's GitHub account or CI could produce malicious releases. Mitigations: pinned actions, minimal workflow permissions, provenance attestations, keyless signatures; verify them before installing.
- Generated passphrases are shown on screen (and spoken by screen readers); scrollback and shoulder surfing are the user's responsibility.

## What users should do

- Keep a recovery key and at least one passphrase you have typed at the boot prompt.
- Use a strong, unique passphrase and a PIN you use nowhere else.
- Treat TPM2+PIN as convenience plus theft resistance, not as evil-maid protection.
- Install atomicrypt only to a root-owned path, after verifying the release attestation or signature.
- Run `status` regularly and after firmware or OS updates; reboot once after `tpm enroll` or `change-pin` to confirm unlock.
- Review `status --json` before posting it publicly.
- Report vulnerabilities privately; see [SECURITY.md](../SECURITY.md).
