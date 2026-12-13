# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub Security Advisories:
<https://github.com/Blackmesa-Canteen/atomicrypt/security/advisories/new>

Do not open a public issue for security problems. Expect an acknowledgement
within 7 days. This is a single-maintainer project, so fixes are best effort,
but anything that can cause a lockout or leak a secret is prioritised.

## Scope

In scope:

- Bypasses of the safety invariants in [docs/design.md](docs/design.md) section 3
  (for example removing the last proven human unlock method).
- Leaking secrets (passphrases, PINs, recovery keys, generated keys) through
  argv, environment, files, logs or core dumps.
- Privilege escalation through the binary, its environment handling, or its
  release and install path.
- Tampering with release artifacts or their signatures and attestations.

Out of scope: see [docs/threat-model.md](docs/threat-model.md), for example root
on the running system, cold-boot attacks, malicious firmware, and the known
limits of TPM2+PIN with an unsigned boot chain. Vulnerabilities in
`cryptsetup`, `systemd` or the TPM should be reported upstream.

## Supported versions

Only the latest released version receives fixes. While the project is
pre-release (before v0.1.0) there are no supported versions.
