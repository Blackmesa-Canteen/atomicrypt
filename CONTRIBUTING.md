# Contributing

Thanks for helping. atomicrypt changes LUKS keyslots on real machines, so the
bar is "boring and provably safe". Please read
[docs/design.md](docs/design.md) (especially section 3, the safety model) before
sending code. For anything non-trivial, open an issue first.

## Development setup

Work inside a toolbox or distrobox container (Fedora), not on the host:

```sh
toolbox create atomicrypt-dev && toolbox enter atomicrypt-dev   # or distrobox
sudo dnf install golang make cryptsetup systemd-cryptsetup \
    swtpm swtpm-tools tpm2-tools cracklib-dicts util-linux
```

Go 1.26 is required (see `go.mod`). Then:

```sh
make build         # static binary
make test          # go test -race ./...
make lint          # golangci-lint v2
make integration   # real cryptsetup on file images, swtpm for TPM tests
make fuzz          # short FuzzParse run in ./internal/luks
```

## Never test against real disks

Tests use LUKS2 **file images** and software TPMs only. The VM lab in
`test/vm/` is the only place for end-to-end boot tests. Do not point any test,
script or manual experiment at a real block device, and never paste real
passphrases, PINs or recovery keys into issues or fixtures.

## Commits and pull requests

- Sign off every commit (DCO): `git commit -s`.
- Use [Conventional Commits](https://www.conventionalcommits.org/):
  `feat(tpm): ...`, `fix(luks): ...`, `docs: ...`, `test: ...`, `ci: ...`.
- Keep commits logical and reviewable; one concern per pull request.
- Changes to the planner, executor or any argv need tests (golden argv, fault
  injection, property tests as applicable).
- CI must pass: lint, test, govulncheck, integration, CodeQL.
- GitHub Actions are pinned by full commit SHA; Renovate keeps them current.

## Code of conduct and security

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
