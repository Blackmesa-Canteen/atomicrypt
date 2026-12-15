BINARY  := atomicrypt
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test lint integration fuzz clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o $(BINARY) ./cmd/atomicrypt

test:
	go test -race ./...

lint:
	golangci-lint run

# Uses LUKS2 file images only; never touches real disks. Needs cryptsetup
# and systemd-cryptsetup (swtpm and tpm2-tools only for the TPM tests
# planned in design §8).
integration:
	go test -tags integration ./test/integration/...

fuzz:
	go test -run '^$$' -fuzz FuzzParse -fuzztime 30s ./internal/luks

clean:
	rm -rf dist coverage.out coverage.html $(BINARY)
