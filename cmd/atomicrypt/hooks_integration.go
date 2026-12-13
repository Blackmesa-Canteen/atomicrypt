//go:build integration

package main

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
)

// hooksCompiled is true only in binaries built with -tags integration, which
// exist for tests on LUKS2 image files. Never ship such a binary.
const hooksCompiled = true //nolint:unused // only read by the !integration test that asserts hooks are absent

// loadHooks enables every test hook when ATOMICRYPT_TEST_STATEDIR is set and
// redirects the lock, intent record and audit log into that directory. /etc
// (crypttab, fstab, cryptsetup-keys.d) is redirected to
// ATOMICRYPT_TEST_ETCDIR, or to <statedir>/etc when that is unset, so a test
// binary never writes the real /etc.
func loadHooks() hooks {
	dir := os.Getenv("ATOMICRYPT_TEST_STATEDIR")
	if dir == "" {
		return hooks{}
	}
	etc := os.Getenv("ATOMICRYPT_TEST_ETCDIR")
	if etc == "" {
		etc = filepath.Join(dir, "etc")
	}
	return hooks{
		allowNonRoot:   true,
		allowContainer: true,
		allowFile:      true,
		skipBinary:     true,
		stateDir:       dir,
		etcDir:         etc,
		fakeDisk:       imageDisk,
	}
}

// imageDisk describes a regular image file as an unused whole disk for
// datadisk create. Its serial is ATOMICRYPT_TEST_SERIAL (unset: none, so
// the size in bytes is typed instead). wipefs and blkid still examine the
// real file.
func imageDisk(path string) (probe.BlockDev, bool) {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return probe.BlockDev{}, false
	}
	return probe.BlockDev{
		Name:   filepath.Base(path),
		Path:   path,
		Type:   "disk",
		RO:     unix.Access(path, unix.W_OK) != nil,
		Size:   uint64(fi.Size()), //nolint:gosec // G115: a file size is never negative
		Model:  "atomicrypt test image",
		Serial: os.Getenv("ATOMICRYPT_TEST_SERIAL"),
	}, true
}
