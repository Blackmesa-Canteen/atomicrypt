//go:build integration

package main

import (
	"os"
	"path/filepath"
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
	}
}
