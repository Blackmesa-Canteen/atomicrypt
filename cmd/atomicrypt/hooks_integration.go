//go:build integration

package main

import "os"

// hooksCompiled is true only in binaries built with -tags integration, which
// exist for tests on LUKS2 image files. Never ship such a binary.
const hooksCompiled = true //nolint:unused // only read by the !integration test that asserts hooks are absent

// loadHooks enables every test hook when ATOMICRYPT_TEST_STATEDIR is set and
// redirects the lock, intent record and audit log into that directory.
func loadHooks() hooks {
	dir := os.Getenv("ATOMICRYPT_TEST_STATEDIR")
	if dir == "" {
		return hooks{}
	}
	return hooks{
		allowNonRoot:   true,
		allowContainer: true,
		allowFile:      true,
		skipBinary:     true,
		stateDir:       dir,
	}
}
