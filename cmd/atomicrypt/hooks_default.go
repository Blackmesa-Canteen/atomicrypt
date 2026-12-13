//go:build !integration

package main

// hooksCompiled reports whether the test-only hooks exist in this binary.
// They are compiled out of normal builds.
const hooksCompiled = false

// loadHooks returns no hooks in a normal build, whatever the environment says.
func loadHooks() hooks { return hooks{} }
