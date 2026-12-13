package main

import (
	"strings"
	"testing"
)

// TestDocumentedFlags pins the public CLI surface (README, design §2, e2e
// harness). A renamed flag once slipped through a "behaviour-neutral" lint
// fix; this catches that class of regression without the integration suite.
func TestDocumentedFlags(t *testing.T) {
	root := (&app{}).rootCommand()
	want := map[string][]string{
		"":                     {"device", "dry-run", "yes", "accessible"},
		"status":               {"json"},
		"passphrase change":    {"generate", "slot", "keymap-confirmed"},
		"recovery add":         {"replace"},
		"tpm enroll":           {"pcrs", "pin-mode", "expert"},
		"tpm change-pin":       {},
		"datadisk auto-unlock": {},
		"datadisk create":      {"generate", "keymap-confirmed"},
		"resume":               {"clear"},
		"version":              {},
	}
	for path, flags := range want {
		cmd := root
		if path != "" {
			c, _, err := root.Find(strings.Fields(path))
			if err != nil || c == root {
				t.Errorf("command %q not found", path)
				continue
			}
			cmd = c
		}
		for _, f := range flags {
			if cmd.Flags().Lookup(f) == nil && cmd.InheritedFlags().Lookup(f) == nil && cmd.PersistentFlags().Lookup(f) == nil {
				t.Errorf("%q: flag --%s missing", path, f)
			}
		}
	}
}
