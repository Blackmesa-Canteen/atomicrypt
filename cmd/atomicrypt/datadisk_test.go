//go:build !integration

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
)

func TestPickDataDisk(t *testing.T) {
	root := probe.LUKSDevice{Path: "/dev/a", Version: 2, UUID: "u1", IsRoot: true}
	b := probe.LUKSDevice{Path: "/dev/b", Version: 2, UUID: "u2", Mapper: "data"}
	c := probe.LUKSDevice{Path: "/dev/c", Version: 2, UUID: "u3"}
	old := probe.LUKSDevice{Path: "/dev/d", Version: 1}
	tests := []struct {
		name, pos, flag string
		devs            []probe.LUKSDevice
		want            string
		several         int
		errHas          string
	}{
		{"positional", "/dev/z", "", nil, "/dev/z", 0, ""},
		{"flag", "", "/dev/z", nil, "/dev/z", 0, ""},
		{"both equal", "/dev/z", "/dev//z", nil, "/dev/z", 0, ""},
		{"both differ", "/dev/y", "/dev/z", nil, "", 0, "differ"},
		{"option-like", "--evil", "", nil, "", 0, "invalid device"},
		{"only the system disk", "", "", []probe.LUKSDevice{root, old}, "", 0, "no LUKS2 data disk"},
		{"one data disk", "", "", []probe.LUKSDevice{root, b, old}, "/dev/b", 0, ""},
		{"several", "", "", []probe.LUKSDevice{root, b, c}, "", 2, ""},
	}
	for _, tt := range tests {
		got, several, err := pickDataDisk(tt.pos, tt.flag, tt.devs)
		if tt.errHas != "" {
			if err == nil || !strings.Contains(err.Error(), tt.errHas) {
				t.Errorf("%s: err %v, want %q", tt.name, err, tt.errHas)
			}
			continue
		}
		if err != nil || got != tt.want || len(several) != tt.several {
			t.Errorf("%s: got %q, %d candidates, %v", tt.name, got, len(several), err)
		}
		for _, d := range several {
			if d.IsRoot {
				t.Errorf("%s: system disk offered", tt.name)
			}
		}
	}
}

func TestSameDevice(t *testing.T) {
	dir := t.TempDir()
	img := filepath.Join(dir, "disk.img")
	other := filepath.Join(dir, "other.img")
	for _, p := range []string{img, other} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(dir, "by-uuid")
	if err := os.Symlink(img, link); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{img, img, true}, {link, img, true}, {other, img, false}, {filepath.Join(dir, "missing"), img, false},
		{"/dev/null", "/dev/null", true}, {"/dev/null", img, false},
	} {
		if got, err := sameDevice(c.a, c.b); err != nil || got != c.want {
			t.Errorf("sameDevice(%s, %s) = %v, %v", c.a, c.b, got, err)
		}
	}
}
