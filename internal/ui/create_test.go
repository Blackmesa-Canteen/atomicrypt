package ui

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
)

func createPlan(t *testing.T, serial string, generate bool) *plan.Plan {
	t.Helper()
	n := probe.BlockDev{Name: "sdb", Path: "/dev/sdb", MajMin: "8:16", Type: "disk", Size: 500107862016, Model: "Samsung SSD 870", Serial: serial}
	req := plan.DataDiskCreate{
		Device:   "/dev/disk/by-id/ata-Samsung_SSD_870_S4EV",
		Generate: generate,
		Target: probe.CreateTarget{ID: "b:8:16", Found: true, Node: n, Roots: []probe.BlockDev{n},
			ByID: []string{"ata-Samsung_SSD_870_S4EV", "wwn-0x5002538e"}},
	}
	p, err := plan.Build(req, &luks.Volume{Device: req.Device}, testFacts)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRenderCreatePlanGolden(t *testing.T) {
	for _, c := range []struct {
		name     string
		serial   string
		generate bool
	}{
		{"create-typed", "S4EV", false},
		{"create-generated-no-serial", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var buf bytes.Buffer
			New(nil, &buf, false).RenderPlan(createPlan(t, c.serial, c.generate))
			got := buf.String()
			golden(t, "plan-"+c.name, got)
			for _, must := range []string{"Device to format", "no LUKS header", "500107862016 bytes (465.8 GiB)",
				"luksFormat -q --type luks2", "POINT OF NO RETURN: formatting cannot be undone", "--yes does not skip this"} {
				if !strings.Contains(got, must) {
					t.Errorf("missing %q", must)
				}
			}
			if strings.Contains(got, "\x1b[") {
				t.Error("plain rendering contains escape sequences")
			}
		})
	}
}

func TestConfirmDevice(t *testing.T) {
	serial := &plan.Create{Confirm: "S4EV", BySerial: true}
	size := &plan.Create{Confirm: "500107862016"}
	cases := []struct {
		name  string
		c     *plan.Create
		input string
		want  bool
		out   []string
	}{
		{"serial", serial, "S4EV\n", true, []string{"type its serial number", "try 1 of 3", "Device confirmed."}},
		{"serial with blanks", serial, "  S4EV \n", true, nil},
		{"serial on the third try", serial, "s4ev\nS4E\nS4EV\n", true, []string{"try 3 of 3", "does not match"}},
		{"size fallback", size, "500107862016\n", true, []string{"reports no serial number", "size in bytes"}},
		{"size in other units", size, "465.8 GiB\n500107862016 \n", true, []string{"try 2 of 3"}},
		{"three wrong tries", serial, "a\nb\nc\nS4EV\n", false, []string{"try 3 of 3", "not confirmed"}},
		{"end of input", serial, "", false, nil},
		{"empty answer", size, "\n\n\n", false, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u, out := lineUI(t, c.input)
			got, err := u.ConfirmDevice(context.Background(), "/dev/sdb", c.c)
			if err != nil || got != c.want {
				t.Fatalf("got %v, %v\n%s", got, err, out)
			}
			for _, w := range c.out {
				if !strings.Contains(out.String(), w) {
					t.Errorf("output lacks %q:\n%s", w, out)
				}
			}
			if strings.Count(out.String(), "(try ") > MaxConfirmTries {
				t.Errorf("more than %d tries:\n%s", MaxConfirmTries, out)
			}
		})
	}
	u, _ := lineUI(t, "x\n")
	if _, err := u.ConfirmDevice(context.Background(), "/dev/sdb", &plan.Create{}); err == nil {
		t.Error("empty confirmation accepted")
	}
}

func TestCreateMessages(t *testing.T) {
	var buf bytes.Buffer
	u := New(nil, &buf, false)
	u.CreateDone("/dev/sdb", "abcd")
	u.CreateInterrupted("/dev/sdb")
	s := buf.String()
	for _, w := range []string{"cryptsetup open /dev/sdb luks-abcd", "mkfs.ext4 /dev/mapper/luks-abcd", "atomicrypt datadisk auto-unlock /dev/sdb",
		"wipefs -a /dev/sdb", "atomicrypt resume --clear", "atomicrypt datadisk create /dev/sdb", "never wipes"} {
		if !strings.Contains(s, w) {
			t.Errorf("lacks %q:\n%s", w, s)
		}
	}
}

func TestHumanSize(t *testing.T) {
	for n, want := range map[uint64]string{0: "0 bytes", 1023: "1023 bytes", 1024: "1.0 KiB", 64 << 20: "64.0 MiB", 500107862016: "465.8 GiB"} {
		if got := humanSize(n); got != want {
			t.Errorf("%d: %q", n, got)
		}
	}
}
