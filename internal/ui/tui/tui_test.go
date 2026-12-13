package tui

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/execute"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/status"
)

// updating reports whether -update (rewrite golden files) was given. The
// flag itself is registered by charmbracelet/x/exp/golden, which teatest
// imports; defining it here too would panic.
func updating() bool {
	f := flag.Lookup("update")
	return f != nil && f.Value.String() == "true"
}

func fixture(t *testing.T, name string) *luks.Volume {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "luks", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	v, err := luks.Parse("/dev/test", "11111111-2222-3333-4444-555555555555", b)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

var testFacts = probe.Facts{
	Platform: "fedora-atomic", SystemdVersion: 258, CryptsetupVersion: "2.8.1",
	TPMPresent: probe.Yes, SecureBoot: probe.Yes, DesktopKeymap: "us", BootKeymap: "us",
	BootKeymapSource: probe.KeymapFromCmdline,
	Deployments:      []probe.Deployment{{ID: "fedora:abc.0", Booted: true, SystemdVersion: 258, TPM2Support: probe.Yes}},
}

// report has a system disk (open) and a data disk (closed).
func report(t *testing.T, intent *execute.Intent) status.Report {
	t.Helper()
	vols := []status.Volume{
		{Device: "/dev/nvme0n1p3", Root: true, Vol: fixture(t, "password-tpm2-pin-recovery.json"),
			Dev: &probe.LUKSDevice{Path: "/dev/nvme0n1p3", Version: 2, IsRoot: true, Active: true, Mapper: "luks-1111"}},
		{Device: "/dev/sdb1", Vol: fixture(t, "password-only.json"),
			Dev: &probe.LUKSDevice{Path: "/dev/sdb1", Version: 2}},
	}
	return status.NewReport(testFacts, vols, intent)
}

var pending = &execute.Intent{Op: "passphrase-change", Device: "/dev/sdb1", StepID: "kill-old", StepIndex: 2}

func key(s string) tea.KeyPressMsg {
	switch s {
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "ctrl+c":
		return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	}
	r := []rune(s)[0]
	return tea.KeyPressMsg{Code: r, Text: s}
}

// press feeds keys to m and reports whether the last one ended the program.
func press(t *testing.T, m Model, keys ...string) (Model, bool) {
	t.Helper()
	var cmd tea.Cmd
	for _, k := range keys {
		var tm tea.Model
		tm, cmd = m.Update(key(k))
		m = tm.(Model)
	}
	if cmd == nil {
		return m, false
	}
	_, quit := cmd().(tea.QuitMsg)
	return m, quit
}

func sized(m Model, w, h int) Model {
	tm, _ := m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	return tm.(Model)
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name+".golden")
	if updating() {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if string(want) != got {
		t.Fatalf("%s differs from golden:\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

// screen is the view without styling: the golden files pin what the user
// reads, and prove that no meaning depends on colour or emphasis.
func screen(t *testing.T, m Model, w, h int) string {
	t.Helper()
	v := m.View()
	if !v.AltScreen {
		t.Error("dashboard must use the alternate screen")
	}
	s := ansi.Strip(v.Content)
	lines := strings.Split(s, "\n")
	if len(lines) != h {
		t.Errorf("view has %d lines, want %d", len(lines), h)
	}
	for i, l := range lines {
		if n := ansi.StringWidth(l); n != w {
			t.Errorf("line %d is %d cells wide, want %d: %q", i, n, w, l)
		}
	}
	return s + "\n"
}

func TestViewGolden(t *testing.T) {
	cases := []struct {
		name   string
		rep    status.Report
		w, h   int
		keys   []string
		expect []string
	}{
		{"system-disk", report(t, nil), 100, 32, nil, []string{"> /dev/nvme0n1p3", "system disk", "open as luks-1111", "Findings"}},
		{"data-disk", report(t, nil), 100, 32, []string{"j"}, []string{"> /dev/sdb1", "data disk", "not open"}},
		{"menu-system", report(t, nil), 100, 24, []string{"enter"}, []string{"tpm change-pin", "recovery add"}},
		{"menu-data", report(t, nil), 100, 24, []string{"down", "enter", "j"}, []string{"> passphrase change --generate", "datadisk auto-unlock"}},
		{"menu-pending", report(t, pending), 100, 24, []string{"enter"}, []string{"> resume", "only resume is offered"}},
		{"empty", status.NewReport(testFacts, nil, nil), 100, 24, []string{"enter"}, []string{"No LUKS volumes found."}},
		{"narrow", report(t, nil), 60, 30, nil, []string{"> /dev/nvme0n1p3", "more below"}},
		{"help", report(t, nil), 100, 24, []string{"?"}, []string{"ctrl+c", "only reads"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, quit := press(t, sized(New(c.rep), c.w, c.h), c.keys...)
			if quit {
				t.Fatal("program ended")
			}
			got := screen(t, m, c.w, c.h)
			golden(t, c.name, got)
			for _, e := range c.expect {
				if !strings.Contains(got, e) {
					t.Errorf("view lacks %q", e)
				}
			}
		})
	}
}

func TestMenus(t *testing.T) {
	r := report(t, nil)
	sys := Actions(r.Volumes[0], false)
	if want := []Action{ActPassphrase, ActPassphraseGenerate, ActRecoveryAdd, ActTPMEnroll, ActTPMChangePIN}; !equal(sys, want) {
		t.Errorf("system disk: %v", sys)
	}
	if got, want := Actions(r.Volumes[1], false), []Action{ActPassphrase, ActPassphraseGenerate, ActAutoUnlock}; !equal(got, want) {
		t.Errorf("data disk: %v", got)
	}
	for _, v := range r.Volumes {
		if got := Actions(v, true); !equal(got, []Action{ActResume}) {
			t.Errorf("pending intent on %s: %v", v.Device, got)
		}
	}
}

func equal(a, b []Action) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestChoices(t *testing.T) {
	cases := []struct {
		name string
		rep  status.Report
		keys []string
		want Result
	}{
		{"q quits", report(t, nil), []string{"q"}, Result{Outcome: Quit}},
		{"esc quits", report(t, nil), []string{"esc"}, Result{Outcome: Quit}},
		{"ctrl+c quits", report(t, nil), []string{"ctrl+c"}, Result{Outcome: Quit}},
		{"q quits from the menu", report(t, nil), []string{"enter", "q"}, Result{Outcome: Quit}},
		{"ctrl+c quits from help", report(t, nil), []string{"?", "ctrl+c"}, Result{Outcome: Quit}},
		{"r refreshes", report(t, nil), []string{"j", "r"}, Result{Outcome: Refresh}},
		{"empty list quits", status.NewReport(testFacts, nil, nil), []string{"enter", "j", "k", "q"}, Result{Outcome: Quit}},
		{"first action", report(t, nil), []string{"enter", "enter"},
			Result{Outcome: RunAction, Action: ActPassphrase, Device: "/dev/nvme0n1p3"}},
		{"tpm change-pin", report(t, nil), []string{"enter", "j", "j", "j", "j", "j", "j", "enter"},
			Result{Outcome: RunAction, Action: ActTPMChangePIN, Device: "/dev/nvme0n1p3"}},
		{"auto-unlock on the data disk", report(t, nil), []string{"j", "j", "enter", "down", "down", "up", "j", "enter"},
			Result{Outcome: RunAction, Action: ActAutoUnlock, Device: "/dev/sdb1"}},
		{"esc leaves the menu", report(t, nil), []string{"enter", "esc", "down", "enter", "enter"},
			Result{Outcome: RunAction, Action: ActPassphrase, Device: "/dev/sdb1"}},
		{"help closes", report(t, nil), []string{"?", "?", "enter", "j", "enter"},
			Result{Outcome: RunAction, Action: ActPassphraseGenerate, Device: "/dev/nvme0n1p3"}},
		{"resume only while pending", report(t, pending), []string{"enter", "j", "enter"},
			Result{Outcome: RunAction, Action: ActResume, Device: "/dev/nvme0n1p3"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, quit := press(t, New(c.rep), c.keys...)
			if !quit {
				t.Fatal("program did not end")
			}
			if got := m.Result(); got != c.want {
				t.Errorf("result %+v, want %+v", got, c.want)
			}
		})
	}
}

// Keys that do not end the program leave the result at its zero value.
func TestNavigationDoesNotEnd(t *testing.T) {
	for _, keys := range [][]string{{"j", "k", "up", "down"}, {"enter", "j", "esc"}, {"?", "esc"}, {"x"}} {
		if _, quit := press(t, New(report(t, nil)), keys...); quit {
			t.Errorf("%v ended the program", keys)
		}
	}
}

// Any terminal size renders without panicking, in every view.
func TestAnySize(t *testing.T) {
	for _, sz := range [][2]int{{1, 1}, {20, 8}, {40, 9}, {79, 12}, {80, 24}, {250, 70}} {
		for _, keys := range [][]string{nil, {"enter"}, {"?"}, {"j", "j", "j"}} {
			m, _ := press(t, sized(New(report(t, pending)), sz[0], sz[1]), keys...)
			if m.View().Content == "" {
				t.Errorf("%v %v: empty view", sz, keys)
			}
		}
	}
}
