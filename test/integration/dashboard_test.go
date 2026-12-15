//go:build integration

package integration

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestDashboardEmptyAndQuit starts `atomicrypt` without a subcommand on a
// terminal: the dashboard opens on the alternate screen (lsblk sees no LUKS
// device here, so it shows the empty state), q quits with exit 0, and the
// terminal is restored.
func TestDashboardEmptyAndQuit(t *testing.T) {
	s := startPTY(t, t.TempDir())
	s.expect(`No LUKS volumes found\.`, longWait)
	if lflag(t, s)&unix.ICANON != 0 {
		t.Error("dashboard is running but the terminal is not in raw mode")
	}
	if _, err := s.ptmx.WriteString("q"); err != nil {
		t.Fatal(err)
	}
	if code := s.wait(longWait); code != 0 {
		t.Fatalf("exit %d\n%s", code, s.transcript())
	}
	out := s.transcript()
	on, off := strings.Index(out, "\x1b[?1049h"), strings.LastIndex(out, "\x1b[?1049l")
	if on < 0 || off < on {
		t.Errorf("alternate screen not entered and left:\n%q", out)
	}
	if l := lflag(t, s); l&unix.ICANON == 0 || l&unix.ECHO == 0 {
		t.Errorf("terminal left in raw mode: lflag %#o", l)
	}
}

// lflag returns the local mode flags of the session's terminal.
func lflag(t *testing.T, s *session) uint32 {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(s.ptmx.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return tio.Lflag
}

// TestDashboardActionHandOff picks `passphrase change` for an image file in
// the dashboard with --dry-run: the CLI flow runs in the normal terminal,
// on a cleared screen under the command it runs (plan, dry-run notice);
// Enter returns to the dashboard, q quits. Nothing is changed.
func TestDashboardActionHandOff(t *testing.T) {
	img := newImage(t, "oldpass")
	before := dumpJSON(t, img)
	s := startPTY(t, t.TempDir(), "--device", img, "--dry-run")
	s.expect(`data disk`, longWait)
	if _, err := s.ptmx.WriteString("\r"); err != nil { // open the menu
		t.Fatal(err)
	}
	s.expect(`datadisk auto-unlock`, longWait)
	if _, err := s.ptmx.WriteString("\r"); err != nil { // run the first entry, passphrase change
		t.Fatal(err)
	}
	s.expect(`\x1b\[\?1049l`, longWait)   // left the alternate screen
	s.expect(`\x1b\[2J\x1b\[H`, longWait) // cleared it
	s.expect(`Running: atomicrypt passphrase change --device `+regexp.QuoteMeta(img)+` --dry-run`, longWait)
	s.expect(`Plan: passphrase-change on `+regexp.QuoteMeta(img), longWait)
	s.expect(`Dry run: nothing was changed\.`, longWait)
	s.expect(`Press Enter to return to the dashboard\.`, longWait)
	s.send("")
	s.expect(`\x1b\[\?1049h`, longWait) // back on the alternate screen
	s.expect(`data disk`, longWait)
	if _, err := s.ptmx.WriteString("q"); err != nil {
		t.Fatal(err)
	}
	if code := s.wait(longWait); code != 0 {
		t.Fatalf("exit %d\n%s", code, s.transcript())
	}
	if !bytes.Equal(before, dumpJSON(t, img)) {
		t.Error("the header changed during a dry run")
	}
}
