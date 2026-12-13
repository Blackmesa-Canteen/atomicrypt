package tui

import (
	"bytes"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/exp/teatest/v2"
)

// TestProgramEndToEnd runs the model in a real Bubble Tea program: the
// dashboard draws, and the keys pick an action on the data disk.
func TestProgramEndToEnd(t *testing.T) {
	tm := teatest.NewTestModel(t, New(report(t, nil)), teatest.WithInitialTermSize(100, 30))
	teatest.WaitFor(t, tm.Output(), func(b []byte) bool {
		return bytes.Contains(b, []byte("LUKS volumes")) && bytes.Contains(b, []byte("/dev/sdb1"))
	}, teatest.WithDuration(5*time.Second))
	for _, k := range []string{"down", "enter", "down", "down", "enter"} {
		tm.Send(key(k))
	}
	m, ok := tm.FinalModel(t, teatest.WithFinalTimeout(5*time.Second)).(Model)
	if !ok {
		t.Fatal("final model has the wrong type")
	}
	want := Result{Outcome: RunAction, Action: ActAutoUnlock, Device: "/dev/sdb1"}
	if got := m.Result(); got != want {
		t.Fatalf("result %+v, want %+v", got, want)
	}
	var _ tea.Model = m
}
