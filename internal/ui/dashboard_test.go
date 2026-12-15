package ui

import (
	"bytes"
	"strings"
	"testing"
)

// An action starts on a cleared screen, under the command it runs, so the
// output of an earlier action is not mistaken for it.
func TestBeginActionClearsAndNamesCommand(t *testing.T) {
	var buf bytes.Buffer
	New(nil, &buf, true).BeginAction("atomicrypt passphrase change --device /dev/x")
	s := buf.String()
	if !strings.HasPrefix(s, clearScreen) {
		t.Errorf("screen not cleared first: %q", s)
	}
	for _, want := range []string{"Running: atomicrypt passphrase change --device /dev/x", MsgDashReading} {
		if !strings.Contains(s, want) {
			t.Errorf("output lacks %q: %q", want, s)
		}
	}
}

func TestReadingIsErasedInRichMode(t *testing.T) {
	var buf bytes.Buffer
	done := New(nil, &buf, true).Reading()
	if buf.String() != MsgDashReading {
		t.Fatalf("got %q", buf.String())
	}
	done()
	if want := MsgDashReading + "\r" + eraseLine; buf.String() != want {
		t.Errorf("got %q, want %q", buf.String(), want)
	}

	buf.Reset()
	New(nil, &buf, false).Reading()()
	if buf.String() != MsgDashReading+"\n" || strings.Contains(buf.String(), "\x1b") {
		t.Errorf("line mode: %q", buf.String())
	}
}
