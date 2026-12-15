package ui

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

func feedAll(l *secretLine, s string) (last key) {
	for i := range len(s) {
		last = l.feed(s[i])
	}
	return last
}

func TestSecretLineEditing(t *testing.T) {
	cases := []struct {
		in, want string
		show     bool
	}{
		{"abc", "abc", false},
		{"abc\x7f", "ab", false},          // backspace
		{"abc\x08\x08", "a", false},       // ctrl+h
		{"abc\x15de", "de", false},        // ctrl+u clears
		{"ab\tc", "abc", true},            // Tab shows
		{"ab\t\tc", "abc", false},         // Tab again hides
		{"a\x1b[Db\x1bOAc", "abc", false}, // arrow keys dropped
		{"a\x1b[1;5Cb", "ab", false},      // ctrl+arrow dropped
		{"a\x1bxb", "ab", false},          // alt+x dropped
		{"a\x01\x04b", "ab", false},       // other control keys ignored
		{"\x7f\x7fa", "a", false},         // backspace on empty line
		{"é\x7fa", "a", false},            // backspace drops a whole character
	}
	for _, c := range cases {
		var l secretLine
		feedAll(&l, c.in)
		if string(l.buf) != c.want || l.show != c.show {
			t.Errorf("%q: got %q show=%v, want %q show=%v", c.in, l.buf, l.show, c.want, c.show)
		}
	}
	var l secretLine
	if k := feedAll(&l, "ab\r"); k != keyEnter || string(l.buf) != "ab" {
		t.Errorf("Enter: %v %q", k, l.buf)
	}
	if k := l.feed(0x03); k != keyInterrupt {
		t.Errorf("ctrl+c: %v", k)
	}
}

// Growing the buffer must not leave an unzeroed copy behind.
func TestSecretLineGrowZeroesOldBuffer(t *testing.T) {
	l := secretLine{buf: make([]byte, 0, 4)}
	old := l.buf[:4]
	feedAll(&l, "abcde")
	if string(l.buf) != "abcde" || !bytes.Equal(old, make([]byte, 4)) {
		t.Fatalf("buf %q, old backing array %q", l.buf, old)
	}
}

func TestSecretLineRender(t *testing.T) {
	const p = "Type it back (try 1 of 3): " // 27 cells
	head := "\r" + eraseLine + p
	l := secretLine{buf: []byte("kfth rxvb")}
	if got := string(l.render(p, 80)); got != head+"*********" {
		t.Errorf("masked: %q", got)
	}
	l.show = true
	if got := string(l.render(p, 80)); got != head+"kfth rxvb" {
		t.Errorf("shown: %q", got)
	}
	// Nine words do not fit 80 columns after the prompt: only the end is
	// drawn, and the line never reaches the last column (no wrap).
	l.buf = []byte("shrug fence street keg truce subdued rupture seventh greeter")
	got := string(l.render(p, 80))
	if !strings.HasPrefix(got, head+"…") || !strings.HasSuffix(got, "seventh greeter") {
		t.Errorf("long shown: %q", got)
	}
	if cells := len([]rune(strings.TrimPrefix(got, "\r"+eraseLine))); cells != 79 {
		t.Errorf("long line is %d cells, want 79", cells)
	}
	l.show = false
	if got := string(l.render(p, 80)); got != head+"…"+strings.Repeat("*", 79-27-1) {
		t.Errorf("long masked: %q", got)
	}
	if got := string(l.render(p, 20)); got != head { // no room at all
		t.Errorf("narrow: %q", got)
	}
}

// ptyUI opens a pseudo-terminal: the UI reads from its terminal side, the
// test types into the controller side. readToggle's private handle is a
// second handle on the same pseudo-terminal.
func ptyUI(t *testing.T) (ctl *os.File, tty *os.File, out *syncBuf) {
	t.Helper()
	ctl, tty, err := pty.Open()
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	t.Cleanup(func() { ctl.Close(); tty.Close() })
	name := tty.Name()
	old := privateTTY
	privateTTY = func(*os.File) (io.Reader, func()) {
		f, err := os.OpenFile(name, os.O_RDWR, 0)
		if err != nil {
			t.Error(err)
			return tty, func() {}
		}
		return f, func() { f.Close() }
	}
	t.Cleanup(func() { privateTTY = old })
	return ctl, tty, &syncBuf{}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestReadToggleOnTerminal(t *testing.T) {
	ctl, tty, out := ptyUI(t)
	type res struct {
		b   []byte
		err error
	}
	done := make(chan res, 1)
	go func() {
		b, err := readToggle(context.Background(), tty, out, "> ")
		done <- res{b, err}
	}()
	// Typed hidden, shown with Tab, corrected, hidden again, then Enter.
	for _, s := range []string{"sec", "\t", "x\x7f", "ret", "\t", "\r"} {
		if _, err := ctl.WriteString(s); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case r := <-done:
		if r.err != nil || string(r.b) != "secret" {
			t.Fatalf("got %q, %v", r.b, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("readToggle did not return")
	}
	s := out.String()
	if !strings.Contains(s, "> ***") || !strings.Contains(s, "> secx") || !strings.Contains(s, "> secret") {
		t.Errorf("drawing lacks the masked or shown states: %q", s)
	}
	if last := s[strings.LastIndex(s, "\r"):]; last != "\r"+eraseLine+"> ******" {
		t.Errorf("the line is not masked again at the end: %q", last)
	}
	if st, err := getTermios(tty); err != nil || st&echoFlags != echoFlags {
		t.Errorf("terminal not restored: lflag %#x, %v", st, err)
	}
}

func TestReadToggleCancel(t *testing.T) {
	ctl, tty, out := ptyUI(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := readToggle(ctx, tty, out, "> ")
		done <- err
	}()
	if _, err := ctl.WriteString("se\t"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("readToggle ignored the cancellation")
	}
	s := out.String()
	if last := s[strings.LastIndex(s, "\r"):]; last != "\r"+eraseLine+"> **" {
		t.Errorf("the shown text was left on screen: %q", last)
	}
}

const echoFlags = unix.ECHO | unix.ICANON

func getTermios(f *os.File) (uint32, error) {
	st, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	if err != nil {
		return 0, err
	}
	return st.Lflag, nil
}
