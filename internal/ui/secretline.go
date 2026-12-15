package ui

import (
	"context"
	"errors"
	"io"
	"os"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// privateTTY is replaced in tests, where /dev/tty is not the test's terminal.
var privateTTY = PrivateTTY

const secretToggleKey = '\t'

// secretLine is the input of readToggle's prompt. Escape sequences (arrow
// keys and the like) are dropped: they cannot be part of a secret. Bytes
// removed from buf are zeroed.
type secretLine struct {
	buf  []byte
	show bool
	esc  int // 0: plain input; 1: after ESC; 2: inside a CSI or SS3 sequence
}

// key is the effect of one input byte on a secretLine.
type key int

const (
	keyNone key = iota // nothing visible changed
	keyRedraw
	keyEnter
	keyInterrupt
)

func (l *secretLine) feed(b byte) key {
	switch l.esc {
	case 1:
		l.esc = 0
		if b == '[' || b == 'O' {
			l.esc = 2
		}
		return keyNone // ESC and one more byte (alt+key): dropped
	case 2:
		if b >= 0x40 && b <= 0x7e { // final byte of the sequence
			l.esc = 0
		}
		return keyNone
	}
	switch b {
	case '\r', '\n':
		return keyEnter
	case 0x03: // ctrl+c; arrives as a byte only if the terminal has ISIG off
		return keyInterrupt
	case secretToggleKey:
		l.show = !l.show
		return keyRedraw
	case 0x7f, 0x08: // backspace, ctrl+h: drop the last UTF-8 character
		i := len(l.buf)
		for i > 0 {
			i--
			if utf8.RuneStart(l.buf[i]) {
				break
			}
		}
		zero(l.buf[i:])
		l.buf = l.buf[:i]
		return keyRedraw
	case 0x15: // ctrl+u
		zero(l.buf)
		l.buf = l.buf[:0]
		return keyRedraw
	case 0x1b:
		l.esc = 1
		return keyNone
	}
	if b < 0x20 {
		return keyNone
	}
	if len(l.buf) == cap(l.buf) { // append would leave the old array unzeroed
		grown := make([]byte, len(l.buf), 2*cap(l.buf)+64)
		copy(grown, l.buf)
		zero(l.buf)
		l.buf = grown
	}
	l.buf = append(l.buf, b)
	return keyRedraw
}

// render returns the bytes that redraw the prompt line in place. The line
// stays within width-1 cells, because a wrapped line cannot be redrawn with
// "\r"; text that does not fit is cut at the front and marked "…". The
// result may hold the secret: the caller zeroes it.
func (l *secretLine) render(prompt string, width int) []byte {
	out := make([]byte, 0, len(prompt)+len(l.buf)+16)
	out = append(out, '\r')
	out = append(out, eraseLine...)
	out = append(out, prompt...)
	avail := width - 1 - utf8.RuneCountInString(prompt)
	text := l.buf
	if n := utf8.RuneCount(text); n > avail {
		if avail < 2 {
			return out
		}
		for drop := n - (avail - 1); drop > 0; drop-- {
			_, size := utf8.DecodeRune(text)
			text = text[size:]
		}
		out = append(out, "…"...)
	}
	if l.show {
		return append(out, text...)
	}
	for range utf8.RuneCount(text) {
		out = append(out, '*')
	}
	return out
}

// readToggle reads a secret line from the terminal in, masked with '*';
// Tab shows or hides it. ISIG stays on, so ctrl+c raises SIGINT, which
// cancels ctx. The line is masked again before it returns. The caller zeroes
// the result.
//
// Keys are read from a separate handle (privateTTY): when ctx ends, closing
// it stops the pending Read, which would otherwise swallow the next key
// typed for cryptsetup. Termios and size are set through in, never through
// that handle: Fd() puts a file into blocking mode, and Close then no longer
// interrupts its Read.
func readToggle(ctx context.Context, in *os.File, out io.Writer, prompt string) ([]byte, error) {
	fd := int(in.Fd())
	saved, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	raw := *saved
	raw.Lflag &^= unix.ECHO | unix.ICANON | unix.IEXTEN
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &raw); err != nil {
		return nil, err
	}
	defer func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, saved) }()
	width, _, err := term.GetSize(fd)
	if err != nil || width <= 0 {
		width = 80
	}

	tty, closeTTY := privateTTY(in)
	type rd struct {
		b   byte
		err error
	}
	bytesIn, stop := make(chan rd), make(chan struct{})
	defer closeTTY() // runs after close(stop); ends the goroutine's pending Read
	defer close(stop)
	go func() {
		var b [1]byte
		for {
			n, err := tty.Read(b[:])
			if n == 0 && err == nil {
				continue
			}
			select {
			case bytesIn <- rd{b[0], err}:
				b[0] = 0
			case <-stop:
				b[0] = 0
				return
			}
			if err != nil {
				return
			}
		}
	}()

	l := secretLine{buf: make([]byte, 0, 128)}
	draw := func() {
		s := l.render(prompt, width)
		_, _ = out.Write(s)
		zero(s)
	}
	fail := func(err error) ([]byte, error) {
		l.show = false
		draw()
		zero(l.buf)
		return nil, err
	}
	draw()
	for {
		select {
		case <-ctx.Done():
			return fail(ctx.Err())
		case r := <-bytesIn:
			if r.err != nil {
				if errors.Is(r.err, io.EOF) && len(l.buf) > 0 {
					l.show = false
					draw()
					return l.buf, nil
				}
				return fail(r.err)
			}
			switch l.feed(r.b) {
			case keyRedraw:
				draw()
			case keyEnter:
				l.show = false
				draw()
				return l.buf, nil
			case keyInterrupt:
				return fail(context.Canceled)
			}
		}
	}
}
