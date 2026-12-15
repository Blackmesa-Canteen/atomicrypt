package ui

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"time"

	"charm.land/huh/v2"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// IsTerminal reports whether f is a terminal.
func IsTerminal(f *os.File) bool {
	return f != nil && term.IsTerminal(int(f.Fd()))
}

// UseRich reports whether the rich (huh) interface should be used: not when
// --accessible, ACCESSIBLE=1, TERM=dumb, or when stdin/stdout is not a TTY.
func UseRich(accessible bool, in, out *os.File) bool {
	if accessible || os.Getenv("ACCESSIBLE") == "1" || os.Getenv("TERM") == "dumb" {
		return false
	}
	return IsTerminal(in) && IsTerminal(out)
}

// settleDelay is how long SettleInput waits for stray keys.
var settleDelay = 500 * time.Millisecond

// SettleInput discards keys typed just after a prompt was answered and
// before an external program asks for a secret. huh's confirm accepts "y"
// without Enter, so a habitual extra Enter would otherwise reach the next
// cryptsetup prompt as an empty passphrase (an empty TPM PIN counts as a
// failed attempt), and the real secret typed after it would be echoed once
// that program has exited. A no-op unless in is a terminal.
func SettleInput(in *os.File) {
	if !IsTerminal(in) {
		return
	}
	time.Sleep(settleDelay)
	FlushInput(in)
}

// FlushInput discards terminal input that was typed but not read yet.
func FlushInput(in *os.File) {
	if IsTerminal(in) {
		_ = unix.IoctlSetInt(int(in.Fd()), unix.TCFLSH, unix.TCIFLUSH)
	}
}

// PrivateTTY returns a new handle on the controlling terminal for one
// Bubble Tea program (a huh form or the dashboard) and a function that
// closes it. Bubble Tea's input reader can outlive its program: it may stay
// blocked in a read on a shared stdin and swallow the next keys, which
// belong to the next prompt (a cryptsetup passphrase, the dashboard).
// Closing a private handle makes such a read fail instead. When in is not a
// terminal or /dev/tty cannot be opened, in itself is returned.
func PrivateTTY(in *os.File) (io.Reader, func()) {
	if !IsTerminal(in) {
		return in, func() {}
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return in, func() {}
	}
	return tty, func() { _ = tty.Close() }
}

// runForm runs a huh form on a private terminal handle (see PrivateTTY).
func (u *UI) runForm(ctx context.Context, f *huh.Form) error {
	in, done := PrivateTTY(u.In)
	defer done()
	return f.WithInput(in).RunWithContext(ctx)
}

// Settle runs SettleInput on the UI's input.
func (u *UI) Settle() { SettleInput(u.In) }

// readLine reads one line from r a byte at a time, so no input meant for a
// child program (which shares the terminal) is buffered away.
func readLine(r io.Reader) (string, error) {
	var line []byte
	var b [1]byte
	for {
		n, err := r.Read(b[:])
		if n == 1 {
			if b[0] == '\n' {
				return string(bytes.TrimRight(line, "\r")), nil
			}
			line = append(line, b[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(line) > 0 {
				return string(line), nil
			}
			return "", err
		}
	}
}

// readHidden reads a secret line without echo. On a terminal it uses
// term.ReadPassword (line mode, echo off) and honours ctx; otherwise it
// reads a plain line. The caller zeroes the result.
func readHidden(ctx context.Context, in *os.File) ([]byte, error) {
	if !IsTerminal(in) {
		var line []byte
		var b [1]byte
		for {
			n, err := in.Read(b[:])
			if n == 1 {
				if b[0] == '\n' {
					return bytes.TrimRight(line, "\r"), nil
				}
				line = append(line, b[0])
			}
			if err != nil {
				if errors.Is(err, io.EOF) && len(line) > 0 {
					return line, nil
				}
				return nil, err
			}
		}
	}
	fd := int(in.Fd())
	saved, err := term.GetState(fd)
	if err != nil {
		return nil, err
	}
	type res struct {
		b   []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		b, err := term.ReadPassword(fd)
		ch <- res{b, err}
	}()
	select {
	case r := <-ch:
		return r.b, r.err
	case <-ctx.Done():
		_ = term.Restore(fd, saved)
		return nil, ctx.Err()
	}
}
