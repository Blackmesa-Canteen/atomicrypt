package ui

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"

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

// readHidden reads a secret line without echo. On a terminal it uses raw
// no-echo mode and honours ctx; otherwise it reads a plain line. The caller
// zeroes the result.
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
