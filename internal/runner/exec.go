package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

// maxCapture caps each captured stream so a runaway child cannot exhaust
// memory. Output beyond the cap is drained and discarded.
const maxCapture = 16 << 20

// ErrNoTerminal is returned for TTY modes when no terminal is available.
var ErrNoTerminal = errors.New("no terminal available (stdin/stdout/stderr are not terminals and /dev/tty cannot be opened)")

// Test seams for terminal discovery.
var (
	stdFiles = func() [3]*os.File { return [3]*os.File{os.Stdin, os.Stdout, os.Stderr} }
	openTTY  = func() (*os.File, error) { return os.OpenFile("/dev/tty", os.O_RDWR, 0) }
)

// minimalEnv is the complete child environment (design I11).
func minimalEnv() []string {
	env := []string{"PATH=/usr/sbin:/usr/bin", "LC_ALL=C.UTF-8"}
	if t, ok := os.LookupEnv("TERM"); ok && t != "" {
		env = append(env, "TERM="+t)
	}
	return env
}

// Exec is the real Runner. It runs programs by absolute path with a fully
// replaced environment.
//
// Cancellation: the context is only checked before the child starts. Once
// started, the child is never killed on cancellation, because cryptsetup may
// be mid-write on a LUKS header; Run waits for it to exit.
type Exec struct{}

// capWriter keeps at most maxCapture bytes and silently discards the rest
// (it still reports full writes so the child never blocks or gets EPIPE).
type capWriter struct{ buf bytes.Buffer }

func (w *capWriter) Write(p []byte) (int, error) {
	if room := maxCapture - w.buf.Len(); room > 0 {
		if len(p) < room {
			room = len(p)
		}
		w.buf.Write(p[:room])
	}
	return len(p), nil
}

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

// flushInput discards typed but unread input on a terminal.
func flushInput(f *os.File) {
	if isTerminal(f) {
		_ = unix.IoctlSetInt(int(f.Fd()), unix.TCFLSH, unix.TCIFLUSH)
	}
}

// ttyFiles returns the files to use as the child's stdin, stdout and stderr:
// the process's own streams when they are terminals, else /dev/tty. The
// returned closer releases a /dev/tty handle if one was opened.
func ttyFiles() (in, out, errf *os.File, closer func(), err error) {
	std := stdFiles()
	var tty *os.File
	pick := func(f *os.File) (*os.File, error) {
		if isTerminal(f) {
			return f, nil
		}
		if tty == nil {
			t, e := openTTY()
			if e != nil {
				return nil, fmt.Errorf("%w: %w", ErrNoTerminal, e)
			}
			tty = t
		}
		return tty, nil
	}
	closer = func() {
		if tty != nil {
			_ = tty.Close()
		}
	}
	files := [3]*os.File{}
	for i := range files {
		if files[i], err = pick(std[i]); err != nil {
			closer()
			return nil, nil, nil, nil, err
		}
	}
	return files[0], files[1], files[2], closer, nil
}

// Run implements Runner.
func (Exec) Run(ctx context.Context, c Cmd) (Result, error) {
	if !filepath.IsAbs(c.Path) {
		return Result{}, fmt.Errorf("runner: refusing non-absolute path %q", c.Path)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	// Deliberately not CommandContext: see the cancellation note on Exec.
	cmd := exec.Command(c.Path, c.Args...) //nolint:gosec // G204: argv built from fixed absolute paths and validated arguments, no shell
	cmd.Env = minimalEnv()

	var stdout, stderr *capWriter
	switch c.Stdin {
	case StdinNull:
		stdout, stderr = &capWriter{}, &capWriter{}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, stdout, stderr // nil stdin = /dev/null
	case StdinTTY:
		in, out, errf, closeTTY, err := ttyFiles()
		if err != nil {
			return Result{}, err
		}
		defer closeTTY()
		cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, errf
	case StdinTTYCaptureStdout:
		in, _, errf, closeTTY, err := ttyFiles()
		if err != nil {
			return Result{}, err
		}
		defer closeTTY()
		stdout = &capWriter{}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = in, stdout, errf
	default:
		return Result{}, fmt.Errorf("runner: unknown stdin mode %d", c.Stdin)
	}

	var wg sync.WaitGroup
	var pw *os.File
	if c.Secret != nil {
		pr, w, err := os.Pipe()
		if err != nil {
			return Result{}, fmt.Errorf("runner: pipe: %w", err)
		}
		pw = w
		cmd.ExtraFiles = []*os.File{pr} // becomes fd 3 in the child
		defer pr.Close()                // for early returns; normally closed right after Start
	}

	if c.Stdin != StdinNull {
		// Keys typed before the program shows its prompt (e.g. Enter pressed
		// while the previous step was still running) are not meant for it
		// and would be read as an empty secret.
		flushInput(cmd.Stdin.(*os.File))
	}
	if err := cmd.Start(); err != nil {
		if pw != nil {
			_ = pw.Close()
		}
		return Result{}, fmt.Errorf("runner: start %s: %w", c.Path, err)
	}
	if pw != nil {
		_ = cmd.ExtraFiles[0].Close()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer pw.Close() // child sees EOF
			// Errors (e.g. EPIPE when the child never reads) are ignored on
			// purpose; they carry no secret and the exit code tells the story.
			_, _ = pw.Write(c.Secret)
		}()
	}

	waitErr := cmd.Wait()
	wg.Wait()

	res := Result{ExitCode: cmd.ProcessState.ExitCode()}
	if stdout != nil {
		res.Stdout = stdout.buf.Bytes()
	}
	if stderr != nil {
		res.Stderr = stderr.buf.Bytes()
	}
	var exitErr *exec.ExitError
	if waitErr != nil && !errors.As(waitErr, &exitErr) {
		return res, fmt.Errorf("runner: wait %s: %w", c.Path, waitErr)
	}
	return res, nil
}
