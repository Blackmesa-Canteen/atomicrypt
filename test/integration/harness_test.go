//go:build integration

// Package integration drives the real atomicrypt binary (built with the
// integration hooks) through a PTY against LUKS2 image files and the real
// cryptsetup. Images live in t.TempDir(); no block device is ever touched.
package integration

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
)

var binPath string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "atomicrypt-it-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	binPath = filepath.Join(dir, "atomicrypt")
	root, err := moduleRoot()
	if err == nil {
		cmd := exec.Command("go", "build", "-buildvcs=false", "-tags", "integration", "-o", binPath, "./cmd/atomicrypt") // no VCS stamp: CI containers may not trust the checkout
		cmd.Dir = root
		var out []byte
		if out, err = cmd.CombinedOutput(); err != nil {
			err = fmt.Errorf("go build: %w\n%s", err, out)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func moduleRoot() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for d := wd; ; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return d, nil
		}
		if d == "/" {
			return "", errors.New("go.mod not found")
		}
	}
}

// ---- LUKS image helpers (real cryptsetup, image files only) ----

const cryptsetup = "/usr/sbin/cryptsetup"

func requireTools(t *testing.T) {
	t.Helper()
	for _, p := range []string{cryptsetup, "/usr/bin/systemd-cryptenroll"} {
		if _, err := os.Stat(p); err != nil {
			t.Skipf("%s not available", p)
		}
	}
}

// run executes a helper command and fails the test on error.
func run(t *testing.T, stdin []byte, name string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return out
}

// newImage creates a 32 MiB LUKS2 image with one passphrase in slot 0.
func newImage(t *testing.T, pass string) string {
	t.Helper()
	requireTools(t)
	img := filepath.Join(t.TempDir(), "disk.img")
	f, err := os.Create(img)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(32 << 20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	run(t, []byte(pass), cryptsetup, "luksFormat", "--type", "luks2",
		"--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000", "--batch-mode",
		"--key-file", "-", img)
	return img
}

// addPass adds a second passphrase using an existing one (no newline: the
// key is the exact byte string).
func addPass(t *testing.T, img, existing, nw string, slot int) {
	t.Helper()
	kf := filepath.Join(t.TempDir(), "new.key")
	if err := os.WriteFile(kf, []byte(nw), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, []byte(existing), cryptsetup, "luksAddKey", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000",
		"--key-slot", "0", "--new-key-slot", fmt.Sprint(slot), "--key-file", "-", img, kf)
}

// unlocks reports whether pass opens the volume (test only, nothing is mapped).
func unlocks(img, pass string) bool {
	cmd := exec.Command(cryptsetup, "open", "--test-passphrase", "--disable-external-tokens", "--key-file", "-", img)
	cmd.Stdin = strings.NewReader(pass)
	return cmd.Run() == nil
}

// slotKinds returns slot id -> token type ("" for plain passphrases) from the
// JSON metadata.
func dumpJSON(t *testing.T, img string) []byte {
	t.Helper()
	return run(t, nil, cryptsetup, "luksDump", "--dump-json-metadata", img)
}

// ---- PTY sessions ----

type session struct {
	t    *testing.T
	cmd  *exec.Cmd
	ptmx *os.File

	mu   sync.Mutex
	buf  bytes.Buffer
	pos  int // consumed up to here by expect
	done chan struct{}
}

// start launches atomicrypt on a PTY in line mode (--accessible).
func start(t *testing.T, state string, args ...string) *session {
	t.Helper()
	return startPTY(t, state, append([]string{"--accessible"}, args...)...)
}

// startPTY launches atomicrypt on a PTY with exactly args.
func startPTY(t *testing.T, state string, args ...string) *session {
	t.Helper()
	cmd := exec.Command(binPath, args...)
	cmd.Env = append(os.Environ(), "ATOMICRYPT_TEST_STATEDIR="+state, "TERM=xterm", "NO_COLOR=1")
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 50, Cols: 200})
	if err != nil {
		t.Fatal(err)
	}
	s := &session{t: t, cmd: cmd, ptmx: ptmx, done: make(chan struct{})}
	go func() {
		tmp := make([]byte, 4096)
		for {
			n, err := ptmx.Read(tmp)
			s.mu.Lock()
			s.buf.Write(tmp[:n])
			s.mu.Unlock()
			if err != nil {
				break
			}
		}
		close(s.done)
	}()
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		ptmx.Close()
	})
	return s
}

func (s *session) transcript() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// expect waits for re to match output not yet consumed and returns the match
// groups. It fails the test with the transcript on timeout.
func (s *session) expect(re string, timeout time.Duration) []string {
	s.t.Helper()
	rx := regexp.MustCompile(re)
	deadline := time.Now().Add(timeout)
	for {
		s.mu.Lock()
		data := s.buf.Bytes()[s.pos:]
		if loc := rx.FindSubmatchIndex(data); loc != nil {
			groups := make([]string, len(loc)/2)
			for i := range groups {
				if loc[2*i] >= 0 {
					groups[i] = string(data[loc[2*i]:loc[2*i+1]])
				}
			}
			s.pos += loc[1]
			s.mu.Unlock()
			return groups
		}
		s.mu.Unlock()
		if time.Now().After(deadline) {
			s.t.Fatalf("timeout waiting for %q; transcript:\n%s", re, s.transcript())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// send types a line (the PTY echoes or hides it as the program asks).
func (s *session) send(line string) {
	s.t.Helper()
	if _, err := s.ptmx.WriteString(line + "\r"); err != nil {
		s.t.Fatalf("send: %v\n%s", err, s.transcript())
	}
}

// wait returns the exit code once the process ended.
func (s *session) wait(timeout time.Duration) int {
	s.t.Helper()
	ch := make(chan struct{})
	// Wait's error only reports a non-zero exit; the code comes from ProcessState.
	go func() { _ = s.cmd.Wait(); close(ch) }()
	select {
	case <-ch:
	case <-time.After(timeout):
		s.t.Fatalf("timeout waiting for exit; transcript:\n%s", s.transcript())
	}
	select {
	case <-s.done:
	case <-time.After(2 * time.Second):
	}
	return s.cmd.ProcessState.ExitCode()
}

const longWait = 30 * time.Second

// runPlain runs atomicrypt without a TTY (line mode) and returns stdout,
// stderr and the exit code.
func runPlain(t *testing.T, state string, stdin string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(binPath, args...)
	cmd.Env = append(os.Environ(), "ATOMICRYPT_TEST_STATEDIR="+state)
	cmd.Stdin = strings.NewReader(stdin)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	return so.String(), se.String(), code
}
