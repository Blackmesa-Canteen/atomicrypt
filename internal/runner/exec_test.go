package runner

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

var ctx = context.Background()

func TestExitCodes(t *testing.T) {
	r, err := Exec{}.Run(ctx, Cmd{Path: "/usr/bin/true"})
	if err != nil || r.ExitCode != 0 {
		t.Fatalf("true: %v %d", err, r.ExitCode)
	}
	r, err = Exec{}.Run(ctx, Cmd{Path: "/usr/bin/false"})
	if err != nil || r.ExitCode != 1 {
		t.Fatalf("false: %v %d", err, r.ExitCode)
	}
}

func TestStartFailure(t *testing.T) {
	if _, err := (Exec{}).Run(ctx, Cmd{Path: "/nonexistent/prog"}); err == nil {
		t.Fatal("want start error")
	}
}

func TestRelativePathRefused(t *testing.T) {
	if _, err := (Exec{}).Run(ctx, Cmd{Path: "true"}); err == nil {
		t.Fatal("want error")
	}
}

func TestEnvIsolation(t *testing.T) {
	t.Setenv("SYSTEMD_TPM2_DEVICE", "x")
	t.Setenv("CRYPTSETUP_FOO", "x")
	t.Setenv("HOME", "/home/x")
	t.Setenv("TERM", "xterm-test")
	r, err := Exec{}.Run(ctx, Cmd{Path: "/usr/bin/env"})
	if err != nil || r.ExitCode != 0 {
		t.Fatal(err, r.ExitCode)
	}
	got := strings.Fields(string(r.Stdout))
	want := map[string]bool{"PATH=/usr/sbin:/usr/bin": true, "LC_ALL=C.UTF-8": true, "TERM=xterm-test": true}
	if len(got) != len(want) {
		t.Fatalf("env = %v", got)
	}
	for _, e := range got {
		if !want[e] {
			t.Errorf("unexpected env %q", e)
		}
	}
	os.Unsetenv("TERM")
	r, _ = Exec{}.Run(ctx, Cmd{Path: "/usr/bin/env"})
	if strings.Contains(string(r.Stdout), "TERM=") {
		t.Error("TERM present though unset in parent")
	}
}

func TestSecretFD3(t *testing.T) {
	secret := []byte("pass-word\x00with\nnewline-inside")
	r, err := Exec{}.Run(ctx, Cmd{Path: "/usr/bin/cat", Args: []string{"/dev/fd/3"}, Secret: secret})
	if err != nil || r.ExitCode != 0 {
		t.Fatal(err, r.ExitCode, string(r.Stderr))
	}
	if !bytes.Equal(r.Stdout, secret) {
		t.Fatalf("got %q", r.Stdout)
	}
}

func TestSecretUnreadIsNotAnError(t *testing.T) {
	big := bytes.Repeat([]byte("a"), 1<<20) // exceeds pipe buffer; child never reads
	r, err := Exec{}.Run(ctx, Cmd{Path: "/usr/bin/true", Secret: big})
	if err != nil || r.ExitCode != 0 {
		t.Fatal(err, r.ExitCode)
	}
}

func TestOutputCap(t *testing.T) {
	// 20 MiB of zeros.
	r, err := Exec{}.Run(ctx, Cmd{Path: "/usr/bin/head", Args: []string{"-c", "20971520", "/dev/zero"}})
	if err != nil || r.ExitCode != 0 {
		t.Fatal(err, r.ExitCode)
	}
	if len(r.Stdout) != maxCapture {
		t.Fatalf("len = %d, want %d", len(r.Stdout), maxCapture)
	}
}

func TestCancelledContextNotStarted(t *testing.T) {
	marker := t.TempDir() + "/m"
	c, cancel := context.WithCancel(ctx)
	cancel()
	_, err := Exec{}.Run(c, Cmd{Path: "/usr/bin/touch", Args: []string{marker}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("child was started")
	}
}

func TestTTYNoTerminal(t *testing.T) {
	devnull, _ := os.Open("/dev/null")
	defer devnull.Close()
	oldStd, oldOpen := stdFiles, openTTY
	defer func() { stdFiles, openTTY = oldStd, oldOpen }()
	stdFiles = func() [3]*os.File { return [3]*os.File{devnull, devnull, devnull} }
	openTTY = func() (*os.File, error) { return nil, errors.New("no tty") }
	for _, m := range []StdinMode{StdinTTY, StdinTTYCaptureStdout} {
		_, err := Exec{}.Run(ctx, Cmd{Path: "/usr/bin/true", Stdin: m})
		if !errors.Is(err, ErrNoTerminal) {
			t.Errorf("mode %d: err = %v", m, err)
		}
	}
}

func TestFake(t *testing.T) {
	f := NewFake()
	f.Expect("/usr/bin/x", "a", "b").Returns(Result{ExitCode: 2, Stdout: []byte("o")})
	f.ExpectMatch("any y", func(c Cmd) bool { return c.Path == "/usr/bin/y" }).
		Handler(func(c Cmd) (Result, error) { return Result{ExitCode: len(c.Secret)}, nil })
	r, err := f.Run(ctx, Cmd{Path: "/usr/bin/x", Args: []string{"a", "b"}})
	if err != nil || r.ExitCode != 2 {
		t.Fatal(err, r)
	}
	r, _ = f.Run(ctx, Cmd{Path: "/usr/bin/y", Secret: []byte("abc")})
	if r.ExitCode != 3 {
		t.Fatal(r)
	}
	if c := f.Calls(); len(c) != 2 || c[0].SecretLen != -1 || c[1].SecretLen != 3 {
		t.Fatalf("calls %+v", c)
	}
	f.AssertDone(t)

	f.Expect("/usr/bin/z")
	ft := &fakeT{}
	f.AssertDone(ft)
	if ft.n != 1 {
		t.Fatalf("want 1 failure, got %d", ft.n)
	}
	if _, err := f.Run(ctx, Cmd{Path: "/usr/bin/other"}); err == nil {
		t.Fatal("unexpected call should error")
	}
}

type fakeT struct{ n int }

func (*fakeT) Helper()                 {}
func (f *fakeT) Errorf(string, ...any) { f.n++ }
