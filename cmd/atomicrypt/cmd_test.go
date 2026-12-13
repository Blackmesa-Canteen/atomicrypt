//go:build !integration

package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/execute"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
)

func TestResolveDevice(t *testing.T) {
	one := []probe.LUKSDevice{{Path: "/dev/a", Version: 2}, {Path: "/dev/b", Version: 1}}
	two := []probe.LUKSDevice{{Path: "/dev/a", Version: 2, UUID: "u1", IsRoot: true}, {Path: "/dev/c", Version: 2, Mapper: "luks-c"}}
	tests := []struct {
		name, flag string
		devs       []probe.LUKSDevice
		want       string
		errHas     string
	}{
		{"flag wins", "/dev/z", two, "/dev/z", ""},
		{"single LUKS2", "", one, "/dev/a", ""},
		{"none", "", nil, "", "--device"},
		{"ambiguous lists all", "", two, "", "/dev/c"},
		{"option-like", "--evil", nil, "", "invalid device"},
	}
	for _, tt := range tests {
		got, err := resolveDevice(tt.flag, tt.devs)
		if tt.errHas != "" {
			if err == nil || !strings.Contains(err.Error(), tt.errHas) {
				t.Errorf("%s: err %v, want containing %q", tt.name, err, tt.errHas)
			}
			continue
		}
		if err != nil || got != tt.want {
			t.Errorf("%s: got %q, %v", tt.name, got, err)
		}
	}
	_, err := resolveDevice("", two)
	if !strings.Contains(err.Error(), "/dev/a") || !strings.Contains(err.Error(), "root volume") {
		t.Errorf("ambiguity message lacks details: %v", err)
	}
}

func TestExitCodes(t *testing.T) {
	for o, want := range map[execute.Outcome]int{
		execute.Done: 0, execute.Failed: 1, execute.Aborted: 3, execute.Interrupted: 4,
	} {
		if got := outcomeCode(o); got != want {
			t.Errorf("outcome %v: %d, want %d", o, got, want)
		}
	}
	var buf bytes.Buffer
	cases := []struct {
		err  error
		want int
		msg  string
	}{
		{nil, 0, ""},
		{refused("nope"), 2, "nope"},
		{&exitErr{code: exitAborted}, 3, ""},
		{errors.New("boom"), 1, "boom"},
		{failed(errors.New("bad")), 1, "bad"},
	}
	for _, c := range cases {
		buf.Reset()
		if got := exitCode(c.err, &buf); got != c.want || !strings.Contains(buf.String(), c.msg) {
			t.Errorf("%v: code %d out %q", c.err, got, buf.String())
		}
	}
}

func TestCheckEnvironment(t *testing.T) {
	args := []string{"status"}
	var ee *exitErr
	err := checkEnvironment(hooks{}, true, 0, args)
	if !errors.As(err, &ee) || ee.code != exitRefused || !strings.Contains(ee.msg, "host-spawn sudo atomicrypt status") {
		t.Errorf("container: %v", err)
	}
	if err := checkEnvironment(hooks{}, false, 1000, args); err == nil || !strings.Contains(err.Error(), "root") {
		t.Errorf("non-root: %v", err)
	}
	if err := checkEnvironment(hooks{}, false, 0, args); err != nil {
		t.Errorf("host root: %v", err)
	}
	if err := checkEnvironment(hooks{allowContainer: true, allowNonRoot: true}, true, 1000, args); err != nil {
		t.Errorf("hooks: %v", err)
	}
}

func TestWritableIssues(t *testing.T) {
	meta := map[string]fileMeta{
		"/":                         {0, fs.ModeDir | 0o755},
		"/usr":                      {0, fs.ModeDir | 0o755},
		"/usr/local":                {0, fs.ModeDir | 0o755},
		"/usr/local/bin":            {0, fs.ModeDir | 0o755},
		"/usr/local/bin/atomicrypt": {0, 0o755},
		"/home":                     {0, fs.ModeDir | 0o755},
		"/home/u":                   {1000, fs.ModeDir | 0o755},
		"/home/u/bin":               {0, fs.ModeDir | 0o775},
		"/home/u/bin/ac":            {0, 0o755},
		"/tmp":                      {0, fs.ModeDir | fs.ModeSticky | 0o777},
		"/tmp/ac":                   {0, 0o755},
		"/opt":                      {0, fs.ModeDir | 0o755},
		"/opt/ac":                   {0, 0o777},
	}
	stat := func(p string) (fileMeta, error) {
		if m, ok := meta[p]; ok {
			return m, nil
		}
		return fileMeta{}, fs.ErrNotExist
	}
	if got := writableIssues("/usr/local/bin/atomicrypt", stat); len(got) != 0 {
		t.Errorf("clean path flagged: %v", got)
	}
	got := writableIssues("/home/u/bin/ac", stat)
	if len(got) != 2 || !strings.Contains(got[0], "/home/u/bin") || !strings.Contains(got[1], "/home/u") {
		t.Errorf("home path: %v", got)
	}
	if got := writableIssues("/tmp/ac", stat); len(got) != 0 {
		t.Errorf("root-owned sticky dir flagged: %v", got)
	}
	if got := writableIssues("/opt/ac", stat); len(got) != 1 {
		t.Errorf("world-writable file: %v", got)
	}
	if got := writableIssues("/missing/x", stat); len(got) == 0 {
		t.Error("uninspectable path must be reported")
	}
}

func TestParsePCRs(t *testing.T) {
	got, err := parsePCRs("0+7+14")
	if err != nil || len(got) != 3 || got[2] != 14 {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"", "x", "7+99", "-1", "++"} {
		if _, err := parsePCRs(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestAcquireLockExclusive(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l.lock")
	rel, err := acquireLock(p)
	if err != nil {
		t.Fatal(err)
	}
	var ee *exitErr
	if _, err := acquireLock(p); !errors.As(err, &ee) || ee.code != exitRefused {
		t.Fatalf("second lock: %v", err)
	}
	rel()
	rel2, err := acquireLock(p)
	if err != nil {
		t.Fatal(err)
	}
	rel2()
}

func TestCheckBlockDevice(t *testing.T) {
	f := filepath.Join(t.TempDir(), "img")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkBlockDevice(f, false); err == nil {
		t.Error("regular file accepted without the hook")
	}
	if err := checkBlockDevice(f, true); err != nil {
		t.Errorf("hook: %v", err)
	}
	if err := checkBlockDevice("/dev/null", true); err == nil {
		t.Error("char device accepted")
	}
}

// Test hooks must not exist in a normal build, whatever the environment says.
func TestHooksDisabledInNormalBuild(t *testing.T) {
	if hooksCompiled {
		t.Fatal("test hooks are compiled in; run without -tags integration")
	}
	t.Setenv("ATOMICRYPT_TEST_STATEDIR", t.TempDir())
	// DeepEqual: a func field equals only nil, so the image-disk hook must be absent too.
	if h := loadHooks(); !reflect.DeepEqual(h, hooks{}) || h.fakeDisk != nil {
		t.Fatalf("hooks active: %+v", h)
	}
	if p := (hooks{}).paths(); p.lock != "/run/atomicrypt.lock" || p.journal != execute.DefaultJournalPath || p.audit != "/var/log/atomicrypt.log" ||
		p.crypttab != "/etc/crypttab" || p.fstab != "/etc/fstab" || p.keysDir != "/etc/cryptsetup-keys.d" || !p.relabel {
		t.Fatalf("paths: %+v", p)
	}
}
