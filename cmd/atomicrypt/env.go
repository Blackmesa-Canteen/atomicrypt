package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/execute"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/ui"
)

// Fixed system paths (design §3 I7, I11, §6).
const (
	lockPath  = "/run/atomicrypt.lock"
	auditPath = "/var/log/atomicrypt.log"
)

// hooks are test-only relaxations; the zero value is a normal run. They are
// only ever filled by loadHooks in binaries built with -tags integration.
type hooks struct {
	allowNonRoot   bool
	allowContainer bool
	allowFile      bool // a regular file may stand in for a block device
	skipBinary     bool // skip the writable-binary warning
	stateDir       string
}

// paths are the state files; stateDir redirects them for tests.
type paths struct{ lock, journal, audit string }

func (h hooks) paths() paths {
	if h.stateDir == "" {
		return paths{lock: lockPath, journal: execute.DefaultJournalPath, audit: auditPath}
	}
	return paths{
		lock:    filepath.Join(h.stateDir, "atomicrypt.lock"),
		journal: filepath.Join(h.stateDir, "pending.json"),
		audit:   filepath.Join(h.stateDir, "atomicrypt.log"),
	}
}

// inContainer reports whether we run inside a container (toolbox, podman,
// docker).
func inContainer() bool {
	for _, p := range []string{"/run/.containerenv", "/.dockerenv"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// checkEnvironment applies the refusals every command shares (design I11).
func checkEnvironment(h hooks, container bool, euid int, args []string) error {
	if container && !h.allowContainer {
		return refused(ui.MsgContainer(args))
	}
	if euid != 0 && !h.allowNonRoot {
		return refused(ui.MsgNotRoot)
	}
	return nil
}

// fileMeta is what the writable check needs to know about a path.
type fileMeta struct {
	uid  uint32
	mode fs.FileMode
}

type statFunc func(path string) (fileMeta, error)

func osStat(path string) (fileMeta, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return fileMeta{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileMeta{}, errors.New("no ownership information")
	}
	return fileMeta{uid: st.Uid, mode: fi.Mode()}, nil
}

// writableIssues walks from path up to / and reports every component that a
// non-root user could modify: owned by a non-root uid, or group/other
// writable (a root-owned sticky directory such as /tmp does not count).
func writableIssues(path string, stat statFunc) []string {
	var out []string
	for p := path; ; p = filepath.Dir(p) {
		m, err := stat(p)
		if err != nil {
			out = append(out, ui.MsgWritable(p, "could not be inspected: "+err.Error()))
		} else {
			if m.uid != 0 {
				out = append(out, ui.MsgWritable(p, fmt.Sprintf(ui.ReasonOwnedByUID, m.uid)))
			}
			sticky := m.mode&fs.ModeSticky != 0 && m.mode.IsDir()
			if m.mode.Perm()&0o022 != 0 && (!sticky || m.uid != 0) {
				out = append(out, ui.MsgWritable(p, fmt.Sprintf(ui.ReasonGroupOrOther, m.mode.Perm())))
			}
		}
		if p == "/" || p == "." {
			break
		}
	}
	return out
}

// binaryWarnings checks the running executable and all its parents.
func binaryWarnings() []string {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	return writableIssues(exe, osStat)
}

// acquireLock takes the exclusive non-blocking run lock. The lock lives until
// the process exits or release is called.
func acquireLock(path string) (release func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf(ui.MsgLockFail, path, err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // G304: lock path is a fixed internal path, not user-controlled input
	if err != nil {
		return nil, fmt.Errorf(ui.MsgLockFail, path, err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, refused(fmt.Sprintf(ui.MsgLockHeld, path))
		}
		return nil, fmt.Errorf(ui.MsgLockFail, path, err)
	}
	return func() { _ = f.Close() }, nil
}

// checkBlockDevice requires dev to be a block device (a regular file only
// when the test hook allows it).
func checkBlockDevice(dev string, allowFile bool) error {
	fi, err := os.Stat(dev)
	if err != nil {
		return failed(err)
	}
	m := fi.Mode()
	switch {
	case m&fs.ModeDevice != 0 && m&fs.ModeCharDevice == 0:
		return nil
	case allowFile && m.IsRegular():
		return nil
	}
	return refused(fmt.Sprintf(ui.MsgNotBlockDevice, dev))
}
