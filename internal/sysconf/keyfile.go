package sysconf

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// KeyfileMode is the mode of a data-disk key file (design §5.5).
const KeyfileMode fs.FileMode = 0o400

// KeysDirMode is the mode of a key directory atomicrypt creates.
const KeysDirMode fs.FileMode = 0o700

// InspectKeysDir checks the key directory before planning. exists is false
// when it is missing (it will be created). problem is non-empty when it
// exists but is unsafe to put a key into: not a directory (a symlink
// counts), not owned by wantUID, or writable by group or others.
func InspectKeysDir(dir string, wantUID int) (exists bool, problem string, err error) {
	fi, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}
	if !fi.IsDir() {
		return true, "it is not a directory", nil
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return true, "its owner cannot be determined", nil
	}
	if int(st.Uid) != wantUID {
		return true, fmt.Sprintf("it is owned by uid %d, not %d", st.Uid, wantUID), nil
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return true, fmt.Sprintf("it is writable by group or others (mode %04o)", fi.Mode().Perm()), nil
	}
	return true, "", nil
}

// EnsureKeysDir creates dir with KeysDirMode when it is missing and fsyncs
// its parent. created reports whether it did.
func EnsureKeysDir(dir string) (created bool, err error) {
	if err := os.Mkdir(dir, KeysDirMode); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return false, nil
		}
		return false, err
	}
	if err := os.Chmod(dir, KeysDirMode); err != nil { //nolint:gosec // G302: a directory needs x; 0700 is owner-only (umask-proof)
		return true, err
	}
	return true, syncDir(filepath.Dir(dir))
}

// WriteKeyfile creates path exclusively (never over an existing file or
// through a symlink) with KeyfileMode, writes key and fsyncs the file and
// its directory. On error no file is left behind. The caller zeroes key.
func WriteKeyfile(path string, key []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, KeyfileMode) //nolint:gosec // G304: path is the planned key file under the key directory
	if err != nil {
		return err
	}
	err = f.Chmod(KeyfileMode)
	if err == nil {
		_, err = f.Write(key)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	return syncDir(filepath.Dir(path))
}

// RemoveKeyfile deletes the key file and, when removeDir is set, its
// directory if it is now empty. Each removal is made durable by fsyncing
// the parent directory. A missing key file is not an error.
func RemoveKeyfile(path string, removeDir bool) error {
	dir := filepath.Dir(path)
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	if !removeDir {
		return nil
	}
	if err := os.Remove(dir); err != nil {
		var errno syscall.Errno
		if errors.As(err, &errno) && (errno == syscall.ENOTEMPTY || errno == syscall.EEXIST) {
			return nil // someone put something else there; keep it
		}
		return err
	}
	return syncDir(filepath.Dir(dir))
}
