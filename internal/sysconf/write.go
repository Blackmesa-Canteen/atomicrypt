package sysconf

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Snapshot is a config file as seen at plan time.
type Snapshot struct {
	Exists   bool
	Data     []byte
	Mode     fs.FileMode // permission bits (0 when the file does not exist)
	UID, GID int
}

// NewFileMode is the mode of a crypttab that atomicrypt creates (design §5.5).
const NewFileMode fs.FileMode = 0o600

// ErrChanged means the file changed between planning and writing.
var ErrChanged = errors.New("the file changed since the plan was made")

// ErrNotRegular means the config path exists but is not a regular file.
var ErrNotRegular = errors.New("not a regular file")

// ReadSnapshot reads path. A missing file is a snapshot with Exists false;
// anything but a regular file (a symlink, a directory) is an error, because
// replacing it by rename would change what it is.
func ReadSnapshot(path string) (Snapshot, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Snapshot{}, nil
	}
	if err != nil {
		return Snapshot{}, err
	}
	if !fi.Mode().IsRegular() {
		return Snapshot{}, fmt.Errorf("%s: %w", path, ErrNotRegular)
	}
	data, err := os.ReadFile(path) //nolint:gosec // G304: fixed config path (/etc/crypttab or /etc/fstab, test-redirectable)
	if err != nil {
		return Snapshot{}, err
	}
	s := Snapshot{Exists: true, Data: data, Mode: fi.Mode().Perm()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		s.UID, s.GID = int(st.Uid), int(st.Gid)
	}
	return s, nil
}

// same reports whether the file still has the content seen at plan time.
func (s Snapshot) same(cur Snapshot) bool {
	return s.Exists == cur.Exists && bytes.Equal(s.Data, cur.Data)
}

// BackupName returns the backup path for path at time now (UTC).
func BackupName(path string, now time.Time) string {
	return path + ".atomicrypt-" + now.UTC().Format("20060102T150405Z")
}

// AppendResult reports what AppendFile did.
type AppendResult struct {
	Backup  string // backup of the old file ("" when there was none)
	Created bool   // the file did not exist before
	// Warning is set when the new content is in place but fsyncing the
	// directory or relabelling (restorecon) failed.
	Warning error
}

// AppendFile appends add to path transactionally (design §3 I10): re-read and
// require the content seen at plan time, write a timestamped backup with the
// same mode, write the new content to a temp file in the same directory,
// fsync, rename over path, fsync the directory, then relabel (nil = skip).
// A new file gets NewFileMode. On error path is unchanged; a backup that
// was already written is left in place (it is an exact copy). Once the
// rename succeeded the change is reported as made, with later problems in
// AppendResult.Warning.
func AppendFile(path string, seen Snapshot, add string, now time.Time, relabel func(string) error) (res AppendResult, err error) {
	dir := filepath.Dir(path)
	check := func() error {
		cur, err := ReadSnapshot(path)
		if err != nil {
			return err
		}
		if !seen.same(cur) {
			return fmt.Errorf("%s: %w", path, ErrChanged)
		}
		return nil
	}
	if err := check(); err != nil {
		return res, err
	}
	mode := NewFileMode
	if seen.Exists {
		mode = seen.Mode
		res.Backup = BackupName(path, now)
		if err := writeNew(res.Backup, seen.Data, mode, seen); err != nil {
			res.Backup = ""
			return res, fmt.Errorf("writing the backup: %w", err)
		}
		if err := syncDir(dir); err != nil {
			return res, err
		}
	}

	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".atomicrypt-*.tmp")
	if err != nil {
		return res, err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err = fill(f, AppendText(seen.Data, add), mode, seen); err != nil {
		return res, err
	}
	if err = f.Close(); err != nil {
		return res, err
	}
	// Second look right before the rename narrows the window for a
	// concurrent editor; the first one ran before anything was written.
	if err = check(); err != nil {
		return res, err
	}
	if err = os.Rename(tmp, path); err != nil {
		return res, err
	}
	res.Created = !seen.Exists
	res.Warning = syncDir(dir)
	if relabel != nil {
		if res.Backup != "" {
			res.Warning = errors.Join(res.Warning, relabel(res.Backup))
		}
		res.Warning = errors.Join(res.Warning, relabel(path))
	}
	return res, nil
}

// writeNew creates path exclusively with mode and data, and fsyncs it.
func writeNew(path string, data []byte, mode fs.FileMode, owner Snapshot) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode) //nolint:gosec // G304: backup path derived from the fixed config path
	if err != nil {
		return err
	}
	if err = fill(f, data, mode, owner); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}

// fill sets mode (and, as root, the owner of an existing file), writes data
// and fsyncs.
func fill(f *os.File, data []byte, mode fs.FileMode, owner Snapshot) error {
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if owner.Exists && os.Geteuid() == 0 {
		if err := f.Chown(owner.UID, owner.GID); err != nil {
			return err
		}
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: parent directory of a fixed config path, opened read-only to fsync
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
