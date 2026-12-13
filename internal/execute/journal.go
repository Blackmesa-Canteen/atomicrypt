package execute

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// DefaultJournalPath is where the intent record lives (design §3 I7).
const DefaultJournalPath = "/var/lib/atomicrypt/pending.json"

// FileJournal stores the intent record in one JSON file, replaced atomically.
type FileJournal struct {
	Path string // "" = DefaultJournalPath
}

func (j FileJournal) path() string {
	if j.Path == "" {
		return DefaultJournalPath
	}
	return j.Path
}

// Write stores in durably: temp file (0600) in the same directory, fsync,
// rename over the record, fsync the directory.
func (j FileJournal) Write(in Intent) (err error) {
	path := j.path()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(in, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		return err
	}
	if _, err = f.Write(append(data, '\n')); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(dir)
}

// Read returns the stored record, or nil, nil when there is none.
func (j FileJournal) Read() (*Intent, error) {
	data, err := os.ReadFile(j.path())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var in Intent
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, fmt.Errorf("intent record %s is corrupt: %w", j.path(), err)
	}
	return &in, nil
}

// Clear removes the record (no error if there is none).
func (j FileJournal) Clear() error {
	err := os.Remove(j.path())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncDir(filepath.Dir(j.path()))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
