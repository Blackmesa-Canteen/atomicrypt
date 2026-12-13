package sysconf

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 13, 10, 15, 30, 0, time.UTC)

const entry = "# atomicrypt 2026-12-13: key in /k\nd UUID=u none nofail,headless=true\n"

func mode(t *testing.T, p string) fs.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestAppendFileExisting(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "crypttab")
	if err := os.WriteFile(p, []byte("home UUID=x none"), 0o644); err != nil {
		t.Fatal(err)
	}
	snap, err := ReadSnapshot(p)
	if err != nil || !snap.Exists || snap.Mode != 0o644 {
		t.Fatalf("snapshot %+v %v", snap, err)
	}
	var relabelled []string
	res, err := AppendFile(p, snap, entry, now, func(x string) error { relabelled = append(relabelled, x); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if res.Backup != p+".atomicrypt-20261213T101530Z" || res.Created || res.Warning != nil {
		t.Fatalf("result %+v", res)
	}
	if b, _ := os.ReadFile(res.Backup); string(b) != "home UUID=x none" || mode(t, res.Backup) != 0o644 {
		t.Errorf("backup %q mode %o", b, mode(t, res.Backup))
	}
	if b, _ := os.ReadFile(p); string(b) != "home UUID=x none\n"+entry || mode(t, p) != 0o644 {
		t.Errorf("new content %q mode %o", b, mode(t, p))
	}
	if len(relabelled) != 2 || relabelled[1] != p {
		t.Errorf("relabelled %v", relabelled)
	}
	// No temp files left behind.
	ents, _ := os.ReadDir(dir)
	if len(ents) != 2 {
		t.Errorf("directory has %d entries", len(ents))
	}
}

func TestAppendFileNew(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "crypttab")
	snap, err := ReadSnapshot(p)
	if err != nil || snap.Exists {
		t.Fatalf("snapshot %+v %v", snap, err)
	}
	res, err := AppendFile(p, snap, entry, now, func(string) error { return errors.New("no selinux") })
	if err != nil {
		t.Fatal(err)
	}
	if res.Backup != "" || !res.Created || res.Warning == nil {
		t.Fatalf("result %+v", res)
	}
	if b, _ := os.ReadFile(p); string(b) != entry || mode(t, p) != NewFileMode {
		t.Errorf("content %q mode %o", b, mode(t, p))
	}
}

func TestAppendFileRefusesChange(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "crypttab")
	if err := os.WriteFile(p, []byte("a UUID=x none\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, _ := ReadSnapshot(p)
	if err := os.WriteFile(p, []byte("a UUID=x none\nb UUID=y none\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AppendFile(p, snap, entry, now, nil); !errors.Is(err, ErrChanged) {
		t.Fatalf("err %v, want ErrChanged", err)
	}
	if b, _ := os.ReadFile(p); strings.Contains(string(b), "atomicrypt") {
		t.Error("file changed despite refusal")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Errorf("left %d entries (backup or temp written before the check)", len(ents))
	}

	// Created by someone else after a plan that saw no file.
	q := filepath.Join(dir, "new")
	empty, _ := ReadSnapshot(q)
	if err := os.WriteFile(q, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AppendFile(q, empty, entry, now, nil); !errors.Is(err, ErrChanged) {
		t.Fatalf("err %v, want ErrChanged for a file that appeared", err)
	}
}

func TestAppendFileBackupExists(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "crypttab")
	if err := os.WriteFile(p, []byte("a UUID=x none\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(BackupName(p, now), []byte("older"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, _ := ReadSnapshot(p)
	if _, err := AppendFile(p, snap, entry, now, nil); err == nil {
		t.Fatal("overwrote an existing backup")
	}
	if b, _ := os.ReadFile(BackupName(p, now)); string(b) != "older" {
		t.Error("existing backup changed")
	}
	if b, _ := os.ReadFile(p); string(b) != "a UUID=x none\n" {
		t.Error("file changed")
	}
}

func TestReadSnapshotRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "crypttab")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSnapshot(link); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestKeysDirAndKeyfile(t *testing.T) {
	etc := t.TempDir()
	dir := filepath.Join(etc, "cryptsetup-keys.d")
	uid := os.Geteuid()

	exists, problem, err := InspectKeysDir(dir, uid)
	if err != nil || exists || problem != "" {
		t.Fatalf("missing dir: %v %q %v", exists, problem, err)
	}
	created, err := EnsureKeysDir(dir)
	if err != nil || !created || mode(t, dir) != KeysDirMode {
		t.Fatalf("created %v mode %o err %v", created, mode(t, dir), err)
	}
	if created, err := EnsureKeysDir(dir); err != nil || created {
		t.Fatalf("second ensure: %v %v", created, err)
	}
	if exists, problem, err := InspectKeysDir(dir, uid); err != nil || !exists || problem != "" {
		t.Fatalf("own dir: %v %q %v", exists, problem, err)
	}
	if _, problem, _ := InspectKeysDir(dir, uid+1); !strings.Contains(problem, "owned by uid") {
		t.Errorf("foreign owner: %q", problem)
	}
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, problem, _ := InspectKeysDir(dir, uid); !strings.Contains(problem, "writable") {
		t.Errorf("group-writable: %q", problem)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(etc, "plain")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, problem, _ := InspectKeysDir(file, uid); !strings.Contains(problem, "not a directory") {
		t.Errorf("file: %q", problem)
	}
	link := filepath.Join(etc, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, problem, _ := InspectKeysDir(link, uid); !strings.Contains(problem, "not a directory") {
		t.Errorf("symlink: %q", problem)
	}

	kf := filepath.Join(dir, "data.key")
	key := []byte{1, 2, 3, 0, 4}
	if err := WriteKeyfile(kf, key); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(kf); string(b) != string(key) || mode(t, kf) != KeyfileMode {
		t.Fatalf("key file %v mode %o", b, mode(t, kf))
	}
	if err := WriteKeyfile(kf, key); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("overwrote an existing key file: %v", err)
	}
	if b, _ := os.ReadFile(kf); string(b) != string(key) {
		t.Fatal("existing key file damaged by the refused write")
	}
	// Never through a symlink, not even a dangling one.
	sl := filepath.Join(dir, "evil.key")
	if err := os.Symlink(filepath.Join(etc, "elsewhere"), sl); err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyfile(sl, key); err == nil {
		t.Fatal("wrote through a symlink")
	}
	if _, err := os.Stat(filepath.Join(etc, "elsewhere")); err == nil {
		t.Fatal("symlink target created")
	}
	if err := os.Remove(sl); err != nil {
		t.Fatal(err)
	}

	if err := RemoveKeyfile(kf, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("empty directory created by us was kept")
	}
	// A directory with other content stays.
	if _, err := EnsureKeysDir(dir); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other.key")
	if err := os.WriteFile(other, nil, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyfile(kf, key); err != nil {
		t.Fatal(err)
	}
	if err := RemoveKeyfile(kf, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("foreign key file removed")
	}
	if _, err := os.Stat(kf); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("key file not removed")
	}
}
