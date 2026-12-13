package execute

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestFileJournal(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "var", "lib", "atomicrypt")
	j := FileJournal{Path: filepath.Join(dir, "pending.json")}

	if in, err := j.Read(); in != nil || err != nil {
		t.Fatalf("empty journal: %v %v", in, err)
	}
	if err := j.Clear(); err != nil {
		t.Fatalf("clear of absent record: %v", err)
	}

	want := Intent{Version: 1, Op: "tpm-enroll", Device: "/dev/vda3", UUID: "u", StepIndex: 2, StepID: "wipe-old",
		Resolved: map[string]string{"new-slot:enroll": "4"}, FinishCmd: "f", RevertCmd: "r", StartedAt: "2026-12-13T10:00:00Z"}
	if err := j.Write(want); err != nil {
		t.Fatal(err)
	}
	got, err := j.Read()
	if err != nil || !reflect.DeepEqual(*got, want) {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v %v", fi.Mode(), err)
	}
	if fi, err := os.Stat(j.Path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v %v", fi.Mode(), err)
	}

	// Overwrite atomically, no temp files left behind.
	want.StepID = "verify"
	if err := j.Write(want); err != nil {
		t.Fatal(err)
	}
	if got, _ := j.Read(); got.StepID != "verify" {
		t.Errorf("overwrite: %+v", got)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Errorf("leftover files: %v", ents)
	}

	if err := j.Clear(); err != nil {
		t.Fatal(err)
	}
	if in, err := j.Read(); in != nil || err != nil {
		t.Fatalf("after clear: %v %v", in, err)
	}
}

func TestFileJournalCorrupt(t *testing.T) {
	j := FileJournal{Path: filepath.Join(t.TempDir(), "pending.json")}
	if err := os.WriteFile(j.Path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Read(); err == nil {
		t.Fatal("corrupt record accepted")
	}
}

func TestFileJournalDefaultPath(t *testing.T) {
	if (FileJournal{}).path() != "/var/lib/atomicrypt/pending.json" {
		t.Fatal("default path")
	}
}

func TestFileJournalUnwritableDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores permissions")
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(base, 0o700)
	j := FileJournal{Path: filepath.Join(base, "sub", "pending.json")}
	if err := j.Write(Intent{}); err == nil {
		t.Fatal("write into read-only dir succeeded")
	}
}
