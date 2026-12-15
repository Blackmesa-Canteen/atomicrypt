//go:build integration

package integration

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// ddEnv returns a fresh state directory and its etc/ subdirectory. The
// integration binary redirects crypttab, fstab and cryptsetup-keys.d to
// <state>/etc, so etc stands in for /etc.
func ddEnv(t *testing.T) (state, etc string) {
	t.Helper()
	state = t.TempDir()
	etc = filepath.Join(state, "etc")
	if err := os.Mkdir(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	return state, etc
}

func luksUUID(t *testing.T, img string) string {
	t.Helper()
	return strings.TrimSpace(string(run(t, nil, cryptsetup, "luksUUID", img)))
}

// keyfileOpens reports whether kf opens slot of img (nothing is mapped).
func keyfileOpens(img, kf, slot string) bool {
	return exec.Command(cryptsetup, "open", "--test-passphrase", "--disable-external-tokens",
		"--key-file", kf, "--key-slot", slot, img).Run() == nil
}

func perm(t *testing.T, p string) fs.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func noFile(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); err == nil {
		t.Fatalf("%s exists", p)
	}
}

func TestDataDiskCaseA(t *testing.T) {
	img := newImage(t, "pass")
	uuid := luksUUID(t, img)
	state, etc := ddEnv(t)
	s := start(t, state, "datadisk", "auto-unlock", img)
	s.expect(`append these lines to `+regexp.QuoteMeta(filepath.Join(etc, "crypttab")), longWait)
	confirmPlan(s)
	answer(s, "pass") // luksAddKey: any existing passphrase
	if code := s.wait(longWait); code != 0 {
		t.Fatalf("exit %d\n%s", code, s.transcript())
	}

	keys := filepath.Join(etc, "cryptsetup-keys.d")
	kf := filepath.Join(keys, "luks-"+uuid+".key")
	if perm(t, keys) != 0o700 || perm(t, kf) != 0o400 {
		t.Fatalf("modes: dir %o key %o", perm(t, keys), perm(t, kf))
	}
	key, err := os.ReadFile(kf)
	if err != nil || len(key) != 64 || strings.Count(string(key), "\x00") == 64 {
		t.Fatalf("key file: %d bytes, %v", len(key), err)
	}
	if !keyfileOpens(img, kf, "1") {
		t.Fatal("the key file does not open the new slot 1")
	}
	if !unlocks(img, "pass") {
		t.Fatal("the passphrase no longer unlocks")
	}
	ct := filepath.Join(etc, "crypttab")
	b, err := os.ReadFile(ct)
	if err != nil {
		t.Fatal(err)
	}
	want := regexp.MustCompile(`^# atomicrypt \d{4}-\d\d-\d\d: key in ` + regexp.QuoteMeta(kf) + "\n" +
		regexp.QuoteMeta("luks-"+uuid+" UUID="+uuid+" none nofail,headless=true") + "\n$")
	if !want.Match(b) || perm(t, ct) != 0o600 {
		t.Fatalf("crypttab (mode %o):\n%s", perm(t, ct), b)
	}
	if bk, _ := filepath.Glob(ct + ".atomicrypt-*"); len(bk) != 0 {
		t.Fatalf("backup of a file that did not exist: %v", bk)
	}
	noFile(t, filepath.Join(state, "pending.json"))
	out := s.transcript()
	for _, w := range []string{"luksKillSlot " + img + " 1", "rm " + kf, "rm " + ct, "/dev/mapper/luks-" + uuid + " /MOUNTPOINT auto nofail"} {
		if !strings.Contains(out, w) {
			t.Errorf("final message lacks %q", w)
		}
	}
	if log, _ := os.ReadFile(filepath.Join(state, "atomicrypt.log")); !strings.Contains(string(log), "add-keyfile") || strings.Contains(string(log), string(key)) {
		t.Error("audit log lacks the step or contains the key")
	}

	// A second run sees the new crypttab line (case B), but the key file
	// already exists, so it is refused.
	o, _, code := runPlain(t, state, "", "datadisk", "auto-unlock", img)
	if code != 2 || !strings.Contains(o, "already exists") {
		t.Fatalf("second run: exit %d\n%s", code, o)
	}
}

func TestDataDiskCaseAExistingCrypttab(t *testing.T) {
	img := newImage(t, "pass")
	uuid := luksUUID(t, img)
	state, etc := ddEnv(t)
	ct := filepath.Join(etc, "crypttab")
	orig := "root UUID=aaaa-bbbb none discard" // no trailing newline
	if err := os.WriteFile(ct, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	s := start(t, state, "--yes", "datadisk", "auto-unlock", img)
	answer(s, "pass")
	if code := s.wait(longWait); code != 0 {
		t.Fatalf("exit %d\n%s", code, s.transcript())
	}
	b, _ := os.ReadFile(ct)
	if !strings.HasPrefix(string(b), orig+"\n# atomicrypt ") || !strings.HasSuffix(string(b), "\nluks-"+uuid+" UUID="+uuid+" none nofail,headless=true\n") || perm(t, ct) != 0o644 {
		t.Fatalf("crypttab (mode %o):\n%s", perm(t, ct), b)
	}
	bk, _ := filepath.Glob(ct + ".atomicrypt-*")
	if len(bk) != 1 {
		t.Fatalf("backups %v", bk)
	}
	if ob, _ := os.ReadFile(bk[0]); string(ob) != orig || perm(t, bk[0]) != 0o644 {
		t.Fatalf("backup (mode %o): %q", perm(t, bk[0]), ob)
	}
	if !strings.Contains(s.transcript(), "mv "+bk[0]+" "+ct) {
		t.Errorf("undo does not restore the backup:\n%s", s.transcript())
	}
}

func TestDataDiskCaseB(t *testing.T) {
	img := newImage(t, "pass")
	uuid := luksUUID(t, img)
	state, etc := ddEnv(t)
	ct := filepath.Join(etc, "crypttab")
	orig := "# data disk\nvault UUID=" + uuid + " none luks\n"
	if err := os.WriteFile(ct, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	fstab := "/dev/mapper/vault /mnt/vault auto nofail 0 2\n"
	if err := os.WriteFile(filepath.Join(etc, "fstab"), []byte(fstab), 0o644); err != nil {
		t.Fatal(err)
	}
	s := start(t, state, "--device", img, "datadisk", "auto-unlock", img)
	s.expect(`line 2 has no nofail option`, longWait)
	confirmPlan(s)
	answer(s, "pass")
	if code := s.wait(longWait); code != 0 {
		t.Fatalf("exit %d\n%s", code, s.transcript())
	}
	if b, _ := os.ReadFile(ct); string(b) != orig || perm(t, ct) != 0o644 {
		t.Fatalf("crypttab changed:\n%s", b)
	}
	if bk, _ := filepath.Glob(ct + ".atomicrypt-*"); len(bk) != 0 {
		t.Fatalf("backup written although nothing changed: %v", bk)
	}
	kf := filepath.Join(etc, "cryptsetup-keys.d", "vault.key")
	if !keyfileOpens(img, kf, "1") || !unlocks(img, "pass") {
		t.Fatal("key file or passphrase does not unlock")
	}
	if strings.Contains(s.transcript(), "/MOUNTPOINT") {
		t.Error("fstab line suggested although fstab mounts the mapper")
	}
}

func TestDataDiskCaseCRefused(t *testing.T) {
	img := newImage(t, "pass")
	uuid := luksUUID(t, img)
	state, etc := ddEnv(t)
	ct := filepath.Join(etc, "crypttab")
	orig := "vault UUID=" + uuid + " /root/vault.key luks\n"
	if err := os.WriteFile(ct, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	before := string(dumpJSON(t, img))
	out, _, code := runPlain(t, state, "", "--yes", "datadisk", "auto-unlock", img)
	if code != 2 || !strings.Contains(out, "Refused") || !strings.Contains(out, ct+":1: "+strings.TrimSpace(orig)) {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if string(dumpJSON(t, img)) != before {
		t.Fatal("header changed")
	}
	if b, _ := os.ReadFile(ct); string(b) != orig {
		t.Fatal("crypttab changed")
	}
	noFile(t, filepath.Join(etc, "cryptsetup-keys.d"))
	noFile(t, filepath.Join(state, "pending.json"))
}

func TestDataDiskWrongPassphraseLeavesNothing(t *testing.T) {
	img := newImage(t, "pass")
	state, etc := ddEnv(t)
	before := string(dumpJSON(t, img))
	s := start(t, state, "datadisk", "auto-unlock", img)
	confirmPlan(s)
	answer(s, "wrong") // luksAddKey gives up after one wrong passphrase
	if code := s.wait(longWait); code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, s.transcript())
	}
	if string(dumpJSON(t, img)) != before {
		t.Fatal("header changed")
	}
	noFile(t, filepath.Join(etc, "cryptsetup-keys.d"))
	noFile(t, filepath.Join(etc, "crypttab"))
	noFile(t, filepath.Join(state, "pending.json"))
	if !strings.Contains(s.transcript(), "was deleted again") {
		t.Errorf("cleanup not reported:\n%s", s.transcript())
	}
}

func TestDataDiskDryRun(t *testing.T) {
	img := newImage(t, "pass")
	state, etc := ddEnv(t)
	out, _, code := runPlain(t, state, "", "--dry-run", "datadisk", "auto-unlock", img)
	if code != 0 || !strings.Contains(out, "Dry run") || !strings.Contains(out, "luksAddKey --disable-external-tokens --new-key-slot 1 "+img) {
		t.Fatalf("exit %d\n%s", code, out)
	}
	noFile(t, filepath.Join(etc, "cryptsetup-keys.d"))
	noFile(t, filepath.Join(etc, "crypttab"))
}
