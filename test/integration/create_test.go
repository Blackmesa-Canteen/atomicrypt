//go:build integration

package integration

import (
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// blankImage creates a sparse, all-zero 64 MiB image file (the smallest
// size datadisk create accepts). The integration binary describes a
// regular file as an unused whole disk; wipefs and blkid examine it for
// real.
func blankImage(t *testing.T) string {
	t.Helper()
	requireTools(t)
	img := filepath.Join(t.TempDir(), "blank.img")
	f, err := os.Create(img)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(64 << 20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return img
}

func digest(t *testing.T, img string) string {
	t.Helper()
	f, err := os.Open(img)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return string(h.Sum(nil))
}

// onlySlot0 requires a LUKS2 header with exactly keyslot 0 and no tokens.
func onlySlot0(t *testing.T, img string) {
	t.Helper()
	var md struct {
		Keyslots map[string]json.RawMessage `json:"keyslots"`
		Tokens   map[string]json.RawMessage `json:"tokens"`
	}
	if err := json.Unmarshal(dumpJSON(t, img), &md); err != nil {
		t.Fatal(err)
	}
	if _, ok := md.Keyslots["0"]; !ok || len(md.Keyslots) != 1 || len(md.Tokens) != 0 {
		t.Fatalf("want exactly keyslot 0 and no tokens, got %d keyslots, %d tokens", len(md.Keyslots), len(md.Tokens))
	}
}

const testSerial = "ATOMICRYPT-TEST-0042"

func TestCreateTyped(t *testing.T) {
	img := blankImage(t)
	state, _ := ddEnv(t)
	t.Setenv("ATOMICRYPT_TEST_SERIAL", testSerial)
	s := start(t, state, "datadisk", "create", img)
	s.expect(`serial:\s+`+testSerial, longWait)
	confirmPlan(s)
	s.expect(`type its serial number`, longWait)
	s.send(testSerial)
	answer(s, "data-pass-1", "data-pass-1") // luksFormat: new passphrase twice
	answer(s, "data-pass-1")                // verify
	if code := s.wait(longWait); code != 0 {
		t.Fatalf("exit %d\n%s", code, s.transcript())
	}
	onlySlot0(t, img)
	if !unlocks(img, "data-pass-1") {
		t.Fatal("the passphrase does not unlock the new volume")
	}
	noFile(t, filepath.Join(state, "pending.json"))
	out := s.transcript()
	uuid := luksUUID(t, img)
	for _, w := range []string{"cryptsetup open " + img + " luks-" + uuid, "mkfs.ext4 /dev/mapper/luks-" + uuid, "atomicrypt datadisk auto-unlock " + img} {
		if !strings.Contains(out, w) {
			t.Errorf("final message lacks %q", w)
		}
	}
	if log, _ := os.ReadFile(filepath.Join(state, "atomicrypt.log")); !strings.Contains(string(log), "luksFormat -q --type luks2 --verify-passphrase "+img) {
		t.Errorf("audit log lacks the format argv:\n%s", log)
	}
}

func TestCreateGenerated(t *testing.T) {
	img := blankImage(t)
	state, _ := ddEnv(t)
	s := start(t, state, "datadisk", "create", "--generate", "--keymap-confirmed", img)
	s.expect(`serial:\s+\(none reported\)`, longWait)
	confirmPlan(s)
	s.expect(`type its size in bytes`, longWait)
	s.send("67108864")
	shown := s.expect(`BEGIN NEW SECRET[^\r\n]*\r\n(`+wordsRE+`)\r\n`, longWait)[1]
	s.expect(`Type it back \(try 1 of 3\): `, longWait)
	s.send(shown)
	answer(s, shown) // verify: the only external prompt
	if code := s.wait(longWait); code != 0 {
		t.Fatalf("exit %d\n%s", code, s.transcript())
	}
	onlySlot0(t, img)
	if !unlocks(img, shown) {
		t.Fatal("the generated passphrase does not unlock the new volume")
	}
	if b, _ := os.ReadFile(filepath.Join(state, "atomicrypt.log")); strings.Contains(string(b), shown) {
		t.Fatal("secret leaked into the audit log")
	}
	noFile(t, filepath.Join(state, "pending.json"))
}

// refuseCreate requires `datadisk create` to refuse img (exit 2) with all
// of want in its output and to leave every byte of it unchanged.
func refuseCreate(t *testing.T, img string, want ...string) {
	t.Helper()
	before := digest(t, img)
	state, _ := ddEnv(t)
	out, se, code := runPlain(t, state, "", "--yes", "datadisk", "create", img)
	if code != 2 {
		t.Fatalf("exit %d, want 2\n%s%s", code, out, se)
	}
	for _, w := range want {
		if !strings.Contains(out+se, w) {
			t.Errorf("output lacks %q:\n%s%s", w, out, se)
		}
	}
	if digest(t, img) != before {
		t.Fatal("the image changed")
	}
	noFile(t, filepath.Join(state, "pending.json"))
}

func TestCreateRefusesLUKS(t *testing.T) {
	img := blankImage(t)
	run(t, []byte("pass"), cryptsetup, "luksFormat", "--type", "luks2",
		"--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000", "--batch-mode", "--key-file", "-", img)
	refuseCreate(t, img, "is not blank", "crypto_LUKS")
}

func TestCreateRefusesSignatures(t *testing.T) {
	type tool struct {
		name string
		path string
		args []string
		sig  string
	}
	tools := []tool{
		{"ext4", "/usr/sbin/mkfs.ext4", []string{"-q", "-F"}, "ext4"},
		{"swap", "/usr/sbin/mkswap", nil, "swap"},
	}
	ran := 0
	for _, tl := range tools {
		t.Run(tl.name, func(t *testing.T) {
			if _, err := os.Stat(tl.path); err != nil {
				t.Skipf("%s not available", tl.path)
			}
			img := blankImage(t)
			run(t, nil, tl.path, append(tl.args, img)...)
			ran++
			refuseCreate(t, img, "is not blank", tl.sig)
		})
	}
	t.Run("partition table", func(t *testing.T) {
		const sfdisk = "/usr/sbin/sfdisk"
		if _, err := os.Stat(sfdisk); err != nil {
			t.Skipf("%s not available", sfdisk)
		}
		img := blankImage(t)
		run(t, []byte("label: gpt\n,,L\n"), sfdisk, "--quiet", img)
		ran++
		refuseCreate(t, img, "is not blank", "gpt")
	})
	if ran == 0 {
		t.Skip("no tool to write a signature is available")
	}
}

func TestCreateRefusesDeviceFlag(t *testing.T) {
	img := blankImage(t)
	before := digest(t, img)
	state, _ := ddEnv(t)
	// Refused even when --device names the same image.
	out, _, code := runPlain(t, state, "", "--device", img, "datadisk", "create", img)
	if code != 2 || !strings.Contains(out, "does not take --device") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if digest(t, img) != before {
		t.Fatal("the image changed")
	}
}

func TestCreateWrongSerialChangesNothing(t *testing.T) {
	img := blankImage(t)
	before := digest(t, img)
	state, _ := ddEnv(t)
	t.Setenv("ATOMICRYPT_TEST_SERIAL", testSerial)
	s := start(t, state, "--yes", "datadisk", "create", img) // --yes skips only the plan confirmation
	for i := 1; i <= 3; i++ {
		s.expect(`type its serial number as shown in the plan \(try `+regexp.QuoteMeta(string(rune('0'+i)))+` of 3\)`, longWait)
		s.send("WRONG-SERIAL")
	}
	if code := s.wait(longWait); code != 3 {
		t.Fatalf("exit %d, want 3\n%s", code, s.transcript())
	}
	if digest(t, img) != before {
		t.Fatal("the image changed")
	}
	noFile(t, filepath.Join(state, "pending.json"))
	if strings.Contains(s.transcript(), "NEXT PROMPT") {
		t.Fatal("an external program was started")
	}
}

func TestCreateDryRunChangesNothing(t *testing.T) {
	img := blankImage(t)
	before := digest(t, img)
	state, _ := ddEnv(t)
	out, _, code := runPlain(t, state, "", "--dry-run", "datadisk", "create", img)
	if code != 0 || !strings.Contains(out, "Dry run") || !strings.Contains(out, "cryptsetup luksFormat -q --type luks2 --verify-passphrase "+img) ||
		!strings.Contains(out, "POINT OF NO RETURN") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if strings.Contains(out, "type its") {
		t.Fatal("dry run asked for the device confirmation")
	}
	if digest(t, img) != before {
		t.Fatal("the image changed")
	}
	noFile(t, filepath.Join(state, "pending.json"))
}

func TestCreateVerifyFailsThenResume(t *testing.T) {
	img := blankImage(t)
	state, _ := ddEnv(t)
	s := start(t, state, "--yes", "datadisk", "create", img)
	s.expect(`type its size in bytes`, longWait)
	s.send("67108864")
	answer(s, "data-pass-1", "data-pass-1")
	for range 3 {
		answer(s, "not-the-passphrase")
	}
	if code := s.wait(longWait); code != 4 {
		t.Fatalf("exit %d, want 4\n%s", code, s.transcript())
	}
	if !strings.Contains(s.transcript(), "wipefs -a "+img) {
		t.Errorf("no start-over advice:\n%s", s.transcript())
	}
	if _, err := os.Stat(filepath.Join(state, "pending.json")); err != nil {
		t.Fatal("intent record not kept")
	}
	onlySlot0(t, img)
	out, _, code := runPlain(t, state, "", "resume")
	if code != 0 || !strings.Contains(out, "datadisk-create") || !strings.Contains(out, "wipefs -a "+img) {
		t.Fatalf("resume exit %d\n%s", code, out)
	}
	// Nothing new starts while the record exists.
	out, se, code := runPlain(t, state, "", "--dry-run", "datadisk", "create", img)
	if code != 2 || !strings.Contains(out+se, "atomicrypt resume") {
		t.Fatalf("exit %d\n%s%s", code, out, se)
	}
	if exec.Command(cryptsetup, "isLuks", img).Run() != nil {
		t.Fatal("header vanished")
	}
}

// In rich mode the confirmation is one huh input that reports a wrong
// answer inline; three wrong answers abort with nothing written.
func TestCreateRichConfirmWrongSerial(t *testing.T) {
	img := blankImage(t)
	before := digest(t, img)
	state, _ := ddEnv(t)
	t.Setenv("ATOMICRYPT_TEST_SERIAL", testSerial)
	s := startPTY(t, state, "--yes", "datadisk", "create", img)
	s.expect(`Type the serial number of [^\r\n]* \(3 tries\)`, longWait)
	s.expect(`enter submit`, longWait)
	for i := 1; i <= 3; i++ {
		s.typeSlowly("X")
		if i < 3 {
			s.expect(`does not match \(`+string(rune('0'+i))+` of 3 tries used\)`, longWait)
		}
	}
	if code := s.wait(longWait); code != 3 {
		t.Fatalf("exit %d, want 3\n%s", code, s.transcript())
	}
	if digest(t, img) != before {
		t.Fatal("the image changed")
	}
	noFile(t, filepath.Join(state, "pending.json"))
}

// typeSlowly types line key by key, as a person does: a bubbletea form
// may drop keys that arrive in one burst with Enter.
func (s *session) typeSlowly(line string) {
	s.t.Helper()
	for _, k := range line + "\r" {
		if _, err := s.ptmx.WriteString(string(k)); err != nil {
			s.t.Fatalf("type: %v\n%s", err, s.transcript())
		}
		time.Sleep(20 * time.Millisecond)
	}
}
