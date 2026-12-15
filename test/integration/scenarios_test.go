//go:build integration

package integration

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// External prompts from cryptsetup ("Enter ...", "Verify passphrase: ") and
// systemd-cryptenroll ("Please enter current passphrase ...").
const promptRE = `(?i)(enter|verify)[^\r\n]*: `

// answer types each reply at the next external prompt.
func answer(s *session, replies ...string) {
	s.t.Helper()
	for _, r := range replies {
		s.expect(promptRE, longWait)
		s.send(r)
	}
}

func confirmPlan(s *session) {
	s.t.Helper()
	s.expect(`Type yes to apply this plan`, longWait)
	s.send("yes")
}

func TestPassphraseChangeTyped(t *testing.T) {
	img := newImage(t, "oldpass")
	s := start(t, t.TempDir(), "--device", img, "passphrase", "change")
	confirmPlan(s)
	// cryptsetup asks for the current passphrase once, then the new one twice.
	answer(s, "oldpass", "new-pass-phrase-77", "new-pass-phrase-77")
	answer(s, "new-pass-phrase-77") // verify step
	if code := s.wait(longWait); code != 0 {
		t.Fatalf("exit %d\n%s", code, s.transcript())
	}
	if !unlocks(img, "new-pass-phrase-77") {
		t.Fatal("new passphrase does not unlock")
	}
	if unlocks(img, "oldpass") {
		t.Fatal("old passphrase still unlocks")
	}
}

const (
	wordsRE   = `[a-z]+(?: [a-z]+){8}`
	lettersRE = `[bcdefghjknprstuvx]{4}(?: [bcdefghjknprstuvx]{4}){6}`
)

// generateFlow runs `passphrase change <genArg>` end to end and checks that
// only the generated passphrase unlocks afterwards. Letters are typed back
// without the spaces shown.
func generateFlow(t *testing.T, genArg, shownRE string, letters bool) {
	img := newImage(t, "oldpass")
	state := t.TempDir()
	s := start(t, state, "--device", img, "passphrase", "change", genArg, "--keymap-confirmed")
	confirmPlan(s)
	shown := s.expect(`BEGIN NEW SECRET[^\r\n]*\r\n(`+shownRE+`)\r\n`, longWait)[1]
	secret := shown
	if letters {
		secret = strings.ReplaceAll(shown, " ", "") // type the letters only
	}
	s.expect(`Type it back \(try 1 of 3\): `, longWait)
	s.send(secret)
	answer(s, "oldpass") // current passphrase for luksAddKey
	answer(s, secret)    // verify step
	if code := s.wait(longWait); code != 0 {
		t.Fatalf("exit %d\n%s", code, s.transcript())
	}
	if !unlocks(img, secret) {
		t.Fatal("generated passphrase does not unlock")
	}
	if unlocks(img, "oldpass") {
		t.Fatal("old passphrase still unlocks")
	}
	// The secret must not reach the audit log or the intent record.
	if b, _ := os.ReadFile(filepath.Join(state, "atomicrypt.log")); strings.Contains(string(b), secret) {
		t.Fatal("secret leaked into the audit log")
	}
	if _, err := os.Stat(filepath.Join(state, "pending.json")); err == nil {
		t.Fatal("intent record left behind after success")
	}
}

func TestPassphraseChangeGenerateWords(t *testing.T) {
	generateFlow(t, "--generate", wordsRE, false)
}

func TestPassphraseChangeGenerateLetters(t *testing.T) {
	generateFlow(t, "--generate=letters", lettersRE, true)
}

func TestGenerateTypeBackWrongAbortsBeforeAnyChange(t *testing.T) {
	img := newImage(t, "oldpass")
	before := string(dumpJSON(t, img))
	s := start(t, t.TempDir(), "--device", img, "passphrase", "change", "--generate", "--keymap-confirmed")
	confirmPlan(s)
	s.expect(`BEGIN NEW SECRET`, longWait)
	for i := 1; i <= 3; i++ {
		s.expect(`Type it back`, longWait)
		s.send("wrong")
	}
	if code := s.wait(longWait); code != 3 {
		t.Fatalf("exit %d, want 3\n%s", code, s.transcript())
	}
	if string(dumpJSON(t, img)) != before {
		t.Fatal("header changed")
	}
}

func TestWrongNewPassphraseRollsBack(t *testing.T) {
	img := newImage(t, "oldpass")
	state := t.TempDir()
	s := start(t, state, "--device", img, "passphrase", "change")
	confirmPlan(s)
	answer(s, "oldpass", "new-pass-phrase-77", "new-pass-phrase-77")
	answer(s, "wrong1", "wrong2", "wrong3")
	if code := s.wait(longWait); code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, s.transcript())
	}
	if !unlocks(img, "oldpass") {
		t.Fatal("old passphrase no longer works")
	}
	if unlocks(img, "new-pass-phrase-77") {
		t.Fatal("new slot was not rolled back")
	}
	if _, err := os.Stat(filepath.Join(state, "pending.json")); err == nil {
		t.Fatal("intent record left after a clean rollback")
	}
	var meta struct{ Keyslots map[string]any }
	if err := json.Unmarshal(dumpJSON(t, img), &meta); err != nil || len(meta.Keyslots) != 1 {
		t.Fatalf("want exactly one keyslot, got %v (%v)", meta.Keyslots, err)
	}
}

// recoveryKeyRE matches a systemd recovery key (modhex, 8 groups of 8).
var recoveryKeyRE = `(?:[cbdefghijklnrtuv]{8}-){7}[cbdefghijklnrtuv]{8}`

func TestRecoveryAddAndReplace(t *testing.T) {
	img := newImage(t, "pass")
	s := start(t, t.TempDir(), "--device", img, "recovery", "add")
	confirmPlan(s)
	answer(s, "pass") // systemd-cryptenroll: current passphrase
	key1 := s.expect(`(`+recoveryKeyRE+`)`, longWait)[1]
	answer(s, key1) // verify step: type it back
	if code := s.wait(longWait); code != 0 {
		t.Fatalf("exit %d\n%s", code, s.transcript())
	}
	if !unlocks(img, key1) || !unlocks(img, "pass") {
		t.Fatal("recovery key or passphrase does not unlock")
	}

	s = start(t, t.TempDir(), "--device", img, "recovery", "add", "--replace")
	confirmPlan(s)
	answer(s, "pass")
	key2 := s.expect(`(`+recoveryKeyRE+`)`, longWait)[1]
	if key2 == key1 {
		t.Fatal("replacement produced the same key")
	}
	answer(s, key2)
	if code := s.wait(longWait); code != 0 {
		t.Fatalf("exit %d\n%s", code, s.transcript())
	}
	if unlocks(img, key1) {
		t.Fatal("old recovery key still unlocks")
	}
	if !unlocks(img, key2) || !unlocks(img, "pass") {
		t.Fatal("new recovery key or passphrase does not unlock")
	}
}

func TestRefusalTwoPasswordSlots(t *testing.T) {
	img := newImage(t, "one")
	addPass(t, img, "one", "two", 1)
	before := string(dumpJSON(t, img))
	out, _, code := runPlain(t, t.TempDir(), "", "--device", img, "passphrase", "change", "--yes")
	if code != 2 {
		t.Fatalf("exit %d, want 2\n%s", code, out)
	}
	if !strings.Contains(out, "Refused") || !strings.Contains(out, "--slot N") {
		t.Fatalf("missing reason or hint:\n%s", out)
	}
	if string(dumpJSON(t, img)) != before {
		t.Fatal("header changed")
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	img := newImage(t, "oldpass")
	state := t.TempDir()
	before := string(dumpJSON(t, img))
	out, _, code := runPlain(t, state, "", "--device", img, "passphrase", "change", "--generate", "--keymap-confirmed", "--dry-run")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !strings.Contains(out, "Dry run") || !strings.Contains(out, "POINT OF NO RETURN") {
		t.Fatalf("plan not rendered:\n%s", out)
	}
	if string(dumpJSON(t, img)) != before {
		t.Fatal("header changed")
	}
	if _, err := os.Stat(filepath.Join(state, "pending.json")); err == nil {
		t.Fatal("dry run wrote an intent record")
	}
}

func TestCrashAtVerifyThenResume(t *testing.T) {
	img := newImage(t, "oldpass")
	state := t.TempDir()
	s := start(t, state, "--device", img, "--yes", "passphrase", "change")
	answer(s, "oldpass", "new-pass-phrase-77", "new-pass-phrase-77")
	s.expect(promptRE, longWait) // the verify prompt: the new slot exists now
	if err := s.cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = s.cmd.Wait()
	s.ptmx.Close() // hang up on the orphaned cryptsetup
	time.Sleep(300 * time.Millisecond)

	// Header is consistent: both the old and the new passphrase work.
	if !unlocks(img, "oldpass") || !unlocks(img, "new-pass-phrase-77") {
		t.Fatal("header inconsistent after the crash")
	}
	out, _, code := runPlain(t, state, "", "--device", img, "resume")
	if code != 0 {
		t.Fatalf("resume exit %d\n%s", code, out)
	}
	for _, want := range []string{"passphrase-change", "finish:", "revert:", "luksKillSlot", "SLOT"} {
		if !strings.Contains(out, want) {
			t.Fatalf("resume output lacks %q:\n%s", want, out)
		}
	}
	// A new mutation is refused while the record exists.
	out, se, code := runPlain(t, state, "", "--device", img, "passphrase", "change", "--yes", "--dry-run")
	if code != 2 || !strings.Contains(se+out, "atomicrypt resume") {
		t.Fatalf("want refusal pointing to resume, got exit %d\n%s%s", code, out, se)
	}
	// --clear needs the typed confirmation.
	_, _, code = runPlain(t, state, "no\n", "resume", "--clear")
	if code != 3 {
		t.Fatalf("resume --clear without yes: exit %d, want 3", code)
	}
	if _, err := os.Stat(filepath.Join(state, "pending.json")); err != nil {
		t.Fatal("record removed without confirmation")
	}
	_, _, code = runPlain(t, state, "yes\n", "resume", "--clear")
	if code != 0 {
		t.Fatalf("resume --clear exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(state, "pending.json")); err == nil {
		t.Fatal("record still present after --clear")
	}
}

func TestStatusJSON(t *testing.T) {
	img := newImage(t, "pw")
	out, se, code := runPlain(t, t.TempDir(), "", "--device", img, "status", "--json")
	if code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, se)
	}
	var doc struct {
		Schema  int `json:"schema"`
		Facts   map[string]any
		Volumes []struct {
			Device string
			UUID   string
			Slots  []struct {
				ID    int
				Kind  string
				Human bool
			}
		}
		Findings []struct{ Code, Command string }
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if doc.Schema != 1 || doc.Facts == nil || len(doc.Volumes) != 1 {
		t.Fatalf("unexpected document: %+v", doc)
	}
	v := doc.Volumes[0]
	if v.Device != img || v.UUID == "" || len(v.Slots) != 1 || v.Slots[0].Kind != "password" || !v.Slots[0].Human {
		t.Fatalf("unexpected volume: %+v", v)
	}
	codes := map[string]bool{}
	for _, f := range doc.Findings {
		codes[f.Code] = true
	}
	if !codes["no-recovery-key"] || !codes["single-human-method"] {
		t.Fatalf("missing findings: %v", codes)
	}
	// The text form works too and never takes the lock or an intent.
	txt, _, code := runPlain(t, t.TempDir(), "", "--device", img, "status")
	if code != 0 || !regexp.MustCompile(`SLOT\s+KIND`).MatchString(txt) {
		t.Fatalf("text status exit %d:\n%s", code, txt)
	}
}

// A habitual Enter after answering huh's confirm with "y" (which submits by
// itself) must not reach cryptsetup as an empty passphrase.
func TestRichConfirmStrayEnter(t *testing.T) {
	img := newImage(t, "oldpass")
	s := startPTY(t, t.TempDir(), "--device", img, "passphrase", "change")
	s.expect(`Apply this plan`, longWait)
	time.Sleep(300 * time.Millisecond)
	if _, err := s.ptmx.WriteString("y"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	if _, err := s.ptmx.WriteString("\r"); err != nil { // the stray Enter
		t.Fatal(err)
	}
	answer(s, "oldpass", "new-pass-phrase-77", "new-pass-phrase-77")
	answer(s, "new-pass-phrase-77")
	if code := s.wait(longWait); code != 0 {
		t.Fatalf("exit %d\n%s", code, s.transcript())
	}
	if !unlocks(img, "new-pass-phrase-77") {
		t.Fatal("new passphrase does not unlock")
	}
}

// In rich mode the type-back prompt masks the typed text and Tab shows it.
func TestGenerateTypeBackToggle(t *testing.T) {
	img := newImage(t, "oldpass")
	s := startPTY(t, t.TempDir(), "--device", img, "passphrase", "change", "--generate", "--keymap-confirmed", "--yes")
	secret := s.expect(`\x1b\[1m(`+wordsRE+`)\x1b\[0m`, longWait)[1]
	s.expect(`Press Tab to show or hide what you type\.`, longWait)
	s.expect(`Type it back \(try 1 of 3\): `, longWait)
	if _, err := s.ptmx.WriteString("zz"); err != nil {
		t.Fatal(err)
	}
	s.expect(`\): \*\*`, longWait) // typed text is masked
	if _, err := s.ptmx.WriteString("\t"); err != nil {
		t.Fatal(err)
	}
	s.expect(`\): zz`, longWait) // Tab showed it
	// ctrl+u clears the line; Tab after the secret hides it again.
	if _, err := s.ptmx.WriteString("\x15" + secret + "\t"); err != nil {
		t.Fatal(err)
	}
	s.send("")
	s.expect(`Confirmed\.`, longWait)
	answer(s, "oldpass") // current passphrase for luksAddKey
	answer(s, secret)    // verify step
	if code := s.wait(longWait); code != 0 {
		t.Fatalf("exit %d\n%s", code, s.transcript())
	}
	if !unlocks(img, secret) {
		t.Fatal("generated passphrase does not unlock")
	}
}
