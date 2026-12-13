package plan

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
)

const (
	cs262 = "/usr/sbin/cryptsetup"
	ce262 = "/usr/bin/systemd-cryptenroll"
)

func TestPassphraseChangeTyped(t *testing.T) {
	v := mkVol(pw(0), tpm(1, 0, 7, 14), rec(3))
	p, err := Build(PassphraseChange{}, v, goodFacts())
	if err != nil {
		t.Fatal(err)
	}
	if p.Op != "passphrase-change" || p.Device != testDev || p.UUID != testUUID {
		t.Fatalf("header: %+v", p)
	}
	if got := stepIDs(p); !slices.Equal(got, []string{"add", "verify", "kill-old"}) {
		t.Fatalf("steps %v", got)
	}
	golden := map[string]string{
		"add":      cs262 + " luksAddKey --disable-external-tokens --key-slot 0 --new-key-slot 2 " + testDev,
		"verify":   cs262 + " open --test-passphrase --disable-external-tokens --tries=1 --key-slot 2 " + testDev,
		"kill-old": cs262 + " luksKillSlot -q " + testDev + " 0",
	}
	for id, want := range golden {
		if got := argv(stepByID(p, id)); got != want {
			t.Errorf("%s argv:\n got %s\nwant %s", id, got, want)
		}
	}
	add, verify, kill := stepByID(p, "add"), stepByID(p, "verify"), stepByID(p, "kill-old")
	if add.Cmd.Stdin != runner.StdinTTY || verify.Cmd.Stdin != runner.StdinTTY || kill.Cmd.Stdin != runner.StdinNull {
		t.Error("stdin modes")
	}
	if !strings.Contains(add.Prompt, "CURRENT disk passphrase (slot 0) once, then the NEW passphrase twice") {
		t.Errorf("add prompt %q", add.Prompt)
	}
	if !strings.Contains(verify.Prompt, "typed by hand exactly as at boot") {
		t.Errorf("verify prompt %q", verify.Prompt)
	}
	if add.UsesSecret || !add.ProvesHuman || add.ProvenSlot == nil || *add.ProvenSlot != 0 || add.PointOfNoReturn {
		t.Errorf("add flags: %+v", add)
	}
	if !slices.Equal(add.Expect.Added, []luks.SlotKind{luks.KindPassword}) || !slices.Equal(add.Expect.AddedIDs, []luks.SlotID{2}) {
		t.Errorf("add expect %+v", add.Expect)
	}
	if rb := add.Rollback; rb == nil || argv(rb) != cs262+" luksKillSlot -q "+testDev+" 2" || !slices.Equal(rb.Expect.RemovedNew, []string{"add"}) {
		t.Errorf("rollback %+v", add.Rollback)
	}
	if verify.Attempts != 3 || !verify.ProvesHuman || verify.ProvenNewSlot != "add" || verify.Rollback != nil {
		t.Errorf("verify %+v", verify)
	}
	if !kill.PointOfNoReturn || !slices.Equal(kill.Expect.Removed, []luks.SlotID{0}) {
		t.Errorf("kill %+v", kill)
	}
	for _, s := range p.Steps {
		if s.Prompt == "" && s.Cmd.Stdin == runner.StdinTTY {
			t.Errorf("step %s prompts without a banner", s.ID)
		}
	}
	// After: slot 0 gone, slot 2 password, others untouched.
	want := map[luks.SlotID]luks.SlotKind{1: luks.KindTPM2, 2: luks.KindPassword, 3: luks.KindRecovery}
	if got := kinds(p.After); !mapsEqual(got, want) {
		t.Errorf("after %v", got)
	}
	if len(p.Proves) == 0 || len(p.NotProv) == 0 {
		t.Error("proves/notprov empty")
	}
	if err := Check(p); err != nil {
		t.Fatal(err)
	}
}

func TestPassphraseChangeGenerated(t *testing.T) {
	v := mkVol(pw(1), tpm(0))
	p, err := Build(PassphraseChange{Generate: true}, v, goodFacts())
	if err != nil {
		t.Fatal(err)
	}
	if got := stepIDs(p); !slices.Equal(got, []string{"generate", "add", "verify", "kill-old"}) {
		t.Fatalf("steps %v", got)
	}
	gen := stepByID(p, "generate")
	if gen.Action != ActGenerateSecret || gen.Cmd.Path != "" {
		t.Errorf("generate %+v", gen)
	}
	add := stepByID(p, "add")
	want := cs262 + " luksAddKey --disable-external-tokens --key-slot 1 --new-key-slot 2 " + testDev + " /dev/fd/3"
	if argv(add) != want || !add.UsesSecret || add.Cmd.Secret != nil {
		t.Errorf("add: %s uses=%v", argv(add), add.UsesSecret)
	}
	if !strings.Contains(add.Prompt, "CURRENT") {
		t.Errorf("prompt %q", add.Prompt)
	}
	if v := stepByID(p, "verify"); !strings.Contains(v.Prompt, "exactly as shown") || !strings.Contains(v.Prompt, "single spaces") {
		t.Errorf("verify prompt %q", v.Prompt)
	}
}

func TestPassphraseChangeExplicitSlot(t *testing.T) {
	v := mkVol(pw(0), pw(1), pw(5))
	p, err := Build(PassphraseChange{Slot: sid(5)}, v, goodFacts())
	if err != nil {
		t.Fatal(err)
	}
	if got := argv(stepByID(p, "add")); !strings.Contains(got, "--key-slot 5 --new-key-slot 2 ") {
		t.Error(got)
	}
	if got := kinds(p.After); !mapsEqual(got, map[luks.SlotID]luks.SlotKind{0: "password", 1: "password", 2: "password"}) {
		t.Error(got)
	}
}

func TestPassphraseChangeRefusals(t *testing.T) {
	full := make([]sspec, 32)
	for i := range full {
		full[i] = rec(luks.SlotID(i))
	}
	full[0] = pw(0)
	mismatch := goodFacts()
	mismatch.DesktopKeymap, mismatch.BootKeymap = "dvorak", "us"

	tests := []struct {
		name string
		req  PassphraseChange
		v    *luks.Volume
		f    probe.Facts
		inv  string
		sub  string
	}{
		{"no password slot", PassphraseChange{}, mkVol(tpm(0), rec(1)), goodFacts(), "precondition", "no passphrase slot"},
		{"ambiguous", PassphraseChange{}, mkVol(pw(0), pw(1)), goodFacts(), "precondition", "several"},
		{"slot missing", PassphraseChange{Slot: sid(7)}, mkVol(pw(0)), goodFacts(), "precondition", "does not exist"},
		{"slot is recovery", PassphraseChange{Slot: sid(1)}, mkVol(pw(0), rec(1)), goodFacts(), "precondition", "not a passphrase"},
		{"slot is tpm", PassphraseChange{Slot: sid(1)}, mkVol(pw(0), tpm(1)), goodFacts(), "precondition", "not a passphrase"},
		{"no free slot", PassphraseChange{}, mkVol(full...), goodFacts(), "precondition", "no free keyslot"},
		{"keymap mismatch generated", PassphraseChange{Generate: true}, mkVol(pw(0)), mismatch, "I5", "keymap"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Build(tc.req, tc.v, tc.f)
			r := refusal(t, err)
			if r.Invariant != tc.inv || !strings.Contains(r.Reason, tc.sub) {
				t.Errorf("got %+v", r)
			}
		})
	}
}

func TestPassphraseChangeKeymapWarnings(t *testing.T) {
	mismatch := goodFacts()
	mismatch.DesktopKeymap, mismatch.BootKeymap = "dvorak", "us"
	latin := goodFacts()
	latin.DesktopKeymap, latin.BootKeymap = "de", "us"
	unknown := goodFacts()
	unknown.BootKeymap, unknown.BootKeymapSource = "", ""

	for _, tc := range []struct {
		name string
		req  PassphraseChange
		f    probe.Facts
		warn string
	}{
		{"generated confirmed", PassphraseChange{Generate: true, KeymapConfirmed: true}, mismatch, "differs"},
		{"generated latin families differ", PassphraseChange{Generate: true}, latin, "same on both"},
		{"typed mismatch", PassphraseChange{}, mismatch, "differs"},
		{"typed latin mismatch", PassphraseChange{}, latin, "type the new passphrase as you would at boot"},
		{"generated unknown confirmed", PassphraseChange{Generate: true, KeymapConfirmed: true}, unknown, "could not compare"},
		{"typed unknown", PassphraseChange{}, unknown, "could not compare"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Build(tc.req, mkVol(pw(0)), tc.f)
			if err != nil {
				t.Fatal(err)
			}
			if !hasWarn(p, tc.warn) {
				t.Errorf("warns %q", p.Warns)
			}
		})
	}
	// Case and vconsole/X11 spelling differences are not a mismatch.
	for _, pair := range [][2]string{{"DE", "de"}, {"de", "de-latin1-nodeadkeys"}, {"gb", "uk"}, {"ch", "de_CH-latin1"}, {"fr", "fr-latin9"}} {
		same := goodFacts()
		same.DesktopKeymap, same.BootKeymap = pair[0], pair[1]
		p, err := Build(PassphraseChange{}, mkVol(pw(0)), same)
		if err != nil {
			t.Fatal(err)
		}
		if hasWarn(p, "differs") {
			t.Errorf("%v: %q", pair, p.Warns)
		}
	}
}

// TestKeymapInitramfs: without a keymap on the kernel command line, each
// bootable deployment's initramfs decides (I5).
func TestKeymapInitramfs(t *testing.T) {
	dep := func(id string, keymap string, known bool) probe.Deployment {
		return probe.Deployment{ID: id, Booted: id == "booted", Staged: id == "staged", Rollback: id == "rollback",
			Pinned: id == "pinned", SystemdVersion: 262, TPM2Support: probe.Yes, Keymap: keymap, KeymapKnown: known}
	}
	facts := func(desktop, variant string, deps ...probe.Deployment) probe.Facts {
		f := goodFacts()
		f.DesktopKeymap, f.DesktopVariant = desktop, variant
		// /etc/vconsole.conf of the running system does not count.
		f.BootKeymap, f.BootKeymapSource = desktop, probe.KeymapFromVconsole
		f.Deployments = deps
		return f
	}
	gen := PassphraseChange{Generate: true}
	for _, tc := range []struct {
		name   string
		f      probe.Facts
		refuse string // "" = planned
		warn   string
	}{
		{"all us", facts("us", "", dep("booted", "us", true), dep("rollback", "", true)), "", ""},
		{"missing vconsole.conf means us", facts("us", "", dep("booted", "", true)), "", ""},
		{"de initramfs, us desktop: latin families", facts("us", "", dep("booted", "de-nodeadkeys", true)), "", "same on both"},
		{"stale initramfs: dvorak desktop, us initramfs", facts("us", "dvorak", dep("booted", "", true)), "differs", ""},
		{"rollback dvorak", facts("us", "", dep("booted", "us", true), dep("rollback", "dvorak", true)), "rollback", ""},
		{"pinned unknown", facts("us", "", dep("booted", "us", true), dep("pinned", "", false)), "pinned", ""},
		{"staged unknown", facts("de", "", dep("booted", "de", true), dep("staged", "", false)), "staged", ""},
		{"unbootable unknown ignored", facts("us", "", dep("booted", "us", true), dep("other", "", false)), "", ""},
		{"no deployments", facts("us", ""), "keymap", ""},
		{"desktop unknown", facts("", "", dep("booted", "us", true)), "desktop keyboard layout", ""},
		{"desktop has a non-latin second layout", facts("de,ru", "", dep("booted", "us", true)), "differs", ""},
		{"desktop latin list with safe variants", facts("de,fr", "nodeadkeys,oss", dep("booted", "us", true)), "", "same on both"},
		{"bepo is not azerty", facts("fr", "bepo", dep("booted", "fr", true)), "differs", ""},
		{"bepo vs us", facts("fr", "bepo", dep("booted", "us", true)), "differs", ""},
		{"same exotic layout on both", facts("dvorak", "", dep("booted", "dvorak", true)), "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Build(gen, mkVol(pw(0)), tc.f)
			if tc.refuse != "" {
				r := refusal(t, err)
				if r.Invariant != "I5" || !strings.Contains(r.Reason, tc.refuse) || r.Hint == "" {
					t.Fatalf("got %+v", r)
				}
				// Confirmed: planned, with a warning.
				p, err := Build(PassphraseChange{Generate: true, KeymapConfirmed: true}, mkVol(pw(0)), tc.f)
				if err != nil || len(p.Warns) < 2 {
					t.Fatalf("confirmed: %v %q", err, p.Warns)
				}
				// Typed passphrases are never refused for the keymap.
				if p, err = Build(PassphraseChange{}, mkVol(pw(0)), tc.f); err != nil || (!hasWarn(p, "differs") && !hasWarn(p, "could not compare")) {
					t.Fatalf("typed: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.warn != "" && !hasWarn(p, tc.warn) {
				t.Errorf("warns %q", p.Warns)
			}
		})
	}
	// The kernel command line overrides every initramfs.
	f := facts("de", "", dep("booted", "", false), dep("rollback", "dvorak", true))
	f.BootKeymap, f.BootKeymapSource = "de-latin1", probe.KeymapFromCmdline
	if _, err := Build(gen, mkVol(pw(0)), f); err != nil {
		t.Fatal(err)
	}
}

func TestPassphraseChangeFileBackedWarns(t *testing.T) {
	p, err := Build(PassphraseChange{}, mkVol(sspec{ID: 0, Kind: luks.KindPassword, FileBacked: true}), goodFacts())
	if err != nil {
		t.Fatal(err)
	}
	if !hasWarn(p, "key file") {
		t.Error(p.Warns)
	}
}

func TestRecoveryAdd(t *testing.T) {
	p, err := Build(RecoveryAdd{}, mkVol(pw(0), tpm(1)), goodFacts())
	if err != nil {
		t.Fatal(err)
	}
	if got := stepIDs(p); !slices.Equal(got, []string{"enroll", "verify"}) {
		t.Fatalf("steps %v", got)
	}
	enroll, verify := stepByID(p, "enroll"), stepByID(p, "verify")
	if argv(enroll) != ce262+" --recovery-key "+testDev || enroll.Cmd.Stdin != runner.StdinTTY {
		t.Error(argv(enroll))
	}
	if !enroll.ProvesHuman || enroll.ProvenSlot != nil || enroll.ProvenNewSlot != "" {
		t.Errorf("enroll proof %+v", enroll)
	}
	if rb := enroll.Rollback; rb == nil || argv(rb) != ce262+" --wipe-slot={new-slot:enroll} "+testDev {
		t.Errorf("rollback %+v", rb)
	}
	if argv(verify) != cs262+" open --test-passphrase --disable-external-tokens --tries=1 --key-slot {new-slot:enroll} "+testDev {
		t.Error(argv(verify))
	}
	if verify.Attempts != 3 || verify.ProvenNewSlot != "enroll" {
		t.Errorf("verify %+v", verify)
	}
	if got := kinds(p.After); !mapsEqual(got, map[luks.SlotID]luks.SlotKind{0: "password", 1: "tpm2", PlaceholderBase: "recovery"}) {
		t.Error(got)
	}
	if p.After.Slots[2].Token == nil || p.After.Slots[2].Token.Type != luks.TokenRecovery {
		t.Error("new recovery slot lacks its token")
	}
}

func TestRecoveryAddExistingWarns(t *testing.T) {
	p, err := Build(RecoveryAdd{}, mkVol(pw(0), rec(1)), goodFacts())
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Steps) != 2 || !hasWarn(p, "already exists") {
		t.Errorf("%v %q", stepIDs(p), p.Warns)
	}
}

func TestRecoveryReplace(t *testing.T) {
	p, err := Build(RecoveryAdd{Replace: true}, mkVol(pw(0), rec(1), tpm(2), rec(4)), goodFacts())
	if err != nil {
		t.Fatal(err)
	}
	if got := stepIDs(p); !slices.Equal(got, []string{"enroll", "verify", "wipe-old"}) {
		t.Fatalf("steps %v", got)
	}
	w := stepByID(p, "wipe-old")
	if argv(w) != ce262+" --wipe-slot=1,4 "+testDev || !w.PointOfNoReturn || !slices.Equal(w.Expect.Removed, []luks.SlotID{1, 4}) {
		t.Errorf("wipe %s %+v", argv(w), w)
	}
	if w.Cmd.Stdin != runner.StdinNull {
		t.Error("wipe must not use the TTY")
	}
	if got := kinds(p.After); !mapsEqual(got, map[luks.SlotID]luks.SlotKind{0: "password", 2: "tpm2", PlaceholderBase: "recovery"}) {
		t.Error(got)
	}
	// Replacing when there is none: plain add with a warning.
	p, err = Build(RecoveryAdd{Replace: true}, mkVol(pw(0)), goodFacts())
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Steps) != 2 || !hasWarn(p, "no recovery key to replace") {
		t.Errorf("%v %q", stepIDs(p), p.Warns)
	}
	// Recovery as the only human slot can be replaced: the new one is proven.
	if _, err := Build(RecoveryAdd{Replace: true}, mkVol(rec(0), tpm(1)), goodFacts()); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryRefusals(t *testing.T) {
	full := make([]sspec, 32)
	for i := range full {
		full[i] = pw(luks.SlotID(i))
	}
	for _, tc := range []struct {
		name string
		req  RecoveryAdd
		v    *luks.Volume
		inv  string
	}{
		{"no human slot", RecoveryAdd{}, mkVol(tpm(0), fido(1)), "I4"},
		{"no free slot", RecoveryAdd{}, mkVol(full...), "precondition"},
		{"replace with shared slot", RecoveryAdd{Replace: true}, mkVol(pw(0), sspec{ID: 1, Kind: luks.KindTPM2, Shared: true}), "I6"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Build(tc.req, tc.v, goodFacts())
			if r := refusal(t, err); r.Invariant != tc.inv {
				t.Errorf("got %+v", r)
			}
		})
	}
}

func TestTPMEnrollFirst(t *testing.T) {
	p, err := Build(TPMEnroll{}, mkVol(pw(0), rec(1)), goodFacts())
	if err != nil {
		t.Fatal(err)
	}
	if p.Op != "tpm-enroll" {
		t.Error(p.Op)
	}
	if got := stepIDs(p); !slices.Equal(got, []string{"enroll", "verify"}) {
		t.Fatalf("steps %v", got)
	}
	enroll, verify := stepByID(p, "enroll"), stepByID(p, "verify")
	want := ce262 + " --tpm2-device=auto --tpm2-pcrs=0+7+14 --tpm2-pcrlock= --tpm2-public-key= --tpm2-with-pin=yes " + testDev
	if argv(enroll) != want {
		t.Errorf("enroll:\n got %s\nwant %s", argv(enroll), want)
	}
	if !enroll.ProvesHuman || enroll.ProvenSlot != nil || !slices.Equal(enroll.Expect.Added, []luks.SlotKind{luks.KindTPM2}) {
		t.Errorf("enroll %+v", enroll)
	}
	if rb := enroll.Rollback; rb == nil || argv(rb) != ce262+" --wipe-slot={new-slot:enroll} "+testDev {
		t.Errorf("rollback %+v", rb)
	}
	if argv(verify) != cs262+" open --test-passphrase --tries=1 --token-only --token-id {new-token:enroll} "+testDev {
		t.Error(argv(verify))
	}
	if verify.Attempts != 2 || verify.ProvesHuman {
		t.Errorf("verify %+v", verify)
	}
	if !slices.ContainsFunc(p.NotProv, func(s string) bool { return strings.Contains(s, "PCRs will match at next boot") }) {
		t.Errorf("notprov %q", p.NotProv)
	}
	var newTok *luks.Token
	for i := range p.After.Tokens {
		if p.After.Tokens[i].ID >= PlaceholderBase {
			newTok = &p.After.Tokens[i]
		}
	}
	if newTok == nil || newTok.TPM2 == nil || !slices.Equal(newTok.TPM2.PCRs, []int{0, 7, 14}) || !newTok.TPM2.PIN || newTok.TPM2.PinFormat != luks.PinArgon2id {
		t.Errorf("after token %+v", newTok)
	}
	s, _ := p.After.Slot(PlaceholderBase)
	if s.Kind != luks.KindTPM2 || s.Token != newTok {
		t.Errorf("after slot %+v", s)
	}
}

func TestTPMEnrollGenericDefaultPCR7(t *testing.T) {
	f := goodFacts()
	f.UBlue = false
	p, err := Build(TPMEnroll{}, mkVol(pw(0)), f)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(argv(&p.Steps[0]), "--tpm2-pcrs=7 ") {
		t.Error(argv(&p.Steps[0]))
	}
}

func TestTPMReenrollKeepsPCRsAndWipesOld(t *testing.T) {
	v := mkVol(pw(0), tpm(1, 7), rec(2), fido(3))
	p, err := Build(TPMEnroll{}, v, goodFacts())
	if err != nil {
		t.Fatal(err)
	}
	if got := stepIDs(p); !slices.Equal(got, []string{"enroll", "verify", "wipe-old"}) {
		t.Fatalf("steps %v", got)
	}
	if !strings.Contains(argv(&p.Steps[0]), "--tpm2-pcrs=7 ") {
		t.Error(argv(&p.Steps[0]))
	}
	w := stepByID(p, "wipe-old")
	if argv(w) != ce262+" --wipe-slot=1 "+testDev || !w.PointOfNoReturn || w.ExceptRemovedBy != "enroll" {
		t.Error(argv(w), w.ExceptRemovedBy)
	}
	if e := stepByID(p, "enroll"); !slices.Equal(e.Expect.MayRemove, []luks.SlotID{1}) || len(e.Expect.Removed) != 0 {
		t.Errorf("enroll expect %+v", e.Expect)
	}
	if got := kinds(p.After); !mapsEqual(got, map[luks.SlotID]luks.SlotKind{0: "password", 2: "recovery", 3: "fido2", PlaceholderBase: "tpm2"}) {
		t.Error(got)
	}
}

func TestTPMChangePIN(t *testing.T) {
	v := mkVol(pw(0), tpm(1, 0, 7), tpm(2, 7, 0))
	p, err := Build(TPMEnroll{ChangePIN: true}, v, goodFacts())
	if err != nil {
		t.Fatal(err)
	}
	if p.Op != "tpm-change-pin" || !strings.Contains(argv(&p.Steps[0]), "--tpm2-pcrs=0+7 ") {
		t.Error(p.Op, argv(&p.Steps[0]))
	}
	if w := stepByID(p, "wipe-old"); w == nil || argv(w) != ce262+" --wipe-slot=1,2 "+testDev || w.ExceptRemovedBy != "enroll" ||
		!strings.Contains(w.Description, "did not already replace") {
		t.Errorf("wipe-old %+v", w)
	}
	e := stepByID(p, "enroll")
	if !slices.Equal(e.Expect.MayRemove, []luks.SlotID{1, 2}) {
		t.Errorf("MayRemove %v", e.Expect.MayRemove)
	}
	if !strings.Contains(e.Description, "may itself replace one of the old TPM2 slots 1, 2") || !strings.Contains(e.Description, "new PIN") {
		t.Errorf("description %q", e.Description)
	}
	if !slices.ContainsFunc(p.NotProv, func(s string) bool {
		return strings.Contains(s, "one of the old TPM2 slots 1, 2 can be restored") && strings.Contains(s, "passphrase or recovery key is not affected")
	}) {
		t.Errorf("notprov %q", p.NotProv)
	}
}

// systemd-cryptenroll only replaces an old slot whose policy hash can equal
// the new one's: same PCR set, and a PIN.
func TestTPMMayRemove(t *testing.T) {
	noPIN := sspec{ID: 2, Kind: luks.KindTPM2, TPM: &luks.TPM2{PCRs: []int{7}}}
	sha1 := sspec{ID: 3, Kind: luks.KindTPM2, TPM: &luks.TPM2{PIN: true, PinFormat: luks.PinPBKDF2, PCRs: []int{7}, PCRBank: "sha1"}}
	for _, tc := range []struct {
		name   string
		req    TPMEnroll
		v      *luks.Volume
		may    []luks.SlotID
		except string
	}{
		{"first enrollment", TPMEnroll{}, mkVol(pw(0)), nil, ""},
		{"same pcrs", TPMEnroll{}, mkVol(pw(0), tpm(1, 7)), []luks.SlotID{1}, "enroll"},
		{"same pcrs, direct", TPMEnroll{PinMode: "direct"}, mkVol(pw(0), tpm(1, 7)), []luks.SlotID{1}, "enroll"},
		{"other pcrs", TPMEnroll{PCRs: []int{0, 7}}, mkVol(pw(0), tpm(1, 7)), nil, ""},
		{"old slot without PIN", TPMEnroll{}, mkVol(pw(0), tpm(1, 7), noPIN), []luks.SlotID{1}, "enroll"},
		{"only old slot without PIN", TPMEnroll{}, mkVol(pw(0), noPIN), nil, ""},
		{"bank is not compared", TPMEnroll{}, mkVol(pw(0), sha1), []luks.SlotID{3}, "enroll"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Build(tc.req, tc.v, goodFacts())
			if err != nil {
				t.Fatal(err)
			}
			if got := stepByID(p, "enroll").Expect.MayRemove; !slices.Equal(got, tc.may) {
				t.Errorf("MayRemove %v, want %v", got, tc.may)
			}
			if w := stepByID(p, "wipe-old"); w != nil && w.ExceptRemovedBy != tc.except {
				t.Errorf("ExceptRemovedBy %q, want %q", w.ExceptRemovedBy, tc.except)
			}
			if hasMay := slices.ContainsFunc(p.NotProv, func(s string) bool { return strings.Contains(s, "can be restored") }); hasMay != (len(tc.may) > 0) {
				t.Errorf("notprov %q", p.NotProv)
			}
		})
	}
}

// The Argon2id memory cost of --tpm2-with-pin=yes is capped at 1 GiB on
// machines with at least 4 GiB of RAM; elsewhere systemd chooses.
func TestTPMArgon2idMemoryCap(t *testing.T) {
	const gib = 1 << 30
	for _, tc := range []struct {
		name string
		sd   int
		mode string
		mem  uint64
		want bool
	}{
		{"262 yes 4GiB", 262, "yes", 4 * gib, true},
		{"263 yes 64GiB", 263, "yes", 64 * gib, true},
		{"262 yes just under 4GiB", 262, "yes", 4*gib - 1, false},
		{"262 yes unknown memory", 262, "yes", 0, false},
		{"262 direct", 262, "direct", 64 * gib, false},
		{"261 yes is PBKDF2", 261, "yes", 64 * gib, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := goodFacts()
			f.SystemdVersion = tc.sd
			f.MemTotalBytes = tc.mem
			p, err := Build(TPMEnroll{PinMode: tc.mode}, mkVol(pw(0)), f)
			if err != nil {
				t.Fatal(err)
			}
			e := stepByID(p, "enroll")
			got := slices.Contains(e.Cmd.Args, "--tpm2-argon2id-memory=1G")
			if got != tc.want {
				t.Errorf("argv %q", e.Cmd.Args)
			}
			if got && (e.Cmd.Args[len(e.Cmd.Args)-1] != testDev || !strings.Contains(e.Description, "capped at 1 GiB")) {
				t.Errorf("argv %q description %q", e.Cmd.Args, e.Description)
			}
			if !got && strings.Contains(strings.Join(e.Cmd.Args, " ")+e.Description, "argon2id-memory") {
				t.Errorf("argv %q", e.Cmd.Args)
			}
		})
	}
}

func TestTPMExplicitPCRsOverrideDifferentSets(t *testing.T) {
	v := mkVol(pw(0), tpm(1, 7), tpm(2, 0, 7))
	if _, err := Build(TPMEnroll{}, v, goodFacts()); refusal(t, err).Invariant != "precondition" {
		t.Error(err)
	}
	p, err := Build(TPMEnroll{PCRs: []int{14, 7, 7}}, v, goodFacts())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(argv(&p.Steps[0]), "--tpm2-pcrs=7+14 ") {
		t.Error(argv(&p.Steps[0]))
	}
}

func TestTPMRefusals(t *testing.T) {
	base := mkVol(pw(0), tpm(1, 0, 7, 14))
	mod := func(fn func(*probe.Facts)) probe.Facts { f := goodFacts(); fn(&f); return f }
	full := make([]sspec, 32)
	for i := range full {
		full[i] = pw(luks.SlotID(i))
	}
	tests := []struct {
		name string
		req  TPMEnroll
		v    *luks.Volume
		f    probe.Facts
		inv  string
		sub  string
	}{
		{"no TPM", TPMEnroll{}, base, mod(func(f *probe.Facts) { f.TPMPresent = probe.No }), "precondition", "TPM2"},
		{"systemd 252", TPMEnroll{}, base, mod(func(f *probe.Facts) { f.SystemdVersion = 252 }), "precondition", "253"},
		{"systemd unknown", TPMEnroll{}, base, mod(func(f *probe.Facts) { f.SystemdVersion = 0 }), "precondition", "systemd version"},
		{"TPM unknown", TPMEnroll{}, base, mod(func(f *probe.Facts) { f.TPMPresent = probe.Unknown }), "precondition", "TPM2"},
		{"no human", TPMEnroll{}, mkVol(tpm(0), fido(1)), goodFacts(), "I4", "passphrase"},
		{"no free slot", TPMEnroll{}, mkVol(full...), goodFacts(), "precondition", "free keyslot"},
		{"pcrlock", TPMEnroll{}, mkVol(pw(0), sspec{ID: 1, Kind: luks.KindTPM2, TPM: &luks.TPM2{PIN: true, PCRLock: true}}), goodFacts(), "precondition", "pcrlock"},
		{"signed policy", TPMEnroll{}, mkVol(pw(0), sspec{ID: 1, Kind: luks.KindTPM2, TPM: &luks.TPM2{PIN: true, PCRs: []int{7}, SignedPolicy: true}}), goodFacts(), "precondition", "signed"},
		{"shared slot", TPMEnroll{}, mkVol(pw(0), sspec{ID: 1, Kind: luks.KindFIDO2, Shared: true}), goodFacts(), "I6", "shared"},
		{"booted initramfs lacks tpm2", TPMEnroll{}, base, mod(func(f *probe.Facts) { f.Deployments[0].TPM2Support = probe.No }), "I5", "booted"},
		{"staged initramfs lacks tpm2", TPMEnroll{}, base, mod(func(f *probe.Facts) { f.Deployments[1].TPM2Support = probe.No }), "I5", "staged"},
		{"in lockout", TPMEnroll{}, base, mod(func(f *probe.Facts) { f.Lockout.InLockout = true }), "I9", "lockout"},
		{"two tries left", TPMEnroll{}, base, mod(func(f *probe.Facts) { f.Lockout.Counter = 30 }), "I9", "2 PIN attempts"},
		{"different PCR sets", TPMEnroll{}, mkVol(pw(0), tpm(1, 7), tpm(2, 0, 7)), goodFacts(), "precondition", "different PCR sets"},
		{"change-pin without tpm", TPMEnroll{ChangePIN: true}, mkVol(pw(0)), goodFacts(), "precondition", "no"},
		{"change-pin with pcrs", TPMEnroll{ChangePIN: true, PCRs: []int{7}}, base, goodFacts(), "precondition", "keeps the existing PCRs"},
		{"change-pin different sets", TPMEnroll{ChangePIN: true}, mkVol(pw(0), tpm(1, 7), tpm(2, 0, 7)), goodFacts(), "precondition", "different PCR sets"},
		{"existing without pcrs", TPMEnroll{}, mkVol(pw(0), tpm(1)), goodFacts(), "precondition", "at least one PCR"},
		{"explicit empty pcrs", TPMEnroll{PCRs: []int{}}, base, goodFacts(), "precondition", "at least one PCR"},
		{"pcr outside allowlist", TPMEnroll{PCRs: []int{7, 8}}, base, goodFacts(), "I5", "PCR 8"},
		{"pcr 4", TPMEnroll{PCRs: []int{4}}, base, goodFacts(), "I5", "PCR 4"},
		{"existing pcr outside allowlist", TPMEnroll{}, mkVol(pw(0), tpm(1, 7, 11)), goodFacts(), "I5", "PCR 11"},
		{"pcr7 secure boot off", TPMEnroll{}, base, mod(func(f *probe.Facts) { f.SecureBoot = probe.No }), "I5", "Secure Boot"},
		{"pcr7 secure boot off expert", TPMEnroll{Expert: true, PCRs: []int{7, 8}}, base, mod(func(f *probe.Facts) { f.SecureBoot = probe.No }), "I5", "Secure Boot"},
		{"default pcr7 generic sb off", TPMEnroll{}, mkVol(pw(0)), mod(func(f *probe.Facts) { f.UBlue = false; f.SecureBoot = probe.No }), "I5", "Secure Boot"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Build(tc.req, tc.v, tc.f)
			r := refusal(t, err)
			if r.Invariant != tc.inv || !strings.Contains(r.Reason, tc.sub) {
				t.Errorf("got %+v", r)
			}
		})
	}
}

func TestTPMAllowedWithWarnings(t *testing.T) {
	base := mkVol(pw(0), tpm(1, 0, 7, 14))
	mod := func(fn func(*probe.Facts)) probe.Facts { f := goodFacts(); fn(&f); return f }
	tests := []struct {
		name string
		req  TPMEnroll
		f    probe.Facts
		warn string // "" = no specific warning expected
	}{
		{"initramfs tpm2 unknown", TPMEnroll{}, mod(func(f *probe.Facts) { f.Deployments[0].TPM2Support = probe.Unknown }), "could not confirm TPM2 support"},
		{"rollback lacks tpm2 is fine", TPMEnroll{}, mod(func(f *probe.Facts) {
			f.Deployments = append(f.Deployments, probe.Deployment{ID: "old", Rollback: true, SystemdVersion: 262, TPM2Support: probe.No})
		}), ""},
		{"not root: initramfs irrelevant", TPMEnroll{}, mod(func(f *probe.Facts) { f.Devices[0].IsRoot = false; f.Deployments[0].TPM2Support = probe.No }), ""},
		{"root unknown", TPMEnroll{}, mod(func(f *probe.Facts) { f.Devices = nil }), "root volume"},
		{"no deployments", TPMEnroll{}, mod(func(f *probe.Facts) { f.Deployments = nil }), "no booted or staged"},
		{"lockout unknown", TPMEnroll{}, mod(func(f *probe.Facts) { f.Lockout = nil }), "lockout counter"},
		{"exactly three tries left", TPMEnroll{}, mod(func(f *probe.Facts) { f.Lockout.Counter = 29 }), ""},
		{"secure boot unknown", TPMEnroll{}, mod(func(f *probe.Facts) { f.SecureBoot = probe.Unknown }), "Secure Boot"},
		{"expert pcr 8", TPMEnroll{Expert: true, PCRs: []int{8}}, goodFacts(), ""},
		{"no pcr7 with sb off", TPMEnroll{PCRs: []int{0, 14}}, mod(func(f *probe.Facts) { f.SecureBoot = probe.No }), ""},
		{"explicit yes old systemd", TPMEnroll{PinMode: "yes"}, mod(func(f *probe.Facts) { f.Deployments[0].SystemdVersion = 257 }), "older than 262"},
		{"running 261 uses pbkdf2", TPMEnroll{}, mod(func(f *probe.Facts) { f.SystemdVersion = 261 }), "PBKDF2"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Build(tc.req, base, tc.f)
			if err != nil {
				t.Fatal(err)
			}
			if tc.warn != "" && !hasWarn(p, tc.warn) {
				t.Errorf("warns %q", p.Warns)
			}
		})
	}
}

func TestTPMPinMode(t *testing.T) {
	dep := func(booted, staged, rollback, pinned bool, sd int) probe.Deployment {
		return probe.Deployment{ID: "d", Booted: booted, Staged: staged, Rollback: rollback, Pinned: pinned, SystemdVersion: sd, TPM2Support: probe.Yes}
	}
	tests := []struct {
		name string
		req  string
		deps []probe.Deployment
		want string
	}{
		{"all new", "", []probe.Deployment{dep(true, false, false, false, 262), dep(false, true, false, false, 263)}, "yes"},
		{"rollback old", "", []probe.Deployment{dep(true, false, false, false, 262), dep(false, false, true, false, 257)}, "direct"},
		{"pinned old", "", []probe.Deployment{dep(true, false, false, false, 262), dep(false, false, false, true, 255)}, "direct"},
		{"unknown version", "", []probe.Deployment{dep(true, false, false, false, 0)}, "direct"},
		{"unbootable old ignored", "", []probe.Deployment{dep(true, false, false, false, 262), dep(false, false, false, false, 250)}, "yes"},
		{"no deployments", "", nil, "direct"},
		{"explicit direct", "direct", []probe.Deployment{dep(true, false, false, false, 262)}, "direct"},
		{"explicit yes", "yes", []probe.Deployment{dep(true, false, false, false, 257)}, "yes"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := goodFacts()
			f.Deployments = tc.deps
			p, err := Build(TPMEnroll{PinMode: tc.req}, mkVol(pw(0)), f)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(argv(&p.Steps[0]), "--tpm2-with-pin="+tc.want+" ") {
				t.Error(argv(&p.Steps[0]))
			}
			if strings.Contains(argv(&p.Steps[0]), "argon2id-memory") {
				t.Error("--tpm2-argon2id-memory needs a known MemTotal of at least 4 GiB")
			}
		})
	}
}

// TestTPMRunningSystemdVersions: the running systemd-cryptenroll decides
// which arguments exist and what --tpm2-with-pin=yes means.
func TestTPMRunningSystemdVersions(t *testing.T) {
	for _, tc := range []struct {
		sd      int
		req     string
		argv    string
		format  luks.PinFormat
		warn    string
		errText string
	}{
		{253, "", "--tpm2-device=auto --tpm2-pcrs=0+7+14 --tpm2-public-key= --tpm2-with-pin=yes", luks.PinPBKDF2, "PBKDF2", ""},
		{253, "yes", "--tpm2-device=auto --tpm2-pcrs=0+7+14 --tpm2-public-key= --tpm2-with-pin=yes", luks.PinPBKDF2, "PBKDF2", ""},
		{253, "direct", "", "", "", "direct"},
		{255, "", "--tpm2-device=auto --tpm2-pcrs=0+7+14 --tpm2-pcrlock= --tpm2-public-key= --tpm2-with-pin=yes", luks.PinPBKDF2, "PBKDF2", ""},
		{261, "", "--tpm2-device=auto --tpm2-pcrs=0+7+14 --tpm2-pcrlock= --tpm2-public-key= --tpm2-with-pin=yes", luks.PinPBKDF2, "PBKDF2", ""},
		{261, "direct", "", "", "", "direct"},
		{262, "", "--tpm2-device=auto --tpm2-pcrs=0+7+14 --tpm2-pcrlock= --tpm2-public-key= --tpm2-with-pin=yes", luks.PinArgon2id, "", ""},
		{262, "direct", "--tpm2-device=auto --tpm2-pcrs=0+7+14 --tpm2-pcrlock= --tpm2-public-key= --tpm2-with-pin=direct", luks.PinPBKDF2, "", ""},
	} {
		t.Run(strconv.Itoa(tc.sd)+"/"+tc.req, func(t *testing.T) {
			f := goodFacts()
			f.SystemdVersion = tc.sd
			p, err := Build(TPMEnroll{PinMode: tc.req}, mkVol(pw(0)), f)
			if tc.errText != "" {
				if err == nil || IsRefusal(err) || !strings.Contains(err.Error(), tc.errText) {
					t.Fatalf("want plain error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, want := argv(&p.Steps[0]), ce262+" "+tc.argv+" "+testDev; got != want {
				t.Errorf("argv\n got %s\nwant %s", got, want)
			}
			if tc.warn != "" && !hasWarn(p, tc.warn) {
				t.Errorf("warns %q", p.Warns)
			}
			var tok *luks.Token
			for i := range p.After.Tokens {
				if p.After.Tokens[i].ID >= PlaceholderBase {
					tok = &p.After.Tokens[i]
				}
			}
			if tok == nil || tok.TPM2.PinFormat != tc.format {
				t.Errorf("after token %+v", tok)
			}
		})
	}
}

func TestEnrollProvesWording(t *testing.T) {
	for _, req := range []Request{RecoveryAdd{}, TPMEnroll{}} {
		p, err := Build(req, mkVol(pw(0)), goodFacts())
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(p.Proves, func(s string) bool { return strings.Contains(s, "was accepted") && strings.Contains(s, "keyring") }) ||
			slices.ContainsFunc(p.Proves, func(s string) bool { return strings.Contains(s, "you typed") || strings.Contains(s, "you know") }) {
			t.Errorf("%T proves %q", req, p.Proves)
		}
	}
}

func TestBuildMalformedInput(t *testing.T) {
	if _, err := Build(TPMEnroll{PinMode: "maybe"}, mkVol(pw(0)), goodFacts()); err == nil || IsRefusal(err) {
		t.Errorf("bad pin mode: %v", err)
	}
	if _, err := Build(TPMEnroll{PCRs: []int{24}}, mkVol(pw(0)), goodFacts()); err == nil || IsRefusal(err) {
		t.Errorf("bad pcr: %v", err)
	}
	if _, err := Build(PassphraseChange{}, nil, goodFacts()); err == nil {
		t.Error("nil volume")
	}
	if _, err := Build(nil, mkVol(pw(0)), goodFacts()); err == nil {
		t.Error("nil request")
	}
	// Pointer requests work too.
	if _, err := Build(&PassphraseChange{}, mkVol(pw(0)), goodFacts()); err != nil {
		t.Error(err)
	}
}

func TestBuildDoesNotAliasInput(t *testing.T) {
	v := mkVol(pw(0), tpm(1, 7))
	p, err := Build(TPMEnroll{}, v, goodFacts())
	if err != nil {
		t.Fatal(err)
	}
	v.Slots[0].Kind = luks.KindFIDO2
	v.Tokens[0].TPM2.PCRs[0] = 8
	if p.Before.Slots[0].Kind != luks.KindPassword || p.Before.Tokens[0].TPM2.PCRs[0] != 7 {
		t.Error("plan aliases the caller's volume")
	}
}

func kinds(v luks.Volume) map[luks.SlotID]luks.SlotKind {
	m := map[luks.SlotID]luks.SlotKind{}
	for _, s := range v.Slots {
		m[s.ID] = s.Kind
	}
	return m
}

func mapsEqual[K comparable, V comparable](a, b map[K]V) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}
