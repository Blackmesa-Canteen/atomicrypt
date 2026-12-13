package plan

import (
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
)

var genKind = rapid.SampledFrom([]luks.SlotKind{
	luks.KindPassword, luks.KindPassword, luks.KindRecovery, luks.KindTPM2, luks.KindTPM2,
	luks.KindFIDO2, luks.KindPKCS11, luks.KindOther,
})

var genPCRs = rapid.SliceOfDistinct(rapid.SampledFrom([]int{0, 1, 2, 3, 4, 5, 7, 8, 9, 11, 14, 15}), rapid.ID[int])

func genTristate(t *rapid.T, label string) probe.Tristate {
	return rapid.SampledFrom([]probe.Tristate{probe.Unknown, probe.Yes, probe.Yes, probe.No}).Draw(t, label)
}

func genVolume(t *rapid.T) *luks.Volume {
	n := rapid.IntRange(1, 8).Draw(t, "nslots")
	ids := rapid.SliceOfNDistinct(rapid.IntRange(0, 31), n, n, rapid.ID[int]).Draw(t, "ids")
	specs := make([]sspec, n)
	for i, id := range ids {
		s := sspec{ID: luks.SlotID(id), Kind: genKind.Draw(t, "kind")}
		if s.Kind == luks.KindTPM2 {
			pcrs := genPCRs.Draw(t, "pcrs")
			slices.Sort(pcrs)
			s.TPM = &luks.TPM2{
				PIN:          rapid.Bool().Draw(t, "pin"),
				PinFormat:    rapid.SampledFrom([]luks.PinFormat{luks.PinNone, luks.PinPBKDF2, luks.PinArgon2id}).Draw(t, "fmt"),
				PCRs:         pcrs,
				PCRLock:      rapid.IntRange(0, 9).Draw(t, "pcrlock") == 0,
				SignedPolicy: rapid.IntRange(0, 9).Draw(t, "signed") == 0,
			}
		}
		if s.Kind != luks.KindPassword {
			s.Shared = rapid.IntRange(0, 11).Draw(t, "shared") == 0
		}
		if s.Kind == luks.KindPassword {
			s.FileBacked = rapid.IntRange(0, 5).Draw(t, "filebacked") == 0
		}
		specs[i] = s
	}
	return mkVol(specs...)
}

func genFacts(t *rapid.T) probe.Facts {
	f := probe.Facts{
		SystemdVersion: rapid.SampledFrom([]int{0, 255, 257, 262, 263}).Draw(t, "sd"),
		TPMPresent:     genTristate(t, "tpm"),
		SecureBoot:     genTristate(t, "sb"),
		UBlue:          rapid.Bool().Draw(t, "ublue"),
		DesktopKeymap:  rapid.SampledFrom([]string{"", "us", "us", "de"}).Draw(t, "dk"),
		BootKeymap:     rapid.SampledFrom([]string{"", "us", "us", "de"}).Draw(t, "bk"),
	}
	if rapid.IntRange(0, 4).Draw(t, "haveLockout") > 0 {
		max := rapid.IntRange(0, 32).Draw(t, "maxauth")
		f.Lockout = &probe.Lockout{
			MaxAuthFail: max,
			Counter:     rapid.IntRange(0, max).Draw(t, "counter"),
			InLockout:   rapid.IntRange(0, 9).Draw(t, "inlockout") == 0,
		}
	}
	nd := rapid.IntRange(0, 4).Draw(t, "ndeps")
	for range nd {
		f.Deployments = append(f.Deployments, probe.Deployment{
			ID:             "d",
			Booted:         rapid.Bool().Draw(t, "booted"),
			Staged:         rapid.Bool().Draw(t, "staged"),
			Rollback:       rapid.Bool().Draw(t, "rollback"),
			Pinned:         rapid.Bool().Draw(t, "pinned"),
			SystemdVersion: rapid.SampledFrom([]int{0, 255, 262, 263}).Draw(t, "dsd"),
			TPM2Support:    genTristate(t, "dtpm"),
		})
	}
	switch rapid.IntRange(0, 2).Draw(t, "dev") {
	case 1:
		f.Devices = []probe.LUKSDevice{{Path: testDev, UUID: testUUID, Version: 2, IsRoot: true}}
	case 2:
		f.Devices = []probe.LUKSDevice{{Path: testDev, UUID: testUUID, Version: 2}}
	}
	return f
}

func genRequest(t *rapid.T) Request {
	switch rapid.IntRange(0, 2).Draw(t, "op") {
	case 0:
		r := PassphraseChange{
			Generate:        rapid.Bool().Draw(t, "generate"),
			KeymapConfirmed: rapid.Bool().Draw(t, "kmconfirmed"),
		}
		if rapid.Bool().Draw(t, "haveSlot") {
			r.Slot = sid(rapid.IntRange(0, 33).Draw(t, "slot"))
		}
		return r
	case 1:
		return RecoveryAdd{Replace: rapid.Bool().Draw(t, "replace")}
	}
	r := TPMEnroll{
		PinMode:   rapid.SampledFrom([]string{"", "yes", "direct"}).Draw(t, "pinmode"),
		ChangePIN: rapid.Bool().Draw(t, "changepin"),
		Expert:    rapid.Bool().Draw(t, "expert"),
	}
	if rapid.Bool().Draw(t, "havePCRs") {
		r.PCRs = rapid.SliceOfDistinct(rapid.IntRange(0, 23), rapid.ID[int]).Draw(t, "reqpcrs")
		if r.PCRs == nil {
			r.PCRs = []int{}
		}
	}
	return r
}

// TestPropertyBuild: every Build result is a Refusal or a plan that passes
// Check and reaches exactly the requested end state; fenced slots never
// change and a human slot always remains.
func TestPropertyBuild(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		checkBuild(t, genVolume(t), genFacts(t), genRequest(t))
	})
}

// TestPropertyBuildTPM biases facts and requests toward plannable TPM2
// enrollments, which the uniform generator mostly refuses.
func TestPropertyBuildTPM(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		v := genVolume(t)
		f := genFacts(t)
		f.TPMPresent = probe.Yes
		if rapid.IntRange(0, 3).Draw(t, "goodLockout") > 0 {
			f.Lockout = &probe.Lockout{MaxAuthFail: 32, Counter: rapid.IntRange(0, 29).Draw(t, "c")}
		}
		if rapid.Bool().Draw(t, "sbOn") {
			f.SecureBoot = probe.Yes
		}
		for i := range v.Slots {
			v.Slots[i].Shared = v.Slots[i].Shared && rapid.Bool().Draw(t, "keepShared")
		}
		req := genRequest(t)
		if _, ok := req.(TPMEnroll); !ok {
			req = TPMEnroll{ChangePIN: rapid.Bool().Draw(t, "cp"), Expert: rapid.Bool().Draw(t, "ex")}
		}
		checkBuild(t, v, f, req)
	})
}

func checkBuild(t *rapid.T, v *luks.Volume, f probe.Facts, req Request) {
	p, err := Build(req, v, f)
	if err != nil {
		if !IsRefusal(err) {
			t.Fatalf("non-refusal error: %v", err)
		}
		return
	}
	if err := Check(p); err != nil {
		t.Fatalf("Check: %v", err)
	}
	sim, err := Simulate(p)
	if err != nil {
		t.Fatal(err)
	}
	if !mapsEqual(kinds(sim), kinds(p.After)) {
		t.Fatalf("After %v differs from simulation %v", kinds(p.After), kinds(sim))
	}
	before, after := kinds(*v), kinds(p.After)

	// Fence: fido2/pkcs11/other slots are untouched, tokens included.
	for _, s := range v.Slots {
		switch s.Kind {
		case luks.KindFIDO2, luks.KindPKCS11, luks.KindOther:
			a, ok := p.After.Slot(s.ID)
			if !ok || a.Kind != s.Kind || a.Token == nil || a.Token.ID != s.Token.ID {
				t.Fatalf("fenced slot %d changed", s.ID)
			}
		}
		if s.Shared {
			if _, ok := p.After.Slot(s.ID); !ok {
				t.Fatalf("shared slot %d removed", s.ID)
			}
		}
	}
	if len(humanSlots(&p.After)) == 0 {
		t.Fatal("no human slot left")
	}

	expect := map[luks.SlotID]luks.SlotKind{}
	for id, k := range before {
		expect[id] = k
	}
	switch r := req.(type) {
	case PassphraseChange:
		old := luks.SlotID(-1)
		if r.Slot != nil {
			old = *r.Slot
		} else if pws := v.SlotsOfKind(luks.KindPassword); len(pws) == 1 {
			old = pws[0].ID
		}
		if before[old] != luks.KindPassword {
			t.Fatalf("changed non-password slot %d", old)
		}
		nw, _ := v.FreeSlot()
		delete(expect, old)
		expect[nw] = luks.KindPassword
		if r.Generate && !r.KeymapConfirmed && f.DesktopKeymap != "" && f.BootKeymap != "" && f.DesktopKeymap != f.BootKeymap {
			t.Fatal("I5: generated passphrase planned despite keymap mismatch")
		}
	case RecoveryAdd:
		if r.Replace {
			for id, k := range before {
				if k == luks.KindRecovery {
					delete(expect, id)
				}
			}
		}
		expect[PlaceholderBase] = luks.KindRecovery
	case TPMEnroll:
		for id, k := range before {
			if k == luks.KindTPM2 {
				delete(expect, id)
			}
		}
		expect[PlaceholderBase] = luks.KindTPM2
		checkTPMPlan(t, r, v, f, p)
	}
	if !mapsEqual(after, expect) {
		t.Fatalf("end state %v, want %v", after, expect)
	}
}

func checkTPMPlan(t *rapid.T, r TPMEnroll, v *luks.Volume, f probe.Facts, p *Plan) {
	if f.TPMPresent != probe.Yes {
		t.Fatal("planned without a TPM")
	}
	if f.Lockout != nil && (f.Lockout.InLockout || f.Lockout.Remaining() < 3) {
		t.Fatal("I9: planned with lockout budget exhausted")
	}
	var tok *luks.Token
	for i := range p.After.Tokens {
		if p.After.Tokens[i].ID >= PlaceholderBase {
			tok = &p.After.Tokens[i]
		}
	}
	if tok == nil || tok.TPM2 == nil || len(tok.TPM2.PCRs) == 0 {
		t.Fatal("new TPM2 token missing")
	}
	pcrs := tok.TPM2.PCRs
	if !strings.Contains(strings.Join(p.Steps[0].Cmd.Args, " "), "--tpm2-pcrs="+PCRString(pcrs)+" ") {
		t.Fatalf("argv %q does not match PCRs %v", p.Steps[0].Cmd.Args, pcrs)
	}
	if slices.Contains(pcrs, 7) && f.SecureBoot == probe.No {
		t.Fatal("I5: PCR 7 with Secure Boot off")
	}
	for _, x := range pcrs {
		if !r.Expert && !slices.Contains(PCRAllowlist, x) {
			t.Fatalf("I5: PCR %d outside allowlist without expert", x)
		}
	}
	if r.ChangePIN && len(v.SlotsOfKind(luks.KindTPM2)) == 0 {
		t.Fatal("change-pin without existing TPM2 slot")
	}
	verifies := 0
	for _, s := range p.Steps {
		if s.Action == ActVerifyTPM2 {
			verifies += s.Attempts
		}
	}
	if verifies == 0 || verifies > 2 {
		t.Fatalf("I9: %d TPM PIN attempts", verifies)
	}
	for _, d := range f.Deployments {
		for _, dev := range f.Devices {
			if dev.IsRoot && (d.Booted || d.Staged) && d.TPM2Support == probe.No {
				t.Fatal("planned although a bootable root initramfs lacks TPM2")
			}
		}
	}
}

// TestPropertyCheckMutations: dropping, duplicating or swapping steps of a
// valid plan never yields a plan that Check accepts but that removes a slot
// before a human proof or before the new slot was verified.
func TestPropertyCheckMutations(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		v := genVolume(t)
		p, err := Build(genRequest(t), v, goodFacts())
		if err != nil {
			return
		}
		n := len(p.Steps)
		switch rapid.IntRange(0, 3).Draw(t, "mut") {
		case 0:
			i := rapid.IntRange(0, n-1).Draw(t, "i")
			p.Steps = slices.Delete(p.Steps, i, i+1)
		case 1:
			i, j := rapid.IntRange(0, n-1).Draw(t, "i"), rapid.IntRange(0, n-1).Draw(t, "j")
			p.Steps[i], p.Steps[j] = p.Steps[j], p.Steps[i]
		case 2:
			i := rapid.IntRange(0, n-1).Draw(t, "i")
			p.Steps[i].ProvesHuman = !p.Steps[i].ProvesHuman
		case 3:
			i := rapid.IntRange(0, n-1).Draw(t, "i")
			p.Steps[i].PointOfNoReturn = !p.Steps[i].PointOfNoReturn
		}
		if Check(p) != nil {
			return
		}
		// Independent, coarse model of I3/I4.
		proven, added, verified := false, false, true
		for _, s := range p.Steps {
			if len(s.Expect.Removed) > 0 {
				if !proven || !verified {
					t.Fatalf("Check accepted removal before proof/verification: %v", stepIDs(p))
				}
				if !s.PointOfNoReturn {
					t.Fatal("Check accepted irreversible removal that is not the point of no return")
				}
			}
			if s.ProvesHuman {
				proven = true
			}
			if len(s.Expect.Added) > 0 {
				added, verified = true, false
			}
			if added && (s.Action == ActVerifySlot || s.Action == ActVerifyTPM2) {
				verified = true
			}
		}
		if !verified {
			t.Fatal("Check accepted a plan whose new slot is never verified")
		}
		if sim, err := Simulate(p); err != nil || len(humanSlots(&sim)) == 0 {
			t.Fatal("no human slot left")
		}
	})
}
