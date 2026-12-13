package plan

import (
	"slices"
	"strings"
	"testing"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
)

func mustBuild(t *testing.T, req Request, v *luks.Volume) *Plan {
	t.Helper()
	p, err := Build(req, v, goodFacts())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func deleteStep(p *Plan, id string) {
	p.Steps = slices.DeleteFunc(p.Steps, func(s Step) bool { return s.ID == id })
}

func TestCheckRejectsUnsafePlans(t *testing.T) {
	pass := func(t *testing.T) *Plan { return mustBuild(t, PassphraseChange{}, mkVol(pw(0), tpm(1, 7))) }
	gen := func(t *testing.T) *Plan { return mustBuild(t, PassphraseChange{Generate: true}, mkVol(pw(0))) }
	recRepl := func(t *testing.T) *Plan { return mustBuild(t, RecoveryAdd{Replace: true}, mkVol(pw(0), rec(1))) }
	tpmRe := func(t *testing.T) *Plan { return mustBuild(t, TPMEnroll{}, mkVol(pw(0), tpm(1, 7), fido(2))) }

	tests := []struct {
		name  string
		base  func(*testing.T) *Plan
		mut   func(*Plan)
		inErr string
	}{
		{"kill without verify", pass, func(p *Plan) { deleteStep(p, "verify") }, "I3"},
		{"kill old before verify", pass, func(p *Plan) { p.Steps[1], p.Steps[2] = p.Steps[2], p.Steps[1] }, "I3"},
		{"verify not proving", pass, func(p *Plan) { p.Steps[1].ProvesHuman = false; p.Steps[1].ProvenNewSlot = "" }, "I4"},
		{"kill not PNR", pass, func(p *Plan) { p.Steps[2].PointOfNoReturn = false }, "I7"},
		{"kill argv targets other slot", pass, func(p *Plan) { p.Steps[2].Cmd.Args[3] = "1" }, "I6"},
		{"kill tpm via kill-slot wrong expect", pass, func(p *Plan) { p.Steps[2].Expect.Removed = []luks.SlotID{1} }, "I6"},
		{"kill both", pass, func(p *Plan) { p.Steps[2].Expect.Removed = []luks.SlotID{0, 1} }, "exactly one"},
		{"removes missing slot", pass, func(p *Plan) { p.Steps[2].Expect.Removed = []luks.SlotID{9}; p.Steps[2].Cmd.Args[3] = "9" }, "does not exist"},
		{"no rollback for add", pass, func(p *Plan) { p.Steps[0].Rollback = nil }, "rollback"},
		{"rollback kills old slot", pass, func(p *Plan) { p.Steps[0].Rollback.Cmd.Args[3] = "0" }, "rollback"},
		{"rollback expect other step", pass, func(p *Plan) { p.Steps[0].Rollback.Expect.RemovedNew = []string{"verify"} }, "rollback"},
		{"proven slot mismatch", pass, func(p *Plan) { p.Steps[0].ProvenSlot = sid(1) }, "I4"},
		{"verify claims other slot", pass, func(p *Plan) { p.Steps[1].Cmd.Args[5] = "0" }, "I4"},
		{"unlock via tpm", pass, func(p *Plan) { p.Steps[0].Cmd.Args = append(p.Steps[0].Cmd.Args, "--unlock-tpm2-device=auto") }, "I4"},
		{"verify without disable-external-tokens", pass, func(p *Plan) {
			p.Steps[1].Cmd.Args = slices.DeleteFunc(p.Steps[1].Cmd.Args, func(a string) bool { return a == "--disable-external-tokens" })
		}, "disable-external-tokens"},
		{"verify without tries=1", pass, func(p *Plan) {
			p.Steps[1].Cmd.Args = slices.DeleteFunc(p.Steps[1].Cmd.Args, func(a string) bool { return a == "--tries=1" })
		}, "tries=1"},
		{"wrong device", pass, func(p *Plan) { p.Steps[2].Cmd.Args[2] = "/dev/sdz" }, "device"},
		{"relative path", pass, func(p *Plan) { p.Steps[2].Cmd.Path = "cryptsetup" }, "absolute"},
		{"wrong tool", pass, func(p *Plan) { p.Steps[2].Cmd.Path = "/usr/bin/systemd-cryptenroll" }, "must run"},
		{"duplicate step id", pass, func(p *Plan) { p.Steps[1].ID = "add" }, "unique"},
		{"zero attempts", pass, func(p *Plan) { p.Steps[1].Attempts = 0 }, "attempts"},
		{"added ID mismatch", pass, func(p *Plan) { p.Steps[0].Expect.AddedIDs = []luks.SlotID{5} }, "AddedIDs"},
		{"plan carries secret", gen, func(p *Plan) { p.Steps[1].Cmd.Secret = []byte("x") }, "secret"},
		{"secret before generate", gen, func(p *Plan) { deleteStep(p, "generate") }, "generated"},
		{"fd3 without UsesSecret", gen, func(p *Plan) { p.Steps[1].UsesSecret = false }, "UsesSecret"},
		{"wipe old recovery before verify", recRepl, func(p *Plan) { p.Steps[1], p.Steps[2] = p.Steps[2], p.Steps[1] }, "I3"},
		{"wipe old recovery without proof of new", recRepl, func(p *Plan) { p.Steps[1].ProvesHuman = false; p.Steps[1].ProvenNewSlot = "" }, "I4"},
		{"recovery never verified", func(t *testing.T) *Plan { return mustBuild(t, RecoveryAdd{}, mkVol(pw(0))) }, func(p *Plan) { deleteStep(p, "verify") }, "never verified"},
		{"tpm wipe before verify", tpmRe, func(p *Plan) { p.Steps[1], p.Steps[2] = p.Steps[2], p.Steps[1] }, "I3"},
		{"tpm wipe without human proof", tpmRe, func(p *Plan) { p.Steps[0].ProvesHuman = false }, "I4"},
		{"tpm pin proves human", tpmRe, func(p *Plan) { p.Steps[1].ProvesHuman = true }, "I4"},
		{"tpm verify 3 attempts", tpmRe, func(p *Plan) { p.Steps[1].Attempts = 3 }, "I9"},
		{"tpm verify twice", tpmRe, func(p *Plan) {
			v2 := p.Steps[1]
			v2.ID = "verify-2"
			p.Steps = slices.Insert(p.Steps, 2, v2)
		}, "I9"},
		{"wipe fido2", tpmRe, func(p *Plan) {
			p.Steps[2].Expect.Removed = []luks.SlotID{1, 2}
			p.Steps[2].Cmd.Args[0] = "--wipe-slot=1,2"
		}, "I6"},
		{"wipe password last human", tpmRe, func(p *Plan) {
			p.Steps[2].Expect.Removed = []luks.SlotID{0, 1}
			p.Steps[2].Cmd.Args[0] = "--wipe-slot=0,1"
		}, "I4"},
		{"enroll claims specific slot", tpmRe, func(p *Plan) { p.Steps[0].ProvenSlot = sid(0) }, "unspecific"},
		{"verify changes slots", tpmRe, func(p *Plan) { p.Steps[1].Expect.Removed = []luks.SlotID{1} }, "must not change"},
		{"enroll adds wrong kind", tpmRe, func(p *Plan) { p.Steps[0].Expect.Added = []luks.SlotKind{luks.KindFIDO2} }, "exactly one"},
		{"unknown placeholder", tpmRe, func(p *Plan) { p.Steps[1].Cmd.Args[5] = "{new-token:nope}" }, "not resolved"},
		{"tpm verify of a pre-existing token", tpmRe, func(p *Plan) { p.Steps[1].Cmd.Args[5] = "0" }, "token-id"},
		{"tpm verify with slot placeholder", tpmRe, func(p *Plan) { p.Steps[1].Cmd.Args[5] = "{new-slot:enroll}" }, "slot placeholder"},
		{"recovery verify types the token ID", func(t *testing.T) *Plan { return mustBuild(t, RecoveryAdd{}, mkVol(pw(0))) }, func(p *Plan) {
			p.Steps[1].Cmd.Args[5] = "{new-token:enroll}"
		}, "token placeholder"},
		{"rollback wipes the token ID", tpmRe, func(p *Plan) { p.Steps[0].Rollback.Cmd.Args[0] = "--wipe-slot={new-token:enroll}" }, "token placeholder"},
		{"enroll claims a slot ID", tpmRe, func(p *Plan) { p.Steps[0].Expect.AddedIDs = []luks.SlotID{3} }, "AddedIDs"},
		{"verify claims itself", pass, func(p *Plan) { p.Steps[1].ProvenNewSlot = "verify" }, "itself"},

		// Expect.MayRemove / ExceptRemovedBy (tpmRe: pw0 tpm1(7) fido2;
		// enroll may remove slot 1, wipe-old leaves it out then).
		{"may remove human slot", tpmRe, func(p *Plan) { p.Steps[0].Expect.MayRemove = []luks.SlotID{0} }, "I4"},
		{"may remove human slot too", tpmRe, func(p *Plan) { p.Steps[0].Expect.MayRemove = []luks.SlotID{1, 0} }, "I4"},
		{"may remove recovery slot", func(t *testing.T) *Plan { return mustBuild(t, TPMEnroll{}, mkVol(pw(0), tpm(1, 7), rec(2))) }, func(p *Plan) {
			p.Steps[0].Expect.MayRemove = []luks.SlotID{2}
		}, "I4"},
		{"may remove fido2", tpmRe, func(p *Plan) { p.Steps[0].Expect.MayRemove = []luks.SlotID{2} }, "I6"},
		{"may remove missing slot", tpmRe, func(p *Plan) { p.Steps[0].Expect.MayRemove = []luks.SlotID{9} }, "does not exist"},
		{"may remove twice", tpmRe, func(p *Plan) { p.Steps[0].Expect.MayRemove = []luks.SlotID{1, 1} }, "twice"},
		{"may remove without PIN", tpmRe, func(p *Plan) { p.Steps[0].Cmd.Args[4] = "--tpm2-with-pin=no" }, "PIN"},
		{"may remove without human proof", tpmRe, func(p *Plan) { p.Steps[0].ProvesHuman = false }, "I4"},
		{"verify may remove", tpmRe, func(p *Plan) { p.Steps[1].Expect.MayRemove = []luks.SlotID{1} }, "only enroll-tpm2"},
		{"wipe may remove", tpmRe, func(p *Plan) { p.Steps[2].Expect.MayRemove = []luks.SlotID{1} }, "only enroll-tpm2"},
		{"rollback may remove", tpmRe, func(p *Plan) { p.Steps[0].Rollback.Expect.MayRemove = []luks.SlotID{1} }, "rollback"},
		{"rollback except", tpmRe, func(p *Plan) { p.Steps[0].Rollback.ExceptRemovedBy = "enroll" }, "rollback"},
		{"wipe does not leave out the maybe-removed slot", tpmRe, func(p *Plan) { p.Steps[2].ExceptRemovedBy = "" }, "I6"},
		{"maybe-removed slot never wiped", tpmRe, func(p *Plan) { deleteStep(p, "wipe-old") }, "depend on systemd"},
		{"except names a step without MayRemove", tpmRe, func(p *Plan) { p.Steps[2].ExceptRemovedBy = "verify" }, "MayRemove"},
		{"except on verify", tpmRe, func(p *Plan) { p.Steps[1].ExceptRemovedBy = "enroll" }, "only wipe-slots"},
		{"wipe before enroll that may remove", tpmRe, func(p *Plan) { p.Steps[0], p.Steps[2] = p.Steps[2], p.Steps[0] }, ""},
		{"second enrollment may remove the same slot", tpmRe, func(p *Plan) {
			e2 := p.Steps[0]
			e2.ID = "enroll-2"
			p.Steps = slices.Insert(p.Steps, 2, e2)
		}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.base(t)
			if err := Check(p); err != nil {
				t.Fatalf("base plan fails: %v", err)
			}
			tc.mut(p)
			err := Check(p)
			if err == nil {
				t.Fatal("Check accepted an unsafe plan")
			}
			if !strings.Contains(err.Error(), tc.inErr) {
				t.Errorf("error %q does not mention %q", err, tc.inErr)
			}
		})
	}
}

// A hand-built plan that removes the only human slot after proving it.
func TestCheckLastHumanSlot(t *testing.T) {
	v := mkVol(pw(0), tpm(1, 7))
	p := &Plan{Op: "x", Device: testDev, UUID: testUUID, Before: cloneVolume(v)}
	p.Steps = []Step{
		{ID: "prove", Action: ActProveHuman, Cmd: cs(argsVerifySlot(testDev, "0")...), Attempts: 1, ProvesHuman: true, ProvenSlot: sid(0)},
		{ID: "kill", Action: ActKillSlot, Cmd: cs(argsKillSlot(testDev, "0")...), Attempts: 1, Expect: Expect{Removed: []luks.SlotID{0}}, PointOfNoReturn: true},
	}
	if err := Check(p); err == nil || !strings.Contains(err.Error(), "I4") {
		t.Fatalf("got %v", err)
	}
	// Removing the TPM slot after proving the passphrase is fine.
	p.Steps[1] = Step{ID: "wipe", Action: ActWipeSlots, Cmd: ce(argsWipe(testDev, []string{"1"})...), Attempts: 1, Expect: Expect{Removed: []luks.SlotID{1}}, PointOfNoReturn: true}
	if err := Check(p); err != nil {
		t.Fatal(err)
	}
	// ...but not without the proof.
	p.Steps = p.Steps[1:]
	if err := Check(p); err == nil || !strings.Contains(err.Error(), "I4") {
		t.Fatalf("got %v", err)
	}
}

func TestCheckNil(t *testing.T) {
	if Check(nil) == nil {
		t.Fatal("nil plan accepted")
	}
	p := mustBuild(t, PassphraseChange{}, mkVol(pw(0)))
	p.Device = "/dev/other"
	if Check(p) == nil {
		t.Fatal("device mismatch accepted")
	}
}

func TestResolveArgs(t *testing.T) {
	got, err := ResolveArgs([]string{"--wipe-slot={new-slot:a},{new-slot:b}", "x"}, map[string]string{"new-slot:a": "3", "new-slot:b": "4"})
	if err != nil || !slices.Equal(got, []string{"--wipe-slot=3,4", "x"}) {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"{new-slot:", "{bogus:a}", "{new-slot:}", "{new-token:zz}"} {
		if _, err := ResolveArgs([]string{bad}, map[string]string{}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestExceptRemoved(t *testing.T) {
	p := mustBuild(t, TPMEnroll{ChangePIN: true}, mkVol(pw(0), tpm(1, 7), tpm(3, 7)))
	w := stepByID(p, "wipe-old")
	for _, tc := range []struct {
		gone    []luks.SlotID
		args    string
		removed []luks.SlotID
		skip    bool
	}{
		{nil, "--wipe-slot=1,3 " + testDev, []luks.SlotID{1, 3}, false},
		{[]luks.SlotID{1}, "--wipe-slot=3 " + testDev, []luks.SlotID{3}, false},
		{[]luks.SlotID{3}, "--wipe-slot=1 " + testDev, []luks.SlotID{1}, false},
		{[]luks.SlotID{1, 3}, "", nil, true},
		{[]luks.SlotID{7}, "--wipe-slot=1,3 " + testDev, []luks.SlotID{1, 3}, false},
	} {
		args, removed, skip, err := ExceptRemoved(w, tc.gone)
		if err != nil || strings.Join(args, " ") != tc.args || !slices.Equal(removed, tc.removed) || skip != tc.skip {
			t.Errorf("gone %v: args %q removed %v skip %v err %v", tc.gone, args, removed, skip, err)
		}
	}
	if !slices.Equal(w.Cmd.Args, []string{"--wipe-slot=1,3", testDev}) || !slices.Equal(w.Expect.Removed, []luks.SlotID{1, 3}) {
		t.Fatal("ExceptRemoved modified the step")
	}
	// Argv and Expect that disagree are an error, not a silent skip.
	bad := *w
	bad.Expect.Removed = []luks.SlotID{1, 3, 5}
	if _, _, _, err := ExceptRemoved(&bad, []luks.SlotID{1, 3}); err == nil {
		t.Error("disagreeing argv accepted")
	}
	kill := Step{ID: "k", Action: ActKillSlot, ExceptRemovedBy: "enroll", Cmd: cs(argsKillSlot(testDev, "1")...)}
	if _, _, _, err := ExceptRemoved(&kill, []luks.SlotID{1}); err == nil {
		t.Error("kill-slot accepted")
	}
}

func TestSlotList(t *testing.T) {
	for _, ids := range [][]luks.SlotID{nil, {1}, {0, 3, 31}} {
		got, err := ParseSlotList(FormatSlotList(ids))
		if err != nil || !slices.Equal(got, ids) {
			t.Errorf("%v: %v %v", ids, got, err)
		}
	}
	for _, bad := range []string{"x", "1,", "-1", "32", " 1"} {
		if _, err := ParseSlotList(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
