package plan

import (
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/sysconf"
)

var genKind = rapid.SampledFrom([]luks.SlotKind{
	luks.KindPassword, luks.KindPassword, luks.KindRecovery, luks.KindTPM2, luks.KindTPM2,
	luks.KindFIDO2, luks.KindPKCS11, luks.KindOther,
})

var genPCRs = rapid.SliceOfDistinct(rapid.SampledFrom([]int{0, 1, 2, 3, 4, 5, 7, 8, 9, 11, 14, 15}), rapid.ID[int])

func genTristate(t *rapid.T, label string) probe.Tristate {
	return rapid.SampledFrom([]probe.Tristate{probe.Unknown, probe.Yes, probe.Yes, probe.No}).Draw(t, label)
}

// genKeymaps mixes equal names, latin-family names and an exotic layout.
var genKeymaps = []string{"", "us", "us", "de", "de-latin1-nodeadkeys", "dvorak"}

// genBootKeymaps is an independent model of the boot keymaps (I5): the
// cmdline keymap applies everywhere, else each bootable initramfs' keymap,
// "us" when it has none, "?" when unknown.
func genBootKeymaps(f probe.Facts) []string {
	if f.BootKeymapSource == probe.KeymapFromCmdline && f.BootKeymap != "" {
		return []string{f.BootKeymap}
	}
	var out []string
	for _, d := range f.Deployments {
		if !d.Booted && !d.Staged && !d.Rollback && !d.Pinned {
			continue
		}
		switch {
		case d.Keymap != "":
			out = append(out, d.Keymap)
		case d.KeymapKnown:
			out = append(out, "us")
		default:
			out = append(out, "?")
		}
	}
	if len(out) == 0 {
		return []string{"?"}
	}
	return out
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
		SystemdVersion: rapid.SampledFrom([]int{0, 252, 253, 255, 257, 261, 262, 263}).Draw(t, "sd"),
		TPMPresent:     genTristate(t, "tpm"),
		SecureBoot:     genTristate(t, "sb"),
		UBlue:          rapid.Bool().Draw(t, "ublue"),
		DesktopKeymap:  rapid.SampledFrom(genKeymaps).Draw(t, "dk"),
		BootKeymap:     rapid.SampledFrom(genKeymaps).Draw(t, "bk"),
		MemTotalBytes:  rapid.SampledFrom([]uint64{0, 2 << 30, 4<<30 - 1, 4 << 30, 64 << 30}).Draw(t, "mem"),
	}
	if f.BootKeymap != "" {
		f.BootKeymapSource = rapid.SampledFrom([]string{probe.KeymapFromCmdline, probe.KeymapFromVconsole, ""}).Draw(t, "bksrc")
	}
	if rapid.IntRange(0, 4).Draw(t, "haveLockout") > 0 {
		maxAuth := rapid.IntRange(0, 32).Draw(t, "maxauth")
		f.Lockout = &probe.Lockout{
			MaxAuthFail: maxAuth,
			Counter:     rapid.IntRange(0, maxAuth).Draw(t, "counter"),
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
			Keymap:         rapid.SampledFrom(genKeymaps).Draw(t, "dkm"),
			KeymapKnown:    rapid.Bool().Draw(t, "dkmknown"),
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

// genDataDisk draws data-disk requests over every refusal dimension of
// design §5.5, plannable ones included.
func genDataDisk(t *rapid.T) DataDiskAutoUnlock {
	r := DataDiskAutoUnlock{
		Disk: probe.LUKSDevice{
			Path: testDev, UUID: testUUID,
			Version: rapid.SampledFrom([]int{0, 1, 2, 2, 2}).Draw(t, "ddversion"),
			IsRoot:  rapid.IntRange(0, 4).Draw(t, "ddroot") == 0,
		},
		DuplicateUUID: rapid.IntRange(0, 9).Draw(t, "dddup") == 0,
		CrypttabPath:  DefaultCrypttab,
		KeysDir:       testKeysDir,
		KeysDirExists: rapid.Bool().Draw(t, "ddkeysdir"),
		KeyfileExists: rapid.IntRange(0, 5).Draw(t, "ddkeyfile") == 0,
		Date:          "2026-12-13",
	}
	if rapid.IntRange(0, 5).Draw(t, "ddbaddir") == 0 {
		r.KeysDirExists, r.KeysDirProblem = true, "it is not a directory"
	}
	switch rapid.IntRange(0, 3).Draw(t, "ddcase") {
	case 0:
		r.Crypttab = sysconf.Decision{Case: sysconf.CaseA,
			Name: rapid.SampledFrom([]string{"luks-" + testUUID, "data", "../x", "."}).Draw(t, "ddname")}
	case 1:
		r.Crypttab = caseB(rapid.Bool().Draw(t, "ddnofail"))
	case 2:
		r.Crypttab = sysconf.Decision{Case: sysconf.CaseC, Name: "data", Reason: "several lines refer to this disk"}
	}
	return r
}

func genRequest(t *rapid.T) Request {
	switch rapid.IntRange(0, 3).Draw(t, "op") {
	case 3:
		return genDataDisk(t)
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
		if r, ok := req.(TPMEnroll); ok && r.PinMode == "direct" && f.SystemdVersion < 262 && strings.Contains(err.Error(), "direct") {
			return // malformed request for this systemd, not a refusal
		}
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
		if r.Generate && !r.KeymapConfirmed {
			family := func(k string) string {
				return map[string]string{"us": "us", "de": "de", "de-latin1-nodeadkeys": "de"}[k]
			}
			for _, bk := range genBootKeymaps(f) {
				if f.DesktopKeymap == "" || bk == "?" {
					t.Fatalf("I5: generated passphrase planned with unknown keymap (desktop %q, boot %q)", f.DesktopKeymap, bk)
				}
				if bk != f.DesktopKeymap && (family(bk) == "" || family(f.DesktopKeymap) == "") {
					t.Fatalf("I5: generated passphrase planned despite keymap mismatch (desktop %q, boot %q)", f.DesktopKeymap, bk)
				}
			}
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
	case DataDiskAutoUnlock:
		checkDataDiskPlan(t, r, v, p)
		nw, _ := v.FreeSlot()
		expect[nw] = luks.KindPassword // added; nothing pre-existing is removed
	}
	if !mapsEqual(after, expect) {
		t.Fatalf("end state %v, want %v", after, expect)
	}
}

func checkTPMPlan(t *rapid.T, r TPMEnroll, v *luks.Volume, f probe.Facts, p *Plan) {
	if f.TPMPresent != probe.Yes {
		t.Fatal("planned without a TPM")
	}
	if f.SystemdVersion < 253 {
		t.Fatalf("planned with systemd %d", f.SystemdVersion)
	}
	args := strings.Join(p.Steps[0].Cmd.Args, " ")
	if strings.Contains(args, "--tpm2-pcrlock=") != (f.SystemdVersion >= 255) {
		t.Fatalf("systemd %d: argv %q", f.SystemdVersion, args)
	}
	if strings.Contains(args, "--tpm2-with-pin=direct") && f.SystemdVersion < 262 {
		t.Fatalf("systemd %d: argv %q", f.SystemdVersion, args)
	}
	if f.Lockout != nil && (f.Lockout.InLockout || f.Lockout.Remaining() < 3) {
		t.Fatal("I9: planned with lockout budget exhausted")
	}
	wantCap := strings.Contains(args, "--tpm2-with-pin=yes") && f.SystemdVersion >= 262 && f.MemTotalBytes >= 4<<30
	if strings.Contains(args, "--tpm2-argon2id-memory=1G ") != wantCap || strings.Count(args, "argon2id") > 1 {
		t.Fatalf("systemd %d, %d bytes of RAM: argv %q", f.SystemdVersion, f.MemTotalBytes, args)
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
	// systemd-cryptenroll may replace exactly the old TPM2+PIN slots with
	// the new PCR set by itself; the explicit wipe then leaves it out.
	var may []luks.SlotID
	for _, s := range v.Slots {
		if s.Kind == luks.KindTPM2 && s.Token.TPM2 != nil && s.Token.TPM2.PIN {
			old := slices.Clone(s.Token.TPM2.PCRs)
			slices.Sort(old)
			if slices.Equal(slices.Compact(old), pcrs) {
				may = append(may, s.ID)
			}
		}
	}
	if got := p.Steps[0].Expect.MayRemove; !slices.Equal(got, may) {
		t.Fatalf("MayRemove %v, want %v", got, may)
	}
	for _, s := range p.Steps {
		if s.Action == ActWipeSlots && (s.ExceptRemovedBy == "enroll") != (len(may) > 0) {
			t.Fatalf("wipe step %s: ExceptRemovedBy %q with MayRemove %v", s.ID, s.ExceptRemovedBy, may)
		}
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

// TestPropertyBuildDataDisk biases toward data-disk requests.
func TestPropertyBuildDataDisk(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		checkBuild(t, genVolume(t), genFacts(t), genDataDisk(t))
	})
}

// checkDataDiskPlan: a data-disk plan exists only when no §5.5 refusal
// applies, adds exactly one key-file slot, removes nothing and never claims
// a human proof.
func checkDataDiskPlan(t *rapid.T, r DataDiskAutoUnlock, v *luks.Volume, p *Plan) {
	switch {
	case r.Disk.IsRoot:
		t.Fatal("planned for the system disk")
	case r.Disk.Version != 2:
		t.Fatalf("planned for LUKS version %d", r.Disk.Version)
	case r.DuplicateUUID, r.KeyfileExists, r.KeysDirProblem != "":
		t.Fatalf("planned despite a refusal: %+v", r)
	case r.Crypttab.Case != sysconf.CaseA && r.Crypttab.Case != sysconf.CaseB:
		t.Fatalf("planned for crypttab case %v", r.Crypttab.Case)
	case !ValidName(r.Crypttab.Name):
		t.Fatalf("planned with name %q", r.Crypttab.Name)
	case len(humanSlots(v)) == 0:
		t.Fatal("planned without a human slot to authorize luksAddKey")
	}
	for _, st := range p.Steps {
		e := st.Expect
		if len(e.Removed)+len(e.RemovedNew)+len(e.MayRemove) > 0 || st.PointOfNoReturn || st.ProvesHuman || st.UsesSecret {
			t.Fatalf("step %s: %+v", st.ID, st)
		}
		if mut := st.Action == ActAddKeyfile; mut != (len(e.Added) > 0) {
			t.Fatalf("step %s (%s) adds %v", st.ID, st.Action, e.Added)
		}
		// Only the new slot is ever named: the passphrase is never touched.
		nw, _ := v.FreeSlot()
		for _, f := range []string{"--key-slot", "--new-key-slot"} {
			if x, ok := flagValue(st.Cmd.Args, f); ok && x != slotArg(nw) {
				t.Fatalf("step %s names slot %s, not the new slot %d", st.ID, x, nw)
			}
		}
	}
	dd := p.DataDisk
	if dd == nil || (dd.Append != "") != (r.Crypttab.Case == sysconf.CaseA) || !strings.Contains(dd.Append+" ", "nofail") && dd.Append != "" {
		t.Fatalf("DataDisk %+v for case %v", dd, r.Crypttab.Case)
	}
	if !slices.ContainsFunc(p.Warns, func(w string) bool { return strings.Contains(w, "whoever can unlock the system disk") }) {
		t.Fatal("trade-off not stated")
	}
}

// TestPropertyCheckMutations: mutating a valid plan (dropping, swapping
// steps; flipping flags; retargeting argv slot/token IDs and placeholders;
// changing Expect and proof claims, in main and rollback steps) never yields
// a plan that Check accepts but that an independent model of I3, I4, I6 and
// I9 rejects.
func TestPropertyCheckMutations(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		v := genVolume(t)
		req := genRequest(t)
		if pc, ok := req.(PassphraseChange); ok {
			pc.KeymapConfirmed = true
			req = pc
		}
		p, err := Build(req, v, goodFacts())
		if err != nil {
			return
		}
		for range rapid.IntRange(1, 3).Draw(t, "nmut") {
			mutatePlan(t, p)
		}
		if Check(p) != nil {
			return
		}
		checkModel(t, p)
	})
}

// mutationValues are argv values a mutation may put in place of a slot or
// token argument: literals and placeholders, valid or not.
func mutationValues(p *Plan) []string {
	vals := []string{"0", "1", "2", "3", "31", "{new-slot:nope}", "{new-token:nope}"}
	for _, st := range p.Steps {
		vals = append(vals, Placeholder(PHNewSlot, st.ID), Placeholder(PHNewToken, st.ID))
	}
	return vals
}

func mutatePlan(t *rapid.T, p *Plan) {
	n := len(p.Steps)
	if n == 0 {
		return
	}
	i := rapid.IntRange(0, n-1).Draw(t, "i")
	st := &p.Steps[i]
	if st.Rollback != nil && rapid.IntRange(0, 3).Draw(t, "inRollback") == 0 {
		st = st.Rollback
	}
	vals := mutationValues(p)
	val := func(label string) string { return rapid.SampledFrom(vals).Draw(t, label) }
	stepID := func(label string) string {
		ids := []string{"", "nope"}
		for _, s := range p.Steps {
			ids = append(ids, s.ID)
		}
		return rapid.SampledFrom(ids).Draw(t, label)
	}
	setFlag := func(flag string) {
		for k := 0; k+1 < len(st.Cmd.Args); k++ {
			if st.Cmd.Args[k] == flag {
				st.Cmd.Args = slices.Clone(st.Cmd.Args)
				st.Cmd.Args[k+1] = val("flagval")
			}
		}
	}
	switch rapid.IntRange(0, 12).Draw(t, "mut") {
	case 0:
		p.Steps = slices.Delete(p.Steps, i, i+1)
	case 1:
		j := rapid.IntRange(0, n-1).Draw(t, "j")
		p.Steps[i], p.Steps[j] = p.Steps[j], p.Steps[i]
	case 2:
		st.ProvesHuman = !st.ProvesHuman
	case 3:
		st.PointOfNoReturn = !st.PointOfNoReturn
	case 4:
		setFlag("--key-slot")
	case 5: // kill / wipe targets
		st.Cmd.Args = slices.Clone(st.Cmd.Args)
		for k, a := range st.Cmd.Args {
			if strings.HasPrefix(a, "--wipe-slot=") {
				t1 := val("wipe1")
				if rapid.Bool().Draw(t, "two") {
					t1 += "," + val("wipe2")
				}
				st.Cmd.Args[k] = "--wipe-slot=" + t1
			}
		}
		if st.Action == ActKillSlot && len(st.Cmd.Args) == 4 {
			st.Cmd.Args[3] = val("kill")
		}
	case 6:
		setFlag("--token-id")
	case 7: // Expect.Added / AddedIDs
		switch rapid.IntRange(0, 3).Draw(t, "addmut") {
		case 0:
			st.Expect.Added = nil
		case 1:
			st.Expect.Added = []luks.SlotKind{genKind.Draw(t, "addkind")}
		case 2:
			st.Expect.Added = append(slices.Clone(st.Expect.Added), genKind.Draw(t, "addkind2"))
		case 3:
			st.Expect.AddedIDs = []luks.SlotID{luks.SlotID(rapid.IntRange(0, 31).Draw(t, "addedid"))}
		}
	case 8: // Expect.Removed
		switch rapid.IntRange(0, 2).Draw(t, "rmmut") {
		case 0:
			st.Expect.Removed = nil
		case 1:
			st.Expect.Removed = []luks.SlotID{luks.SlotID(rapid.IntRange(0, 31).Draw(t, "rmid"))}
		case 2:
			st.Expect.Removed = append(slices.Clone(st.Expect.Removed), luks.SlotID(rapid.IntRange(0, 31).Draw(t, "rmid2")))
		}
	case 9: // Expect.RemovedNew
		if id := stepID("rmnew"); id == "" {
			st.Expect.RemovedNew = nil
		} else {
			st.Expect.RemovedNew = []string{id}
		}
	case 10: // proof claims
		if rapid.Bool().Draw(t, "slotClaim") {
			if rapid.Bool().Draw(t, "nilSlot") {
				st.ProvenSlot = nil
			} else {
				st.ProvenSlot = sid(rapid.IntRange(0, 5).Draw(t, "provenslot"))
			}
		} else {
			st.ProvenNewSlot = stepID("provennew")
		}
	case 11: // Expect.MayRemove
		switch rapid.IntRange(0, 2).Draw(t, "maymut") {
		case 0:
			st.Expect.MayRemove = nil
		case 1:
			st.Expect.MayRemove = []luks.SlotID{luks.SlotID(rapid.IntRange(0, 31).Draw(t, "mayid"))}
		case 2:
			st.Expect.MayRemove = append(slices.Clone(st.Expect.MayRemove), luks.SlotID(rapid.IntRange(0, 31).Draw(t, "mayid2")))
		}
	case 12:
		st.ExceptRemovedBy = stepID("except")
	}
}

// checkModel is an independent, coarse model of the invariants, applied to a
// plan that Check accepted.
func checkModel(t *rapid.T, p *Plan) {
	before := map[luks.SlotID]luks.Slot{}
	for _, s := range p.Before.Slots {
		before[s.ID] = s
	}
	// What each earlier step added: placeholder value -> symbolic slot.
	addedKind := map[string]luks.SlotKind{}
	addedID := map[string]string{} // step ID -> literal ID when planned
	// norm maps an argv slot value to a symbolic slot: "slot:N" for literal
	// IDs, "new:X" for the slot added by step X.
	norm := func(a string) string {
		for x := range addedKind {
			if a == Placeholder(PHNewSlot, x) || (addedID[x] != "" && a == addedID[x]) {
				return "new:" + x
			}
		}
		if strings.HasPrefix(a, "{") {
			return a
		}
		return "slot:" + a
	}
	removed := map[string]bool{}
	mayGone := map[string]string{} // symbolic slot -> step that may have removed it
	proven := map[string]bool{}    // symbolic slots proven by typing --key-slot
	anyProof, verified := false, true
	tpmTries := 0

	checkRemoval := func(st *Step, main bool) {
		targets, err := removalTargets(st.Action, mustResolveSym(st.Cmd.Args))
		if err != nil {
			t.Fatalf("Check accepted malformed removal argv %q", st.Cmd.Args)
		}
		var got, want []string
		for _, x := range targets {
			got = append(got, norm(x))
		}
		for _, id := range st.Expect.Removed {
			want = append(want, norm(slotArg(id)))
		}
		for _, x := range st.Expect.RemovedNew {
			want = append(want, "new:"+x)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("I6: step %s argv removes %v but Expect says %v", st.ID, got, want)
		}
		if !main {
			return
		}
		humanGone := false
		for _, w := range want {
			if removed[w] {
				t.Fatalf("slot %s removed twice", w)
			}
			if by, ok := mayGone[w]; ok {
				if st.ExceptRemovedBy != by {
					t.Fatalf("I6: %s removes slot %s, which step %s may already have removed", st.ID, w, by)
				}
				delete(mayGone, w)
			}
			if id, ok := strings.CutPrefix(w, "slot:"); ok {
				s, exists := before[atoiSlotID(id)]
				if !exists {
					t.Fatalf("removes missing slot %s", id)
				}
				switch s.Kind {
				case luks.KindPassword, luks.KindRecovery, luks.KindTPM2:
				default:
					t.Fatalf("I6: removes fenced slot %d (%s)", s.ID, s.Kind)
				}
				if s.Shared {
					t.Fatalf("I6: removes shared slot %d", s.ID)
				}
				if !st.PointOfNoReturn {
					t.Fatal("I7: irreversible removal is not the point of no return")
				}
				humanGone = humanGone || s.Human()
			} else if k := addedKind[strings.TrimPrefix(w, "new:")]; k == luks.KindPassword || k == luks.KindRecovery {
				humanGone = true
			}
		}
		if !anyProof || !verified {
			t.Fatalf("I3/I4: %s removes before proof/verification: %v", st.ID, stepIDs(p))
		}
		if humanGone {
			ok := false
			for x := range proven {
				if !removed[x] && !slices.Contains(want, x) {
					ok = true
				}
			}
			if !ok {
				t.Fatalf("I4: %s removes a human slot without a surviving typed proof", st.ID)
			}
		}
		for _, w := range want {
			removed[w] = true
		}
	}

	for i := range p.Steps {
		st := &p.Steps[i]
		e := st.Expect
		if st.ProvesHuman {
			ks, hasKS := flagValue(st.Cmd.Args, "--key-slot")
			switch {
			case st.ProvenSlot != nil:
				if !hasKS || ks != slotArg(*st.ProvenSlot) {
					t.Fatalf("I4: %s claims slot %d but types --key-slot %q", st.ID, *st.ProvenSlot, ks)
				}
				if s, ok := before[*st.ProvenSlot]; !ok || !s.Human() || removed["slot:"+ks] {
					t.Fatalf("I4: %s proves non-human or missing slot %d", st.ID, *st.ProvenSlot)
				}
				proven["slot:"+ks] = true
			case st.ProvenNewSlot == st.ID:
				t.Fatalf("I4: %s claims to prove its own slot", st.ID)
			case st.ProvenNewSlot != "":
				k, ok := addedKind[st.ProvenNewSlot]
				if !ok || !hasKS || norm(ks) != "new:"+st.ProvenNewSlot || (k != luks.KindPassword && k != luks.KindRecovery) {
					t.Fatalf("I4: %s claims the slot of %q but types --key-slot %q", st.ID, st.ProvenNewSlot, ks)
				}
				proven["new:"+st.ProvenNewSlot] = true
			default:
				if st.Action != ActEnrollRecovery && st.Action != ActEnrollTPM2 {
					t.Fatalf("I4: %s (%s) claims an unspecific proof", st.ID, st.Action)
				}
			}
			anyProof = true
		}
		if st.Action == ActVerifyTPM2 {
			tok, _ := flagValue(st.Cmd.Args, "--token-id")
			x, ok := strings.CutPrefix(strings.TrimSuffix(tok, "}"), "{"+PHNewToken+":")
			if !ok || addedKind[x] != luks.KindTPM2 || st.ProvesHuman {
				t.Fatalf("verify-tpm2 %s targets token %q, not a TPM2 token added in this run", st.ID, tok)
			}
			tpmTries += st.Attempts
			verified = true
		}
		if st.Action == ActVerifySlot || st.Action == ActVerifyKeyfile {
			if ks, _ := flagValue(st.Cmd.Args, "--key-slot"); strings.HasPrefix(norm(ks), "new:") {
				verified = true
			}
		}
		if st.Action == ActAddKeyfile || st.Action == ActVerifyKeyfile {
			if st.ProvesHuman {
				t.Fatalf("I4: %s (%s) claims a human proof with a key file", st.ID, st.Action)
			}
			if st.Action == ActAddKeyfile && slices.ContainsFunc(st.Cmd.Args, func(a string) bool { return strings.HasPrefix(a, "--key-file") }) {
				t.Fatalf("I4: %s authorizes with a key file", st.ID)
			}
		}
		if len(e.Removed)+len(e.RemovedNew) > 0 {
			checkRemoval(st, true)
		}
		if len(e.MayRemove) > 0 {
			// systemd-cryptenroll replaces an old TPM2+PIN slot itself.
			if st.Action != ActEnrollTPM2 || !slices.ContainsFunc(st.Cmd.Args, func(a string) bool {
				return a == "--tpm2-with-pin=yes" || a == "--tpm2-with-pin=direct"
			}) {
				t.Fatalf("%s (%s) may remove slots: %q", st.ID, st.Action, st.Cmd.Args)
			}
			if !anyProof || !verified {
				t.Fatalf("I3/I4: %s may remove slots before proof/verification", st.ID)
			}
			for _, id := range e.MayRemove {
				w := "slot:" + slotArg(id)
				s, ok := before[id]
				if !ok || s.Kind != luks.KindTPM2 || s.Human() || s.Shared || removed[w] {
					t.Fatalf("I4/I6: %s may remove slot %d (%+v)", st.ID, id, s)
				}
				if _, dup := mayGone[w]; dup {
					t.Fatalf("slot %d may be removed twice", id)
				}
				mayGone[w] = st.ID
			}
		}
		if len(e.Added) > 0 {
			if len(e.Added) != 1 || st.Rollback == nil {
				t.Fatalf("adding step %s: %+v", st.ID, e)
			}
			addedKind[st.ID] = e.Added[0]
			if len(e.AddedIDs) == 1 {
				addedID[st.ID] = slotArg(e.AddedIDs[0])
				if nk, _ := flagValue(st.Cmd.Args, "--new-key-slot"); nk != addedID[st.ID] {
					t.Fatalf("%s adds slot %s but Expect says %s", st.ID, nk, addedID[st.ID])
				}
			}
			verified = false
			rb := st.Rollback
			if len(rb.Expect.Removed) != 0 || !slices.Equal(rb.Expect.RemovedNew, []string{st.ID}) {
				t.Fatalf("rollback of %s removes %+v", st.ID, rb.Expect)
			}
			checkRemoval(rb, false)
		}
	}
	if !verified {
		t.Fatal("Check accepted a plan whose new slot is never verified")
	}
	if len(mayGone) > 0 {
		t.Fatalf("Check accepted a plan whose end state depends on systemd: %v", mayGone)
	}
	if tpmTries > 2 {
		t.Fatalf("I9: %d TPM PIN attempts", tpmTries)
	}
	if sim, err := Simulate(p); err != nil || len(humanSlots(&sim)) == 0 {
		t.Fatal("no human slot left")
	}
}

// mustResolveSym leaves placeholders in place (removalTargets only splits).
func mustResolveSym(args []string) []string { return args }

func atoiSlotID(s string) luks.SlotID {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int(c-'0')
	}
	return luks.SlotID(n)
}
