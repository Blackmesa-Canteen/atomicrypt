package plan

import (
	"slices"
	"strings"
	"testing"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/sysconf"
)

const testKeysDir = "/etc/cryptsetup-keys.d"

// ddReq is a plannable case-A request for the test volume.
func ddReq() DataDiskAutoUnlock {
	return DataDiskAutoUnlock{
		Disk:         probe.LUKSDevice{Path: testDev, UUID: testUUID, Version: 2},
		Crypttab:     sysconf.Decision{Case: sysconf.CaseA, Name: "luks-" + testUUID},
		CrypttabPath: "/etc/crypttab",
		KeysDir:      testKeysDir,
		Date:         "2026-12-13",
	}
}

func caseB(nofail bool) sysconf.Decision {
	opts := "luks"
	if nofail {
		opts += ",nofail"
	}
	l := sysconf.ParseCrypttab([]byte("data UUID=" + testUUID + " none " + opts + "\n"))[0]
	return sysconf.Decision{Case: sysconf.CaseB, Name: "data", Match: &l, Lines: []sysconf.CrypttabLine{l}, NoNofail: !nofail}
}

func TestDataDiskCaseA(t *testing.T) {
	v := mkVol(pw(0), rec(1), tpm(3))
	p, err := Build(ddReq(), v, probe.Facts{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Op != "datadisk-auto-unlock" || p.Device != testDev {
		t.Fatalf("header %+v", p)
	}
	if got := stepIDs(p); !slices.Equal(got, []string{"add-keyfile", "verify-keyfile"}) {
		t.Fatalf("steps %v", got)
	}
	kf := testKeysDir + "/luks-" + testUUID + ".key"
	golden := map[string]string{
		"add-keyfile":    cs262 + " luksAddKey --disable-external-tokens --new-key-slot 2 " + testDev + " " + kf,
		"verify-keyfile": cs262 + " open --test-passphrase --disable-external-tokens --tries=1 --key-file " + kf + " --key-slot 2 " + testDev,
	}
	for id, want := range golden {
		if got := argv(stepByID(p, id)); got != want {
			t.Errorf("%s argv:\n got %s\nwant %s", id, got, want)
		}
	}
	add, ver := stepByID(p, "add-keyfile"), stepByID(p, "verify-keyfile")
	if add.Cmd.Stdin != runner.StdinTTY || add.Prompt == "" || add.UsesSecret || add.ProvesHuman || add.PointOfNoReturn {
		t.Errorf("add flags %+v", add)
	}
	if !slices.Equal(add.Expect.Added, []luks.SlotKind{luks.KindPassword}) || !slices.Equal(add.Expect.AddedIDs, []luks.SlotID{2}) || len(add.Expect.Removed) > 0 {
		t.Errorf("add expect %+v", add.Expect)
	}
	if rb := add.Rollback; rb == nil || argv(rb) != cs262+" luksKillSlot -q "+testDev+" 2" || !slices.Equal(rb.Expect.RemovedNew, []string{"add-keyfile"}) {
		t.Errorf("rollback %+v", add.Rollback)
	}
	if ver.Cmd.Stdin != runner.StdinNull || ver.Prompt != "" || ver.ProvesHuman || ver.Rollback != nil {
		t.Errorf("verify flags %+v", ver)
	}
	for _, s := range p.Steps {
		if strings.Contains(strings.Join(s.Cmd.Args, " "), "--key-slot 0") || len(s.Cmd.Secret) > 0 {
			t.Errorf("step %s touches the passphrase slot or carries a secret", s.ID)
		}
	}
	want := map[luks.SlotID]luks.SlotKind{0: luks.KindPassword, 1: luks.KindRecovery, 2: luks.KindPassword, 3: luks.KindTPM2}
	if got := kinds(p.After); !mapsEqual(got, want) {
		t.Errorf("after %v", got)
	}
	if s, _ := p.After.Slot(2); !s.FileBacked {
		t.Error("new slot not shown as file-backed")
	}
	dd := p.DataDisk
	if dd == nil || dd.Keyfile != kf || dd.Slot != 2 || dd.Case != sysconf.CaseA || !dd.CreateKeysDir || dd.Crypttab != "/etc/crypttab" {
		t.Fatalf("DataDisk %+v", dd)
	}
	wantAppend := "# atomicrypt 2026-12-13: key in " + kf + "\nluks-" + testUUID + " UUID=" + testUUID + " none nofail,headless=true\n"
	if dd.Append != wantAppend {
		t.Errorf("append %q", dd.Append)
	}
	if !hasWarn(p, "whoever can unlock the system disk") {
		t.Errorf("trade-off missing: %v", p.Warns)
	}
	if len(p.NotProv) != 1 || !strings.Contains(p.NotProv[0], "not proven until the next boot") {
		t.Errorf("not proven %v", p.NotProv)
	}
	if !slices.ContainsFunc(p.Proves, func(s string) bool { return strings.Contains(s, "key file "+kf+" opens the new slot 2") }) {
		t.Errorf("proves %v", p.Proves)
	}
	if err := Check(p); err != nil {
		t.Fatal(err)
	}
}

func TestDataDiskCaseB(t *testing.T) {
	r := ddReq()
	r.Crypttab = caseB(true)
	r.KeysDirExists = true
	p, err := Build(r, mkVol(pw(0)), probe.Facts{})
	if err != nil {
		t.Fatal(err)
	}
	dd := p.DataDisk
	if dd.Append != "" || dd.MatchLine != 1 || dd.Name != "data" || dd.Keyfile != testKeysDir+"/data.key" || dd.CreateKeysDir {
		t.Fatalf("DataDisk %+v", dd)
	}
	if len(p.Warns) != 1 {
		t.Errorf("warns %v", p.Warns)
	}
	r.Crypttab = caseB(false)
	p, err = Build(r, mkVol(pw(0)), probe.Facts{})
	if err != nil {
		t.Fatal(err)
	}
	if !hasWarn(p, "no nofail option") || !hasWarn(p, "line 1") {
		t.Errorf("nofail warning missing: %v", p.Warns)
	}
}

func TestDataDiskRefusals(t *testing.T) {
	full := make([]sspec, 32)
	for i := range full {
		full[i] = pw(luks.SlotID(i))
	}
	cases := []struct {
		name string
		vol  *luks.Volume
		mod  func(*DataDiskAutoUnlock)
		want string
	}{
		{"root disk", mkVol(pw(0)), func(r *DataDiskAutoUnlock) { r.Disk.IsRoot = true }, "system disk"},
		{"LUKS1", mkVol(pw(0)), func(r *DataDiskAutoUnlock) { r.Disk.Version = 1 }, "LUKS1"},
		{"unknown version", mkVol(pw(0)), func(r *DataDiskAutoUnlock) { r.Disk.Version = 0 }, "could not confirm"},
		{"no human slot", mkVol(tpm(0), fido(1)), nil, "no passphrase or recovery-key slot"},
		{"no free slot", mkVol(full...), nil, "no free keyslot"},
		{"keyfile exists", mkVol(pw(0)), func(r *DataDiskAutoUnlock) { r.KeyfileExists = true }, "already exists"},
		{"bad keys dir", mkVol(pw(0)), func(r *DataDiskAutoUnlock) {
			r.KeysDirExists, r.KeysDirProblem = true, "it is owned by uid 1000, not 0"
		}, "owned by uid 1000"},
		{"case C", mkVol(pw(0)), func(r *DataDiskAutoUnlock) {
			l := sysconf.ParseCrypttab([]byte("data UUID=x /root/k luks\n"))[0]
			r.Crypttab = sysconf.Decision{Case: sysconf.CaseC, Reason: "line 1 already names a key file", Lines: []sysconf.CrypttabLine{l}}
		}, "/etc/crypttab:1: data UUID=x /root/k luks"},
		{"zero decision is C", mkVol(pw(0)), func(r *DataDiskAutoUnlock) { r.Crypttab = sysconf.Decision{} }, "/etc/crypttab"},
		{"bad name", mkVol(pw(0)), func(r *DataDiskAutoUnlock) { r.Crypttab.Name = "../x" }, "cannot be used"},
		{"dot name", mkVol(pw(0)), func(r *DataDiskAutoUnlock) { r.Crypttab.Name = ".." }, "cannot be used"},
		{"duplicate UUID", mkVol(pw(0)), func(r *DataDiskAutoUnlock) { r.DuplicateUUID = true }, "same UUID"},
		{"UUID mismatch", mkVol(pw(0)), func(r *DataDiskAutoUnlock) { r.Disk.UUID = "other" }, "differs"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := ddReq()
			if c.mod != nil {
				c.mod(&r)
			}
			_, err := Build(r, c.vol, probe.Facts{})
			ref := refusal(t, err)
			if !strings.Contains(ref.Reason+" "+ref.Hint, c.want) {
				t.Fatalf("refusal %+v, want %q", ref, c.want)
			}
		})
	}
	// Recovery-key-only volumes are fine: luksAddKey accepts a recovery key.
	if _, err := Build(ddReq(), mkVol(rec(0), tpm(1)), probe.Facts{}); err != nil {
		t.Fatalf("recovery-only volume: %v", err)
	}
	// Not a refusal: a request the CLI built wrongly.
	r := ddReq()
	r.Date = ""
	if _, err := Build(r, mkVol(pw(0)), probe.Facts{}); err == nil || IsRefusal(err) {
		t.Fatalf("missing date: %v", err)
	}
}

func TestDataDiskPrecheck(t *testing.T) {
	if DataDiskPrecheck(probe.LUKSDevice{Path: "/dev/sdb", Version: 2}) != nil {
		t.Error("data disk refused")
	}
	if r := DataDiskPrecheck(probe.LUKSDevice{Path: "/dev/sda", Version: 2, IsRoot: true}); r == nil || !strings.Contains(r.Hint, "tpm enroll") {
		t.Errorf("root: %v", r)
	}
}

func TestValidName(t *testing.T) {
	for _, n := range []string{"data", "luks-0b7c1d6e-1111", "a.b_c-D9"} {
		if !ValidName(n) {
			t.Errorf("%q rejected", n)
		}
	}
	for _, n := range []string{"", ".", "..", "a/b", "a b", "ä", "x\n"} {
		if ValidName(n) {
			t.Errorf("%q accepted", n)
		}
	}
	if p, ok := KeyfilePath("/etc/cryptsetup-keys.d", "data"); !ok || p != "/etc/cryptsetup-keys.d/data.key" {
		t.Errorf("%q %v", p, ok)
	}
}

// TestCheckRejectsUnsafeDataDiskPlans: Check accepts the built plan and
// rejects each unsafe variation.
func TestCheckRejectsUnsafeDataDiskPlans(t *testing.T) {
	v := mkVol(pw(0), tpm(1))
	base := func(t *testing.T) *Plan {
		t.Helper()
		p, err := Build(ddReq(), v, probe.Facts{})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		name string
		mut  func(p *Plan)
		want string
	}{
		{"verify proves human", func(p *Plan) { p.Steps[1].ProvesHuman = true }, "I4"},
		{"add proves human", func(p *Plan) { p.Steps[0].ProvesHuman = true; p.Steps[0].ProvenSlot = ptr(luks.SlotID(0)) }, "I4"},
		{"no verify", func(p *Plan) { p.Steps = p.Steps[:1] }, "I3"},
		{"verify other key file", func(p *Plan) {
			p.Steps[1].Cmd.Args = replaceArg(p.Steps[1].Cmd.Args, p.DataDisk.Keyfile, "/etc/other.key")
		}, "uses key file"},
		{"verify other slot", func(p *Plan) { p.Steps[1].Cmd.Args = replaceArg(p.Steps[1].Cmd.Args, "2", "0") }, "not a key-file slot"},
		{"verify by typing", func(p *Plan) {
			p.Steps[1] = Step{ID: "verify-keyfile", Action: ActVerifySlot, Cmd: tty(cs(argsVerifySlot(testDev, "2")...)), Attempts: 1}
		}, "verify-keyfile, not by typing"},
		{"verify prompts", func(p *Plan) { p.Steps[1].Cmd.Stdin = runner.StdinTTY }, "must not prompt"},
		{"authorize with a file", func(p *Plan) {
			p.Steps[0].Cmd.Args = append([]string{"luksAddKey", "--key-file", "/root/old.key"}, p.Steps[0].Cmd.Args[1:]...)
		}, "I4"},
		{"no tty", func(p *Plan) { p.Steps[0].Cmd.Stdin = runner.StdinNull }, "TTY"},
		{"key file in /dev", func(p *Plan) { p.Steps[0].Cmd.Args = replaceArg(p.Steps[0].Cmd.Args, p.DataDisk.Keyfile, "/dev/fd/0") }, "outside /dev"},
		{"relative key file", func(p *Plan) { p.Steps[0].Cmd.Args = replaceArg(p.Steps[0].Cmd.Args, p.DataDisk.Keyfile, "x.key") }, "absolute"},
		{"generated secret", func(p *Plan) { p.Steps[0].UsesSecret = true }, "fd/3"},
		{"no rollback", func(p *Plan) { p.Steps[0].Rollback = nil }, "I7"},
		{"wrong slot id", func(p *Plan) { p.Steps[0].Expect.AddedIDs = []luks.SlotID{5} }, "--new-key-slot"},
		{"adds tpm2", func(p *Plan) { p.Steps[0].Expect.Added = []luks.SlotKind{luks.KindTPM2} }, "exactly one password slot"},
		{"removes passphrase", func(p *Plan) { p.Steps[0].Expect.Removed = []luks.SlotID{0} }, "remove nothing"},
		{"kill passphrase after verify", func(p *Plan) {
			p.Steps = append(p.Steps, Step{ID: "kill", Action: ActKillSlot, Cmd: cs(argsKillSlot(testDev, "0")...), Attempts: 1,
				Expect: Expect{Removed: []luks.SlotID{0}}, PointOfNoReturn: true})
		}, "I4"},
		{"typed proof of key-file slot", func(p *Plan) {
			p.Steps = append(p.Steps, Step{ID: "prove", Action: ActProveHuman, Cmd: tty(cs(argsVerifySlot(testDev, "2")...)), Attempts: 1,
				ProvesHuman: true, ProvenNewSlot: "add-keyfile"})
		}, ""},
	}
	if err := Check(base(t)); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := base(t)
			c.mut(p)
			err := Check(p)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Check: %v, want error containing %q", err, c.want)
			}
		})
	}
}

func replaceArg(args []string, old, nw string) []string {
	out := slices.Clone(args)
	for i, a := range out {
		if a == old {
			out[i] = nw
		}
	}
	return out
}
