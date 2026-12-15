package plan

import (
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/sysconf"
)

const createDev = "/dev/sdx"

// blankDisk is an unused, blank whole disk of 500 GiB.
func blankDisk() probe.BlockDev {
	return probe.BlockDev{Name: "sdx", Path: createDev, MajMin: "8:16", Type: "disk", Size: 500 << 30, Model: "Disk 500", Serial: "S123ABC"}
}

func diskTarget(n probe.BlockDev) probe.CreateTarget {
	return probe.CreateTarget{ID: "b:" + n.MajMin, Found: true, Node: n, Roots: []probe.BlockDev{n}, ByID: []string{"ata-Disk_500_S123ABC"}}
}

// partTarget is the blank partition /dev/sdx2 of a GPT disk; siblings are
// the disk's other partitions, listed before it.
func partTarget(siblings ...probe.BlockDev) probe.CreateTarget {
	part := probe.BlockDev{Name: "sdx2", Path: "/dev/sdx2", MajMin: "8:18", Type: "part", Size: 100 << 30, PTType: "gpt"}
	disk := blankDisk()
	disk.PTType = "gpt"
	disk.Children = append(slices.Clone(siblings), part)
	return probe.CreateTarget{ID: "b:8:18", Found: true, Node: part, ParentPTType: "gpt", Roots: []probe.BlockDev{disk},
		Blkid: []string{"PART_ENTRY_SCHEME=gpt", "PART_ENTRY_NUMBER=2", "PART_ENTRY_DISK=8:16"}}
}

func createReq(t probe.CreateTarget) DataDiskCreate {
	return DataDiskCreate{Device: t.Node.Path, Target: t}
}

func blankVol(dev string) *luks.Volume { return &luks.Volume{Device: dev} }

func buildCreateReq(r DataDiskCreate) (*Plan, error) {
	return Build(r, blankVol(r.Device), goodFacts())
}

func TestCreateTyped(t *testing.T) {
	p, err := buildCreateReq(createReq(diskTarget(blankDisk())))
	if err != nil {
		t.Fatal(err)
	}
	if p.Op != OpCreate || !p.BlankBefore || p.UUID != "" || p.Device != createDev {
		t.Fatalf("header %+v", p)
	}
	if got := stepIDs(p); !slices.Equal(got, []string{"format", "verify"}) {
		t.Fatalf("steps %v", got)
	}
	golden := map[string]string{
		"format": cs262 + " luksFormat -q --type luks2 --verify-passphrase " + createDev,
		"verify": cs262 + " open --test-passphrase --disable-external-tokens --tries=1 --key-slot 0 " + createDev,
	}
	for id, want := range golden {
		if got := argv(stepByID(p, id)); got != want {
			t.Errorf("%s argv:\n got %s\nwant %s", id, got, want)
		}
	}
	f, v := stepByID(p, "format"), stepByID(p, "verify")
	if !f.PointOfNoReturn || f.Rollback != nil || f.Attempts != 1 || f.UsesSecret || f.ProvesHuman || f.Cmd.Stdin != runner.StdinTTY || f.Prompt == "" {
		t.Errorf("format flags %+v", f)
	}
	if !slices.Equal(f.Expect.Added, []luks.SlotKind{luks.KindPassword}) || !slices.Equal(f.Expect.AddedIDs, []luks.SlotID{0}) {
		t.Errorf("format expect %+v", f.Expect)
	}
	if !v.ProvesHuman || v.ProvenNewSlot != "format" || v.Attempts != 3 || v.Cmd.Stdin != runner.StdinTTY {
		t.Errorf("verify flags %+v", v)
	}
	if len(p.After.Slots) != 1 || p.After.Slots[0].ID != 0 || p.After.Slots[0].Kind != luks.KindPassword || len(p.After.Tokens) != 0 {
		t.Errorf("after %+v", p.After)
	}
	if c := p.Create; c == nil || c.Confirm != "S123ABC" || !c.BySerial || c.Target.ID != "b:8:16" {
		t.Errorf("create %+v", c)
	}
	if !hasWarn(p, "cannot be undone") {
		t.Errorf("warnings %v", p.Warns)
	}
}

func TestCreateGenerated(t *testing.T) {
	r := createReq(diskTarget(blankDisk()))
	r.Generate = true
	p, err := buildCreateReq(r)
	if err != nil {
		t.Fatal(err)
	}
	if got := stepIDs(p); !slices.Equal(got, []string{"generate", "format", "verify"}) {
		t.Fatalf("steps %v", got)
	}
	f := stepByID(p, "format")
	if got, want := argv(f), cs262+" luksFormat -q --type luks2 "+createDev+" /dev/fd/3"; got != want {
		t.Errorf("format argv:\n got %s\nwant %s", got, want)
	}
	if !f.UsesSecret || f.Prompt != "" || !f.PointOfNoReturn || f.Rollback != nil {
		t.Errorf("format flags %+v", f)
	}
}

func TestCreatePartitionAllowed(t *testing.T) {
	// PART_ENTRY_* tags and the disk's own PTTYPE describe the partition's
	// place in its table, not content; an unused sibling is fine.
	idle := probe.BlockDev{Name: "sdx1", Path: "/dev/sdx1", MajMin: "8:17", Type: "part", FSType: "ext4", PTType: "gpt"}
	p, err := buildCreateReq(createReq(partTarget(idle)))
	if err != nil {
		t.Fatal(err)
	}
	if p.Device != "/dev/sdx2" {
		t.Fatalf("device %s", p.Device)
	}
}

func TestCreateMinimumSize(t *testing.T) {
	n := blankDisk()
	n.Size, n.Serial = MinCreateSize, ""
	p, err := buildCreateReq(createReq(diskTarget(n)))
	if err != nil {
		t.Fatal(err)
	}
	if c := p.Create; c.BySerial || c.Confirm != "67108864" {
		t.Errorf("without a serial the size is typed: %+v", c)
	}
}

func TestCreateRefusals(t *testing.T) {
	disk := func(f func(*probe.BlockDev)) DataDiskCreate {
		n := blankDisk()
		f(&n)
		return createReq(diskTarget(n))
	}
	part := func(f func(*probe.CreateTarget), siblings ...probe.BlockDev) DataDiskCreate {
		tg := partTarget(siblings...)
		if f != nil {
			f(&tg)
		}
		return createReq(tg)
	}
	sib := func(f func(*probe.BlockDev)) probe.BlockDev {
		n := probe.BlockDev{Name: "sdx1", Path: "/dev/sdx1", MajMin: "8:17", Type: "part", PTType: "gpt"}
		f(&n)
		return n
	}
	tgt := func(f func(*probe.CreateTarget)) DataDiskCreate {
		tg := diskTarget(blankDisk())
		f(&tg)
		return createReq(tg)
	}
	child := probe.BlockDev{Name: "sdx1", Path: "/dev/sdx1", MajMin: "8:17", Type: "part"}
	mountedChild := child
	mountedChild.Mountpoints = []string{"/data"}
	tests := []struct {
		name  string
		req   DataDiskCreate
		inErr string
	}{
		{"--device given", func() DataDiskCreate { r := createReq(diskTarget(blankDisk())); r.DeviceFlag = createDev; return r }(), "does not take --device"},
		{"not reported by lsblk", tgt(func(t *probe.CreateTarget) { t.Found = false }), "lsblk does not report"},
		{"no disk tree", tgt(func(t *probe.CreateTarget) { t.Roots = nil }), "which disk holds"},
		{"unknown type", disk(func(n *probe.BlockDev) { n.Type = "loop" }), `type "loop"`},
		{"crypt mapping", disk(func(n *probe.BlockDev) { n.Type = "crypt" }), `type "crypt"`},
		{"empty type", disk(func(n *probe.BlockDev) { n.Type = "" }), `type ""`},
		{"read-only", disk(func(n *probe.BlockDev) { n.RO = true }), "read-only"},
		{"too small", disk(func(n *probe.BlockDev) { n.Size = MinCreateSize - 1 }), "at least 67108864 bytes"},
		{"partition table", disk(func(n *probe.BlockDev) { n.PTType = "gpt" }), "gpt partition table"},
		{"child partitions", disk(func(n *probe.BlockDev) { n.Children = []probe.BlockDev{child} }), "child devices: /dev/sdx1"},
		{"mounted child", disk(func(n *probe.BlockDev) { n.Children = []probe.BlockDev{mountedChild} }), "child devices"},
		{"fs signature", disk(func(n *probe.BlockDev) { n.FSType = "ext4" }), "ext4 signature"},
		{"luks signature", disk(func(n *probe.BlockDev) { n.FSType = "crypto_LUKS" }), "crypto_LUKS signature"},
		{"wipefs only", tgt(func(t *probe.CreateTarget) { t.Wipefs = []string{"xfs at 0x0"} }), "wipefs finds xfs at 0x0"},
		{"blkid only", tgt(func(t *probe.CreateTarget) { t.Blkid = []string{"TYPE=btrfs"} }), "blkid finds TYPE=btrfs"},
		{"blkid part entry on a disk", tgt(func(t *probe.CreateTarget) { t.Blkid = []string{"PART_ENTRY_SCHEME=gpt"} }), "blkid finds PART_ENTRY_SCHEME=gpt"},
		{"blkid content on a partition", part(func(t *probe.CreateTarget) { t.Blkid = append(t.Blkid, "PTTYPE=dos") }), "blkid finds PTTYPE=dos"},
		{"nested partition table", part(func(t *probe.CreateTarget) { t.Node.PTType = "dos" }), "dos partition table"},
		{"holders", disk(func(n *probe.BlockDev) { n.Holders = []string{"dm-3"} }), "in use: held by dm-3"},
		{"mounted", disk(func(n *probe.BlockDev) { n.Mountpoints = []string{"/mnt"} }), "in use: mounted at /mnt"},
		{"swap", disk(func(n *probe.BlockDev) { n.Swap = true }), "in use: active swap"},
		{"swap by lsblk", disk(func(n *probe.BlockDev) { n.Mountpoints = []string{"[SWAP]"} }), "mounted at [SWAP]"},
		{"root uuid on cmdline (sibling)", part(nil, sib(func(n *probe.BlockDev) { n.FSType, n.UUID, n.RootLUKS = "crypto_LUKS", "u", true })), "root LUKS volume"},
		{"mounted sibling", part(nil, sib(func(n *probe.BlockDev) { n.Mountpoints = []string{"/boot"} })), "/dev/sdx1 is mounted at /boot"},
		{"swapped sibling", part(nil, sib(func(n *probe.BlockDev) { n.Swap = true })), "/dev/sdx1 is active swap"},
		{"held sibling", part(nil, sib(func(n *probe.BlockDev) { n.Holders = []string{"dm-0"} })), "held by dm-0"},
		{"open luks below sibling", part(nil, sib(func(n *probe.BlockDev) {
			n.Children = []probe.BlockDev{{Name: "dm-0", Path: "/dev/mapper/luks-x", Type: "crypt"}}
		})), "open LUKS mapping"},
		{"mounted whole disk of the partition", part(func(t *probe.CreateTarget) { t.Roots[0].Mountpoints = []string{"/srv"} }), "/dev/sdx is mounted at /srv"},
		{"crypttab reference", func() DataDiskCreate {
			r := createReq(diskTarget(blankDisk()))
			r.Refs = []sysconf.Ref{{File: "/etc/crypttab", Num: 3, Raw: "data /dev/sdx none"}}
			return r
		}(), "/etc/crypttab:3: data /dev/sdx none"},
		{"fstab reference", func() DataDiskCreate {
			r := createReq(diskTarget(blankDisk()))
			r.Refs = []sysconf.Ref{{File: "/etc/fstab", Num: 1, Raw: "/dev/sdx /mnt auto defaults 0 0"}}
			return r
		}(), "/etc/fstab:1"},
		{"crypttab unparsable", func() DataDiskCreate {
			r := createReq(diskTarget(blankDisk()))
			r.RefsProblem = "/etc/crypttab line 2 cannot be parsed"
			return r
		}(), "cannot be parsed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := buildCreateReq(tt.req)
			r := refusal(t, err)
			if !strings.Contains(r.Reason+r.Hint, tt.inErr) {
				t.Errorf("reason %q, want %q", r.Reason, tt.inErr)
			}
			if CreatePrecheck(tt.req) == nil {
				t.Error("CreatePrecheck accepts what Build refuses")
			}
		})
	}
}

func TestCreateKeymapRefusal(t *testing.T) {
	r := createReq(diskTarget(blankDisk()))
	r.Generate = true
	f := goodFacts()
	f.BootKeymap, f.BootKeymapSource, f.Deployments = "", "", nil
	if _, err := Build(r, blankVol(createDev), f); refusal(t, err).Invariant != "I5" {
		t.Fatalf("want I5, got %v", err)
	}
	r.KeymapConfirmed = true
	if _, err := Build(r, blankVol(createDev), f); err != nil {
		t.Fatal(err)
	}
}

func TestCreateMalformedInput(t *testing.T) {
	r := createReq(diskTarget(blankDisk()))
	if _, err := Build(r, mkVol(pw(0)), goodFacts()); err == nil || IsRefusal(err) {
		t.Errorf("a volume with a header: %v", err)
	}
	if _, err := Build(r, blankVol("/dev/other"), goodFacts()); err == nil || IsRefusal(err) {
		t.Errorf("another device: %v", err)
	}
}

func TestConfirmToken(t *testing.T) {
	for _, c := range []struct {
		serial string
		want   string
		by     bool
	}{
		{"S123ABC", "S123ABC", true},
		{"  WD-WMC 4N0 ", "WD-WMC 4N0", true},
		{"", "536870912000", false},
		{"   ", "536870912000", false},
		{"serié", "536870912000", false},
		{"bad\x01", "536870912000", false},
	} {
		n := blankDisk()
		n.Serial = c.serial
		if got, by := confirmToken(n); got != c.want || by != c.by {
			t.Errorf("%q: %q %v", c.serial, got, by)
		}
	}
}

func TestCreateRecheck(t *testing.T) {
	planned := createReq(partTarget())
	if r := CreateRecheck(planned, planned); r != nil {
		t.Fatalf("identical facts refused: %v", r)
	}
	tests := []struct {
		name  string
		mut   func(*DataDiskCreate)
		inErr string
	}{
		{"other device number", func(r *DataDiskCreate) { r.Target.ID = "b:8:34" }, "device number"},
		{"resized", func(r *DataDiskCreate) { r.Target.Node.Size++ }, "lsblk's description of it"},
		{"serial", func(r *DataDiskCreate) { r.Target.Node.Serial = "X" }, "lsblk's description of it"},
		{"disk changed", func(r *DataDiskCreate) { r.Target.Roots[0].Model = "Other" }, "lsblk's description of its disk"},
		{"by-id", func(r *DataDiskCreate) { r.Target.ByID = []string{"usb-x"} }, "by-id"},
		{"part entry changed", func(r *DataDiskCreate) { r.Target.Blkid = []string{"PART_ENTRY_NUMBER=3"} }, "signatures"},
		{"now mounted sibling", func(r *DataDiskCreate) {
			r.Target.Roots[0].Children = append([]probe.BlockDev{{Name: "sdx1", Path: "/dev/sdx1", Type: "part", Mountpoints: []string{"/"}}}, r.Target.Roots[0].Children...)
		}, "immediately before formatting"},
		{"now a signature", func(r *DataDiskCreate) { r.Target.Wipefs = []string{"ext4 at 0x438"} }, "immediately before formatting"},
	}
	for _, tt := range tests {
		now := createReq(partTarget())
		tt.mut(&now)
		r := CreateRecheck(planned, now)
		if r == nil || !strings.Contains(r.Reason, tt.inErr) {
			t.Errorf("%s: %v", tt.name, r)
		}
	}
}

func TestCheckRejectsUnsafeCreatePlans(t *testing.T) {
	typed := func(t *testing.T) *Plan {
		p, err := buildCreateReq(createReq(diskTarget(blankDisk())))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	gen := func(t *testing.T) *Plan {
		r := createReq(diskTarget(blankDisk()))
		r.Generate = true
		p, err := buildCreateReq(r)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	pass := func(t *testing.T) *Plan { return mustBuild(t, PassphraseChange{}, mkVol(pw(0))) }
	tests := []struct {
		name  string
		base  func(*testing.T) *Plan
		mut   func(*Plan)
		inErr string
	}{
		{"no-header Before for another op", pass, func(p *Plan) { p.BlankBefore = true }, "only a datadisk-create plan"},
		{"create without BlankBefore", typed, func(p *Plan) { p.BlankBefore = false }, "must start from a blank device"},
		{"create renamed", typed, func(p *Plan) { p.Op = "passphrase-change" }, "only a datadisk-create plan"},
		{"blank Before with a UUID", typed, func(p *Plan) { p.Before.UUID = testUUID }, "no UUID"},
		{"blank Before with a slot", typed, func(p *Plan) { p.Before.Slots = []luks.Slot{{ID: 0, Kind: luks.KindPassword}} }, "no UUID, slots"},
		{"format with rollback", typed, func(p *Plan) {
			p.Steps[0].Rollback = &Step{ID: "rb", Action: ActKillSlot, Cmd: cs(argsKillSlot(createDev, "0")...), Attempts: 1, Expect: Expect{RemovedNew: []string{"format"}}}
		}, "I7: format cannot be undone"},
		{"format not PNR", typed, func(p *Plan) { p.Steps[0].PointOfNoReturn = false }, "I7: format must be the point of no return"},
		{"format proves human", typed, func(p *Plan) { p.Steps[0].ProvesHuman = true; p.Steps[0].ProvenNewSlot = "format" }, "I4"},
		{"format retried", typed, func(p *Plan) { p.Steps[0].Attempts = 2 }, "exactly once"},
		{"format without TTY", typed, func(p *Plan) { p.Steps[0].Cmd.Stdin = runner.StdinNull }, "TTY"},
		{"format argv extra option", typed, func(p *Plan) {
			p.Steps[0].Cmd.Args = append([]string{"luksFormat", "--pbkdf", "pbkdf2"}, p.Steps[0].Cmd.Args[1:]...)
		}, "format argv must be"},
		{"format other slot", typed, func(p *Plan) { p.Steps[0].Expect.AddedIDs = []luks.SlotID{1} }, "password slot 0"},
		{"format adds a token slot", typed, func(p *Plan) { p.Steps[0].Expect.Added = []luks.SlotKind{luks.KindTPM2} }, "password slot 0"},
		{"format removes", typed, func(p *Plan) { p.Steps[0].Expect.Removed = []luks.SlotID{0} }, "remove nothing"},
		{"format twice", typed, func(p *Plan) {
			f := p.Steps[0]
			f.ID = "format2"
			p.Steps = append(p.Steps, f)
		}, "exactly once"},
		{"verify before format", typed, func(p *Plan) { p.Steps[0], p.Steps[1] = p.Steps[1], p.Steps[0] }, "first command"},
		{"no verify", typed, func(p *Plan) { deleteStep(p, "verify") }, "I3"},
		{"no format", typed, func(p *Plan) { deleteStep(p, "format") }, "first command"},
		{"only generate", gen, func(p *Plan) { p.Steps = p.Steps[:1] }, "needs a format step"},
		{"generated format without fd 3", gen, func(p *Plan) { p.Steps[1].UsesSecret = false }, "UsesSecret and /dev/fd/3"},
		{"typed format variant with the secret", gen, func(p *Plan) { p.Steps[1].Cmd.Args = argsFormatTyped(createDev) }, "UsesSecret and /dev/fd/3"},
		{"format before generate", gen, func(p *Plan) { p.Steps[0], p.Steps[1] = p.Steps[1], p.Steps[0] }, "before it is generated"},
		{"format on another device", typed, func(p *Plan) { p.Steps[0].Cmd.Args[5] = "/dev/sdy" }, "device"},
		{"format in a header plan", pass, func(p *Plan) {
			p.Steps = append([]Step{{ID: "format", Action: ActFormat, Cmd: tty(cs(argsFormatTyped(testDev)...)), Attempts: 1,
				Expect: Expect{Added: []luks.SlotKind{luks.KindPassword}, AddedIDs: []luks.SlotID{0}}, PointOfNoReturn: true}}, p.Steps...)
		}, "only allowed on a device without a LUKS header"},
		{"kill the only slot afterwards", typed, func(p *Plan) {
			p.Steps = append(p.Steps, Step{ID: "kill", Action: ActKillSlot, Cmd: cs(argsKillSlot(createDev, "0")...), Attempts: 1,
				Expect: Expect{RemovedNew: []string{"format"}}, PointOfNoReturn: true})
		}, "I4"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := tt.base(t)
			if err := Check(p); err != nil {
				t.Fatalf("base plan fails: %v", err)
			}
			tt.mut(p)
			err := Check(p)
			if err == nil || !strings.Contains(err.Error(), tt.inErr) {
				t.Fatalf("got %v, want error containing %q", err, tt.inErr)
			}
		})
	}
}

// ---------------------------------------------------------------- properties

// genCreate draws a target over every refusal dimension of design §5.6.
// ok is an independent model: the request must be planned iff no
// dimension is set.
func genCreate(t *rapid.T) (r DataDiskCreate, ok bool) {
	one := func(label string) bool { return rapid.IntRange(0, 7).Draw(t, label) == 0 }
	isPart := rapid.Bool().Draw(t, "part")
	var tg probe.CreateTarget
	sibling := probe.BlockDev{Name: "sdx1", Path: "/dev/sdx1", MajMin: "8:17", Type: "part", PTType: "gpt"}
	if isPart {
		tg = partTarget(sibling)
	} else {
		tg = diskTarget(blankDisk())
	}
	ok = true
	set := func(label string, f func()) {
		if one(label) {
			f()
			ok = false
		}
	}
	n := &tg.Node
	set("flag", func() { r.DeviceFlag = createDev })
	set("found", func() { tg.Found = false })
	set("type", func() { n.Type = rapid.SampledFrom([]string{"loop", "crypt", "rom", "lvm", ""}).Draw(t, "typ") })
	set("ro", func() { n.RO = true })
	set("small", func() { n.Size = uint64(rapid.IntRange(0, MinCreateSize-1).Draw(t, "size")) })
	set("fstype", func() { n.FSType = "ext4" })
	set("pttype", func() { n.PTType = "dos" })
	set("children", func() { n.Children = []probe.BlockDev{{Name: "x1", Path: "/dev/x1", Type: "part"}} })
	set("wipefs", func() { tg.Wipefs = []string{"vfat at 0x52"} })
	set("blkid", func() { tg.Blkid = append(slices.Clone(tg.Blkid), "TYPE=xfs") })
	set("holders", func() { n.Holders = []string{"dm-1"} })
	set("mounted", func() { n.Mountpoints = []string{"/x"} })
	set("swap", func() { n.Swap = true })
	set("rootluks", func() { n.RootLUKS = true })
	if isPart {
		set("sibling", func() {
			s := &tg.Roots[0].Children[0]
			switch rapid.IntRange(0, 4).Draw(t, "use") {
			case 0:
				s.Mountpoints = []string{"/"}
			case 1:
				s.Swap = true
			case 2:
				s.Holders = []string{"dm-0"}
			case 3:
				s.RootLUKS = true
			case 4:
				s.Children = []probe.BlockDev{{Name: "dm-0", Type: "crypt"}}
			}
		})
	}
	// Copy the mutated node into its disk's tree in Roots, as the probe
	// would report it.
	if !isPart {
		tg.Roots[0] = *n
	} else {
		tg.Roots[0].Children[1] = *n
	}
	r.Device, r.Target = n.Path, tg
	set("refs", func() { r.Refs = []sysconf.Ref{{File: "/etc/fstab", Num: 1, Raw: "x"}} })
	set("refsproblem", func() { r.RefsProblem = "cannot tell" })
	r.Generate = rapid.Bool().Draw(t, "generate")
	r.KeymapConfirmed = true
	return r, ok
}

// TestPropertyBuildCreate: a create plan exists exactly when no §5.6
// refusal applies, and then it formats once (point of no return, no
// rollback), verifies slot 0 by typing and ends with exactly that slot.
func TestPropertyBuildCreate(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		r, ok := genCreate(t)
		p, err := Build(r, blankVol(r.Device), goodFacts())
		if ok != (err == nil) {
			t.Fatalf("model says plannable=%v, Build: %v", ok, err)
		}
		if err != nil {
			if !IsRefusal(err) {
				t.Fatalf("non-refusal error: %v", err)
			}
			return
		}
		if err := Check(p); err != nil {
			t.Fatal(err)
		}
		checkCreateModel(t, p)
	})
}

// TestPropertyCheckMutationsCreate: a mutated create plan that Check
// accepts still satisfies the independent model.
func TestPropertyCheckMutationsCreate(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		r := createReq(diskTarget(blankDisk()))
		r.Generate, r.KeymapConfirmed = rapid.Bool().Draw(t, "generate"), true
		p, err := Build(r, blankVol(r.Device), goodFacts())
		if err != nil {
			t.Fatal(err)
		}
		for range rapid.IntRange(1, 3).Draw(t, "nmut") {
			mutatePlan(t, p)
			if rapid.IntRange(0, 5).Draw(t, "flipBlank") == 0 {
				p.BlankBefore = !p.BlankBefore
			}
		}
		if Check(p) != nil {
			return
		}
		checkCreateModel(t, p)
	})
}

// checkCreateModel is an independent model of a create plan's safety.
func checkCreateModel(t *rapid.T, p *Plan) {
	if p.Op != OpCreate || !p.BlankBefore || p.Before.UUID != "" || len(p.Before.Slots)+len(p.Before.Tokens) > 0 {
		t.Fatalf("not a create plan on a blank device: %+v", p)
	}
	formats, verified := 0, false
	for i, st := range p.Steps {
		switch st.Action {
		case ActGenerateSecret:
			if formats > 0 {
				t.Fatal("generate after format")
			}
		case ActFormat:
			formats++
			if st.Rollback != nil || !st.PointOfNoReturn || st.ProvesHuman {
				t.Fatalf("format %+v", st)
			}
			want := argsFormatTyped(p.Device)
			if st.UsesSecret {
				want = argsFormatGenerated(p.Device)
			}
			if !slices.Equal(st.Cmd.Args, want) || st.Cmd.Path != runner.Cryptsetup {
				t.Fatalf("format argv %q", st.Cmd.Args)
			}
		default:
			if formats == 0 {
				t.Fatalf("step %d (%s) runs before format", i, st.Action)
			}
			if len(st.Expect.Removed)+len(st.Expect.RemovedNew)+len(st.Expect.MayRemove) > 0 {
				t.Fatalf("step %s removes a slot", st.ID)
			}
			// The typed test of slot 0 is what proves the new passphrase,
			// whatever the step claims.
			if st.Action == ActVerifySlot && slices.Contains(st.Cmd.Args, "--test-passphrase") {
				if ks, _ := flagValue(st.Cmd.Args, "--key-slot"); ks == "0" || ks == Placeholder(PHNewSlot, "format") {
					verified = true
				}
			}
		}
	}
	if formats != 1 || !verified {
		t.Fatalf("formats=%d verified=%v: %v", formats, verified, stepIDs(p))
	}
	if sim, err := Simulate(p); err != nil || len(sim.Slots) == 0 || len(humanSlots(&sim)) == 0 {
		t.Fatalf("end state %+v, %v", sim, err)
	}
}
