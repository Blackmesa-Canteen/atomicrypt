package plan

import (
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/sysconf"
)

// OpCreate is the Op of a datadisk-create plan.
const OpCreate = "datadisk-create"

// MinCreateSize is the smallest device datadisk create formats (64 MiB).
const MinCreateSize = 64 << 20

// DataDiskCreate puts LUKS2 on a provably blank, non-system disk or
// partition and sets its first passphrase (design §5.6). The CLI gathers
// every fact; the planner only decides.
type DataDiskCreate struct {
	Device     string // DEVICE as given on the command line
	DeviceFlag string // the global --device; any value is refused

	Target      probe.CreateTarget
	Refs        []sysconf.Ref // crypttab/fstab lines that resolve to the device
	RefsProblem string        // why crypttab/fstab could not be checked ("" = checked)

	Generate        bool
	KeymapConfirmed bool // as for PassphraseChange (I5)
}

// Create is what a datadisk-create plan shows and asks beyond its steps.
type Create struct {
	Target probe.CreateTarget
	// Confirm is what the user must type after the plan confirmation: the
	// serial number (BySerial), else the size in bytes.
	Confirm  string
	BySerial bool
}

// notBlankHint is shown with every "not blank" refusal.
const notBlankHint = "datadisk create only formats a device that holds nothing; it never wipes. If the data on it is really not needed, check that it is the right disk and wipe it yourself first (for example: wipefs -a DEVICE)"

// CreateDeviceFlagRefusal is the refusal for the global --device, which
// datadisk create does not accept: the device must be named exactly once.
func CreateDeviceFlagRefusal(flag string) *Refusal {
	return refuse("precondition",
		fmt.Sprintf("datadisk create does not take --device (%s); name the device only as DEVICE", flag),
		"atomicrypt datadisk create DEVICE")
}

// CreateUnknownRefusal is the refusal when a check of design §5.6 could not
// be made (lsblk, wipefs or blkid failed, /sys or /proc unreadable).
func CreateUnknownRefusal(dev string, err error) *Refusal {
	return refuse("precondition", fmt.Sprintf("cannot tell whether %s is blank and unused: %v", dev, err), "")
}

// CreatePrecheck applies every refusal of design §5.6 to the gathered
// facts. The CLI runs it at plan time (through Build) and again immediately
// before formatting (CreateRecheck).
func CreatePrecheck(r DataDiskCreate) *Refusal {
	if r.DeviceFlag != "" {
		return CreateDeviceFlagRefusal(r.DeviceFlag)
	}
	dev, t, n := r.Device, r.Target, r.Target.Node
	pre := func(format string, a ...any) *Refusal { return refuse("precondition", fmt.Sprintf(format, a...), "") }
	switch {
	case !t.Found:
		return pre("lsblk does not report %s, so atomicrypt cannot tell what it is or whether it is in use", dev)
	case len(t.Roots) == 0:
		return pre("lsblk does not show which disk holds %s", dev)
	case n.Type != "disk" && n.Type != "part":
		return pre("lsblk reports %s as type %q; only a whole disk (disk) or a partition (part) can be formatted", dev, n.Type)
	case n.RO:
		return pre("%s is read-only", dev)
	case n.Size < MinCreateSize:
		return pre("%s is %d bytes; datadisk create needs at least %d bytes (64 MiB)", dev, n.Size, MinCreateSize)
	}
	if why := notBlank(t); why != "" {
		return refuse("precondition", fmt.Sprintf("%s is not blank: %s", dev, why), notBlankHint)
	}
	if why := inUse(n); why != "" {
		return pre("%s is in use: %s", dev, why)
	}
	for _, root := range t.Roots {
		if why := treeInUse(root); why != "" {
			return refuse("precondition",
				fmt.Sprintf("%s is on the disk %s, which is in use (%s); atomicrypt treats such a disk as the system disk and formats nothing on it", dev, root.Path, why),
				"datadisk create is for a separate, unused disk; a blank partition on the system disk is out of scope")
		}
	}
	if r.RefsProblem != "" {
		return pre("%s", r.RefsProblem)
	}
	if len(r.Refs) > 0 {
		var b strings.Builder
		fmt.Fprintf(&b, "%s is referenced by the system configuration:", dev)
		for _, l := range r.Refs {
			b.WriteString("\n  " + l.String())
		}
		return refuse("precondition", b.String(), "remove or correct those lines first if the disk is really meant to be formatted")
	}
	return nil
}

// notBlank says why the target is not provably blank ("" = blank).
func notBlank(t probe.CreateTarget) string {
	n := t.Node
	var why []string
	if n.FSType != "" {
		why = append(why, fmt.Sprintf("lsblk reports a %s signature", n.FSType))
	}
	// For a partition lsblk reports the partition table of its disk.
	if n.PTType != "" && (n.Type != "part" || n.PTType != t.ParentPTType) {
		why = append(why, fmt.Sprintf("lsblk reports a %s partition table", n.PTType))
	}
	if len(n.Children) > 0 {
		names := make([]string, len(n.Children))
		for i, c := range n.Children {
			names[i] = c.Path
		}
		why = append(why, "it has child devices: "+strings.Join(names, ", "))
	}
	if len(t.Wipefs) > 0 {
		why = append(why, "wipefs finds "+strings.Join(t.Wipefs, ", "))
	}
	var tags []string
	for _, tag := range t.Blkid {
		// blkid describes a partition's own entry in its disk's table with
		// PART_ENTRY_* tags; anything else is content.
		if n.Type == "part" && strings.HasPrefix(tag, "PART_ENTRY_") {
			continue
		}
		tags = append(tags, tag)
	}
	if len(tags) > 0 {
		why = append(why, "blkid finds "+strings.Join(tags, " "))
	}
	return strings.Join(why, "; ")
}

// inUse says how the node itself is in use ("" = unused).
func inUse(n probe.BlockDev) string {
	var why []string
	if len(n.Mountpoints) > 0 {
		why = append(why, "mounted at "+strings.Join(n.Mountpoints, ", "))
	}
	if n.Swap {
		why = append(why, "active swap")
	}
	if len(n.Holders) > 0 {
		why = append(why, "held by "+strings.Join(n.Holders, ", "))
	}
	if n.Type == "crypt" {
		why = append(why, "an open LUKS mapping")
	}
	if n.RootLUKS {
		why = append(why, "the root LUKS volume named on the kernel command line")
	}
	return strings.Join(why, ", ")
}

// treeInUse returns the first use found in the tree under root, the disk
// itself included ("" = nothing in use).
func treeInUse(root probe.BlockDev) string {
	if why := inUse(root); why != "" {
		return root.Path + " is " + why
	}
	for _, c := range root.Children {
		if why := treeInUse(c); why != "" {
			return why
		}
	}
	return ""
}

// CreateRecheck compares the facts gathered immediately before formatting
// (now) with those the plan was made from: every check must pass again and
// every answer must be the same (design §5.6).
func CreateRecheck(planned, now DataDiskCreate) *Refusal {
	if r := CreatePrecheck(now); r != nil {
		r.Reason = "immediately before formatting: " + r.Reason
		return r
	}
	var diff []string
	add := func(changed bool, what string) {
		if changed {
			diff = append(diff, what)
		}
	}
	a, b := planned.Target, now.Target
	add(a.ID != b.ID, "the device number behind the path")
	add(!reflect.DeepEqual(a.Node, b.Node), "lsblk's description of it")
	add(a.ParentPTType != b.ParentPTType || !reflect.DeepEqual(a.Roots, b.Roots), "lsblk's description of its disk")
	add(!reflect.DeepEqual(a.ByID, b.ByID), "its /dev/disk/by-id names")
	add(!reflect.DeepEqual(a.Wipefs, b.Wipefs) || !reflect.DeepEqual(a.Blkid, b.Blkid), "the signatures found on it")
	add(!reflect.DeepEqual(planned.Refs, now.Refs) || planned.RefsProblem != now.RefsProblem, "the crypttab/fstab lines that refer to it")
	if len(diff) > 0 {
		return refuse("precondition",
			fmt.Sprintf("%s changed since the plan was made (%s); nothing was written", planned.Device, strings.Join(diff, ", ")),
			"check which disk this is, then run the command again")
	}
	return nil
}

// confirmToken is what the user types to confirm the target: the serial
// number when lsblk reports a typeable one, else the size in bytes.
func confirmToken(n probe.BlockDev) (string, bool) {
	s := strings.TrimSpace(n.Serial)
	if s != "" && strings.Trim(s, " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~") == "" {
		return s, true
	}
	return strconv.FormatUint(n.Size, 10), false
}

func buildCreate(r DataDiskCreate, v *luks.Volume, f probe.Facts) (*Plan, error) {
	if v.Device != r.Device {
		return nil, fmt.Errorf("plan: volume device %q differs from the requested device %q", v.Device, r.Device)
	}
	if v.UUID != "" || len(v.Slots) > 0 || len(v.Tokens) > 0 {
		return nil, errors.New("plan: datadisk create starts from a device without a LUKS header")
	}
	if ref := CreatePrecheck(r); ref != nil {
		return nil, ref
	}
	kw, ref := checkKeymap(f, r.Generate, r.KeymapConfirmed)
	if ref != nil {
		return nil, ref
	}

	p := newPlan(OpCreate, v)
	p.BlankBefore = true
	dev := v.Device
	tok, bySerial := confirmToken(r.Target.Node)
	p.Create = &Create{Target: r.Target, Confirm: tok, BySerial: bySerial}

	format := Step{
		ID:              "format",
		Action:          ActFormat,
		Attempts:        1,
		Expect:          Expect{Added: []luks.SlotKind{luks.KindPassword}, AddedIDs: []luks.SlotID{0}},
		PointOfNoReturn: true,
	}
	verifyPrompt := "your NEW disk passphrase, typed by hand"
	if r.Generate {
		p.Steps = append(p.Steps, Step{
			ID:          "generate",
			Action:      ActGenerateSecret,
			Description: "generate a passphrase, show it once and have you type it back",
			Attempts:    1,
		})
		format.Description = fmt.Sprintf("format %s as LUKS2 with the generated passphrase in slot 0", dev)
		format.Cmd = tty(cs(argsFormatGenerated(dev)...))
		format.UsesSecret = true
		verifyPrompt = "the NEW generated passphrase, typed exactly as shown (words: single spaces between words; letters: letters only, no spaces)"
	} else {
		format.Description = fmt.Sprintf("format %s as LUKS2 and set its first passphrase in slot 0", dev)
		format.Prompt = "a NEW passphrase for this disk, twice (it has no passphrase yet)"
		format.Cmd = tty(cs(argsFormatTyped(dev)...))
	}
	p.Steps = append(p.Steps, format, Step{
		ID:            "verify",
		Action:        ActVerifySlot,
		Description:   "verify the new passphrase by typing it (slot 0)",
		Prompt:        verifyPrompt,
		Cmd:           tty(cs(argsVerifySlot(dev, "0")...)),
		Attempts:      3,
		ProvesHuman:   true,
		ProvenNewSlot: "format",
	})
	p.Proves = []string{
		"lsblk, wipefs and blkid found no partition table, file system or other signature on " + dev + ", and nothing on its disk is in use",
		"the new passphrase opens slot 0 when typed by hand",
	}
	p.NotProv = []string{
		"that " + dev + " holds nothing you need: data without a recognizable header looks blank to these tools",
		"that " + dev + " is the disk you mean: compare its serial number and size with the disk itself",
	}
	p.Warns = append([]string{"formatting overwrites the start of " + dev + "; it cannot be undone (no rollback)"}, kw...)
	return p, nil
}
