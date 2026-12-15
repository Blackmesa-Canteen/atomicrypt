package plan

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/sysconf"
)

// Default data-disk paths (design §5.5); the CLI's test hooks replace them
// with paths under a test directory.
const (
	DefaultCrypttab = "/etc/crypttab"
	DefaultFstab    = "/etc/fstab"
	DefaultKeysDir  = "/etc/cryptsetup-keys.d"
)

var nameRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// ValidName reports whether name may be used as a crypttab / mapper name and
// as the base name of its key file.
func ValidName(name string) bool {
	return name != "." && name != ".." && nameRE.MatchString(name)
}

// KeyfilePath returns <keysDir>/<name>.key; ok is false for an invalid name.
func KeyfilePath(keysDir, name string) (string, bool) {
	if !ValidName(name) {
		return "", false
	}
	return path.Join(keysDir, name+".key"), true
}

// DataDiskPrecheck refuses a disk that must never get a key file, before
// its header is even read: the system disk (the key would be stored on the
// disk it unlocks) and anything that is not LUKS2.
func DataDiskPrecheck(d probe.LUKSDevice) *Refusal {
	if d.IsRoot {
		return refuse("precondition",
			fmt.Sprintf("%s is the system disk (its UUID is on the kernel command line); its key file would be stored on the disk it unlocks", d.Path),
			"datadisk auto-unlock is for additional data disks; for the system disk see `atomicrypt tpm enroll`")
	}
	switch d.Version {
	case 2:
		return nil
	case 1:
		return refuse("precondition", fmt.Sprintf("%s is a LUKS1 volume; atomicrypt supports LUKS2 only", d.Path), "")
	}
	return refuse("precondition", fmt.Sprintf("could not confirm that %s is a LUKS2 volume", d.Path), "")
}

// tradeOff is stated in every data-disk plan (design §5.5).
const tradeOff = "whoever can unlock the system disk (including via TPM2, without typing anything) can read the key file and unlock this data disk"

func buildDataDisk(r DataDiskAutoUnlock, v *luks.Volume) (*Plan, error) {
	if ref := DataDiskPrecheck(r.Disk); ref != nil {
		return nil, ref
	}
	if r.Disk.UUID != "" && !strings.EqualFold(r.Disk.UUID, v.UUID) {
		return nil, refuse("I6", fmt.Sprintf("the header UUID %s differs from the UUID %s reported for %s", v.UUID, r.Disk.UUID, r.Disk.Path), "")
	}
	if r.DuplicateUUID {
		return nil, refuse("precondition", fmt.Sprintf("another LUKS device has the same UUID %s, so a crypttab line for it could unlock either disk", v.UUID), "")
	}
	if len(humanSlots(v)) == 0 {
		return nil, refuse("I4", "no passphrase or recovery-key slot exists; cryptsetup needs one typed to authorize the key file", "")
	}
	nw, ok := v.FreeSlot()
	if !ok {
		return nil, refuse("precondition", "no free keyslot for the key file", "")
	}

	d := r.Crypttab
	switch d.Case {
	case sysconf.CaseA:
	case sysconf.CaseB:
		if d.Match == nil {
			return nil, errors.New("plan: crypttab case B without a matching line")
		}
	default:
		return nil, refuse("precondition", crypttabReason(r.CrypttabPath, d),
			"atomicrypt only handles a crypttab without a line for this disk, or one plain line without a key file and with no options beyond luks, discard, nofail, headless, timeout; nothing was changed")
	}
	keyfile, ok := KeyfilePath(r.KeysDir, d.Name)
	if !ok {
		return nil, refuse("precondition", fmt.Sprintf("the name %q cannot be used for a key file (allowed: letters, digits, '.', '_', '-')", d.Name), "")
	}
	if r.KeysDirProblem != "" {
		return nil, refuse("precondition", fmt.Sprintf("%s exists but %s", r.KeysDir, r.KeysDirProblem),
			fmt.Sprintf("it must be a directory owned by root without group or other write access, e.g. chown root:root %s && chmod 0700 %s", r.KeysDir, r.KeysDir))
	}
	if r.KeyfileExists {
		return nil, refuse("precondition", fmt.Sprintf("%s already exists", keyfile),
			fmt.Sprintf("check what it is first (another crypttab line or tool may use it); if it is not needed: rm %s", keyfile))
	}
	if r.Date == "" {
		return nil, errors.New("plan: data-disk request without a date")
	}

	p := newPlan("datadisk-auto-unlock", v)
	dev := v.Device
	p.DataDisk = &DataDisk{
		Name: d.Name, Slot: nw, Keyfile: keyfile, KeysDir: r.KeysDir, CreateKeysDir: !r.KeysDirExists,
		Crypttab: r.CrypttabPath, Case: d.Case,
	}
	if d.Case == sysconf.CaseA {
		p.DataDisk.Append = sysconf.CrypttabEntry(d.Name, v.UUID, keyfile, r.Date)
	} else {
		p.DataDisk.MatchLine = d.Match.Num
	}

	p.Steps = []Step{
		{
			ID:          "add-keyfile",
			Action:      ActAddKeyfile,
			Description: fmt.Sprintf("add the key file %s to slot %d, authorized by an existing passphrase or recovery key", keyfile, nw),
			Prompt:      "an EXISTING passphrase or recovery key of THIS data disk; the new key is read from the key file",
			Cmd:         tty(cs(argsAddKeyfile(dev, nw, keyfile)...)),
			Attempts:    1,
			Expect:      Expect{Added: []luks.SlotKind{luks.KindPassword}, AddedIDs: []luks.SlotID{nw}},
			Rollback: &Step{
				ID:          "rollback-add-keyfile",
				Action:      ActKillSlot,
				Description: fmt.Sprintf("remove the new key-file slot %d (the key file is deleted too)", nw),
				Cmd:         cs(argsKillSlot(dev, slotArg(nw))...),
				Attempts:    1,
				Expect:      Expect{RemovedNew: []string{"add-keyfile"}},
			},
		},
		{
			ID:          "verify-keyfile",
			Action:      ActVerifyKeyfile,
			Description: fmt.Sprintf("verify that the key file opens slot %d", nw),
			Cmd:         cs(argsVerifyKeyfile(dev, keyfile, nw)...),
			Attempts:    1,
		},
	}
	p.Proves = []string{
		"an existing passphrase or recovery key of this disk was accepted",
		fmt.Sprintf("the key file %s opens the new slot %d", keyfile, nw),
		"no existing slot was changed: the disk can still be unlocked by hand",
	}
	p.NotProv = []string{
		"that the disk unlocks at the next boot: boot-time unlock is not proven until the next boot (the passphrase keeps working if it does not)",
	}
	p.Warns = []string{tradeOff}
	if d.Case == sysconf.CaseB && d.NoNofail {
		p.Warns = append(p.Warns, fmt.Sprintf("%s line %d has no nofail option: if this disk is missing at boot, the boot waits for it and may end in emergency mode", r.CrypttabPath, d.Match.Num))
	}
	return p, nil
}

// crypttabReason explains a case-C crypttab and quotes the relevant lines.
func crypttabReason(file string, d sysconf.Decision) string {
	var b strings.Builder
	b.WriteString(file + ": " + d.Reason)
	for _, l := range d.Lines {
		fmt.Fprintf(&b, "\n  %s:%d: %s", file, l.Num, l.Raw)
	}
	return b.String()
}
