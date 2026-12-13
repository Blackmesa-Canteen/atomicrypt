package ui

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"charm.land/huh/v2"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/secret"
)

// renderDataDiskFiles lists what a datadisk-auto-unlock plan does outside
// the header, so the confirmation covers the files too.
func (u *UI) renderDataDiskFiles(dd *plan.DataDisk) {
	w := u.Out
	fmt.Fprintf(w, "\n%s\n", u.bold(msgPlanFiles))
	if dd.CreateKeysDir {
		fmt.Fprintf(w, "  - "+msgPlanKeysDirF+"\n", dd.KeysDir)
	}
	fmt.Fprintf(w, "  - "+msgPlanKeyfileF+"\n", dd.Keyfile, secret.KeyfileSize)
	fmt.Fprintf(w, "  - %s\n", msgPlanKeyfileDel)
	if dd.Append != "" {
		// Only the base name here: the real backup path is printed after
		// the run, and scripts look for that one.
		fmt.Fprintf(w, "  - "+msgPlanAppendF+"\n", dd.Crypttab, filepath.Base(dd.Crypttab))
		for _, l := range strings.Split(strings.TrimSuffix(dd.Append, "\n"), "\n") {
			fmt.Fprintf(w, "        %s\n", l)
		}
	} else {
		fmt.Fprintf(w, "  - "+msgPlanNoAppendF+"\n", dd.Crypttab, dd.MatchLine, dd.Keyfile)
	}
	fmt.Fprintf(w, "  - %s\n", msgPlanNoFstab)
}

// DeviceChoice is one disk offered by PickDevice.
type DeviceChoice struct{ Path, UUID, Mapper string }

// PickDevice lets the user choose a disk (rich mode only). ok is false when
// the user aborted.
func (u *UI) PickDevice(ctx context.Context, choices []DeviceChoice) (path string, ok bool, err error) {
	opts := make([]huh.Option[string], len(choices))
	for i, c := range choices {
		opts[i] = huh.NewOption(strings.TrimSpace(MsgDeviceLine(c.Path, c.UUID, c.Mapper, false)), c.Path)
	}
	sel := huh.NewSelect[string]().Title(msgPickDisk).Options(opts...).Value(&path)
	if err := huh.NewForm(huh.NewGroup(sel)).RunWithContext(ctx); err != nil {
		if errors.Is(err, huh.ErrUserAborted) || errors.Is(err, context.Canceled) {
			return "", false, nil
		}
		return "", false, err
	}
	return path, path != "", nil
}

// DataDiskResult is what the closing messages of datadisk auto-unlock need.
type DataDiskResult struct {
	Device   string
	Plan     *plan.DataDisk
	Backup   string // crypttab backup ("" = none)
	Created  bool   // crypttab was created
	Fstab    string // fstab path
	InFstab  bool   // an fstab line mounts /dev/mapper/<name>
	Appended bool   // the crypttab line was added
}

// undo prints the commands that take the change back (design §5.5).
func (u *UI) undo(r DataDiskResult) {
	dd := r.Plan
	u.println(msgDDUndo)
	u.printf("  cryptsetup luksKillSlot %s %d\n", r.Device, dd.Slot)
	u.printf("  rm %s\n", dd.Keyfile)
	switch {
	case r.Backup != "":
		u.printf("  mv %s %s\n", r.Backup, dd.Crypttab)
	case r.Created:
		u.printf("  rm %s\n", dd.Crypttab)
	}
}

// fstabHint suggests an fstab line when none mounts the mapper.
func (u *UI) fstabHint(r DataDiskResult) {
	if r.InFstab {
		return
	}
	u.println("")
	u.printf(msgDDNoFstabF+"\n", r.Fstab, r.Plan.Name)
	u.printf("  "+msgDDFstabLineF+"\n", r.Plan.Name)
}

// DataDiskDone closes a successful run.
func (u *UI) DataDiskDone(r DataDiskResult) {
	dd := r.Plan
	u.printf(msgDDKeyfileF+"\n", dd.Keyfile, dd.Slot, r.Device)
	if r.Appended {
		u.printf(msgDDAppendedF+"\n", dd.Name, dd.Crypttab)
		if r.Backup != "" {
			u.printf(msgDDBackupF+"\n", dd.Crypttab, r.Backup)
		}
	} else {
		u.printf(msgDDUnchangedF+"\n", dd.Crypttab, dd.Name)
	}
	u.println(msgDDNextBoot)
	u.println("")
	u.undo(r)
	u.fstabHint(r)
}

// DataDiskCrypttabFailed explains a failed crypttab append after the slot
// was added and verified: harmless, finish by hand or undo.
func (u *UI) DataDiskCrypttabFailed(r DataDiskResult, err error, final *luks.Volume) {
	dd := r.Plan
	if final != nil {
		u.RenderVolume(msgFinalSlots, final)
	}
	u.println(u.bold(fmt.Sprintf(msgDDCrypttabFailF, dd.Slot, dd.Crypttab, err)))
	u.printf(msgDDByHandF+"\n", dd.Crypttab)
	for _, l := range strings.Split(strings.TrimSuffix(dd.Append, "\n"), "\n") {
		u.printf("  %s\n", l)
	}
	u.println("")
	u.undo(r)
	u.fstabHint(r)
}

// KeyfileKept tells an interrupted run's user where the key file is.
func (u *UI) KeyfileKept(path string) { u.printf(msgDDKeyfileKeptF+"\n", path) }

// KeyfileRemoved reports the cleanup after a failed or aborted run; err is
// the deletion error, if any.
func (u *UI) KeyfileRemoved(path string, err error) {
	if err != nil {
		u.Warn(fmt.Sprintf(msgDDKeyfileStayF, path, err, path))
		return
	}
	u.Info(fmt.Sprintf(msgDDKeyfileGoneF, path))
}
