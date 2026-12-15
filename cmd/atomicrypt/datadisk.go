package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/execute"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/secret"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/sysconf"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/ui"
)

func (a *app) datadiskCmd() *cobra.Command {
	dd := &cobra.Command{Use: "datadisk", Short: "Manage encrypted data disks (not the system disk)"}
	au := &cobra.Command{
		Use:   "auto-unlock [DEVICE]",
		Short: "Unlock a data disk at boot with a key file kept on the system disk",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pos := ""
			if len(args) == 1 {
				pos = args[0]
			}
			return a.autoUnlock(cmd.Context(), pos)
		},
	}
	dd.AddCommand(au, a.datadiskCreateCmd())
	return dd
}

// sameDevice reports whether paths a and b name the same block device (or,
// for the regular files that stand in for disks in tests, the same file),
// following symlinks such as /dev/disk/by-uuid/*. A missing path is not
// the same device.
func sameDevice(a, b string) (bool, error) {
	fa, err := os.Stat(a)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	fb, err := os.Stat(b)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	blk := func(fi fs.FileInfo) bool { return fi.Mode()&fs.ModeDevice != 0 && fi.Mode()&fs.ModeCharDevice == 0 }
	if blk(fa) && blk(fb) {
		sa, okA := fa.Sys().(*syscall.Stat_t)
		sb, okB := fb.Sys().(*syscall.Stat_t)
		return okA && okB && sa.Rdev == sb.Rdev, nil
	}
	return os.SameFile(fa, fb), nil
}

// dataDiskCandidates are the LUKS2 devices that are not the system disk.
func dataDiskCandidates(devs []probe.LUKSDevice) []probe.LUKSDevice {
	var out []probe.LUKSDevice
	for _, d := range devs {
		if d.Version == 2 && !d.IsRoot {
			out = append(out, d)
		}
	}
	return out
}

// pickDataDisk returns the disk named by DEVICE or --device (both given and
// different: refuse), or the only data disk. With several candidates it
// returns them (dev == "") for the caller to offer or refuse.
func pickDataDisk(pos, flag string, devs []probe.LUKSDevice) (dev string, several []probe.LUKSDevice, err error) {
	if pos != "" && flag != "" && filepath.Clean(pos) != filepath.Clean(flag) {
		if same, _ := sameDevice(pos, flag); !same {
			return "", nil, refused(fmt.Sprintf(ui.MsgDeviceConflict, pos, flag))
		}
	}
	given := pos
	if given == "" {
		given = flag
	}
	if given != "" {
		if strings.HasPrefix(given, "-") {
			return "", nil, refused(fmt.Sprintf(ui.MsgInvalidDevice, given))
		}
		return given, nil, nil
	}
	cands := dataDiskCandidates(devs)
	switch len(cands) {
	case 0:
		return "", nil, refused(ui.MsgNoDataDisk)
	case 1:
		return cands[0].Path, nil, nil
	}
	return "", cands, nil
}

// chooseDataDisk picks the disk, offering a picker in rich mode when several
// data disks exist; in line mode or with --yes it refuses and lists them.
func (a *app) chooseDataDisk(ctx context.Context, pos string, devs []probe.LUKSDevice) (string, error) {
	dev, several, err := pickDataDisk(pos, a.device, devs)
	if err != nil || dev != "" {
		return dev, err
	}
	if !a.ui.Rich || a.yes {
		var b strings.Builder
		b.WriteString(ui.MsgSeveralDataDisks)
		for _, d := range several {
			b.WriteString("\n" + ui.MsgDeviceLine(d.Path, d.UUID, d.Mapper, false))
		}
		return "", refused(b.String())
	}
	choices := make([]ui.DeviceChoice, len(several))
	for i, d := range several {
		choices[i] = ui.DeviceChoice{Path: d.Path, UUID: d.UUID, Mapper: d.Mapper}
	}
	dev, ok, err := a.ui.PickDevice(ctx, choices)
	if err != nil {
		return "", failed(err)
	}
	if !ok {
		a.ui.Aborted()
		return "", &exitErr{code: exitAborted}
	}
	return dev, nil
}

// luksVersion asks cryptsetup (read-only isLuks) for the LUKS version of
// dev: 2, 1, or 0 when it is not LUKS or cannot be checked.
func luksVersion(ctx context.Context, rn runner.Runner, dev string) int {
	for _, c := range []struct {
		args []string
		v    int
	}{{[]string{"isLuks", "--type", "luks2", dev}, 2}, {[]string{"isLuks", dev}, 1}} {
		res, err := rn.Run(ctx, runner.Cmd{Path: runner.Cryptsetup, Args: c.args, Stdin: runner.StdinNull})
		if err == nil && res.ExitCode == 0 {
			return c.v
		}
	}
	return 0
}

// identifyDisk finds dev among the LUKS devices probe saw, which is where
// IsRoot (system disk) and the active mapper name come from. A device probe
// did not list is refused: atomicrypt could not tell whether it is the
// system disk. Only the integration hook lets a regular image file through.
func (a *app) identifyDisk(ctx context.Context, dev string, devs []probe.LUKSDevice) (probe.LUKSDevice, error) {
	for _, d := range devs {
		if same, _ := sameDevice(d.Path, dev); same {
			if d.Version == 0 {
				d.Version = luksVersion(ctx, a.rn, dev)
			}
			return d, nil
		}
	}
	if a.h.allowFile {
		if fi, err := os.Stat(dev); err == nil && fi.Mode().IsRegular() {
			return probe.LUKSDevice{Path: dev, Version: luksVersion(ctx, a.rn, dev)}, nil
		}
	}
	return probe.LUKSDevice{}, refused(fmt.Sprintf(ui.MsgDiskUnknown, dev))
}

// dataDiskRequest gathers the facts the planner needs (all I/O happens
// here) and returns the crypttab snapshot the append must still match.
func (a *app) dataDiskRequest(dev string, disk probe.LUKSDevice, vol *luks.Volume, devs []probe.LUKSDevice) (plan.DataDiskAutoUnlock, sysconf.Snapshot, error) {
	req := plan.DataDiskAutoUnlock{
		Disk: disk, CrypttabPath: a.paths.crypttab, KeysDir: a.paths.keysDir,
		Date: time.Now().Format("2006-01-02"),
	}
	for _, d := range devs {
		if d.UUID != "" && strings.EqualFold(d.UUID, vol.UUID) {
			if same, _ := sameDevice(d.Path, dev); !same {
				req.DuplicateUUID = true
			}
		}
	}
	snap, err := sysconf.ReadSnapshot(a.paths.crypttab)
	if errors.Is(err, sysconf.ErrNotRegular) {
		// A symlinked or otherwise unusual crypttab is a situation §5.5
		// does not list: refuse rather than replace it by rename.
		return req, snap, refused(fmt.Sprintf(ui.MsgCrypttabRead, a.paths.crypttab, err))
	}
	if err != nil {
		return req, snap, failed(fmt.Errorf(ui.MsgCrypttabRead, a.paths.crypttab, err))
	}
	req.Crypttab = sysconf.Classify(sysconf.ParseCrypttab(snap.Data), sysconf.Target{
		UUID:   vol.UUID,
		Mapper: disk.Mapper,
		Same:   func(p string) (bool, error) { return sameDevice(p, dev) },
	})
	// The key directory must be root's; under the integration hook the
	// test user stands in for root.
	wantUID := 0
	if a.h.allowNonRoot {
		wantUID = os.Geteuid()
	}
	req.KeysDirExists, req.KeysDirProblem, err = sysconf.InspectKeysDir(a.paths.keysDir, wantUID)
	if err != nil {
		return req, snap, failed(err)
	}
	if kf, ok := plan.KeyfilePath(a.paths.keysDir, req.Crypttab.Name); ok {
		// Anything at the key file path, or an Lstat error other than
		// "not exist", counts as an existing key file.
		_, err := os.Lstat(kf)
		req.KeyfileExists = !errors.Is(err, fs.ErrNotExist)
	}
	return req, snap, nil
}

// relabel runs restorecon on path when restorecon is installed and the path
// is really under /etc (not redirected by test hooks). Callers treat its
// failure as a warning: the content is already in place.
func (a *app) relabel(ctx context.Context, path string) error {
	if !a.paths.relabel {
		return nil
	}
	if _, err := os.Stat(runner.Restorecon); err != nil {
		return nil
	}
	res, err := a.rn.Run(ctx, runner.Cmd{Path: runner.Restorecon, Args: []string{"--", path}, Stdin: runner.StdinNull})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("exit %d: %s", res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	return nil
}

// autoUnlock implements `datadisk auto-unlock` (design §5.5): plan and
// confirm, write the key file, run add-keyfile + verify-keyfile through the
// executor, delete the key file again unless the run succeeded or was
// interrupted, then (case A) append to crypttab and print the undo commands.
func (a *app) autoUnlock(ctx context.Context, pos string) error {
	release, err := a.guard()
	if err != nil {
		return err
	}
	defer release()

	facts, err := probe.Gather(ctx, a.rn)
	if err != nil {
		return failed(err)
	}
	dev, err := a.chooseDataDisk(ctx, pos, facts.Devices)
	if err != nil {
		return err
	}
	if err := checkBlockDevice(dev, a.h.allowFile); err != nil {
		return err
	}
	disk, err := a.identifyDisk(ctx, dev, facts.Devices)
	if err != nil {
		return err
	}
	if r := plan.DataDiskPrecheck(disk); r != nil {
		a.ui.RenderRefusal(r)
		return &exitErr{code: exitRefused}
	}
	read, err := volumeReader(ctx, a.rn, dev)
	if err != nil {
		return failed(err)
	}
	vol, err := read(ctx, dev)
	if err != nil {
		return failed(err)
	}
	req, snap, err := a.dataDiskRequest(dev, disk, vol, facts.Devices)
	if err != nil {
		return err
	}
	p, err := plan.Build(req, vol, facts)
	if err != nil {
		return a.planOrRefuse(err)
	}
	switch err := a.present(ctx, p); {
	case errors.Is(err, errDryRun):
		return nil
	case err != nil:
		return err
	}

	dd := p.DataDisk
	createdDir, err := sysconf.EnsureKeysDir(dd.KeysDir)
	if err != nil {
		return failed(fmt.Errorf(ui.MsgKeyfileWrite, dd.Keyfile, err))
	}
	if dd.CreateKeysDir && !createdDir {
		// The key directory appeared after the plan was made, so
		// InspectKeysDir never checked its owner and mode.
		return failed(fmt.Errorf(ui.MsgKeyfileWrite, dd.Keyfile, fmt.Errorf("%s appeared after the plan was made", dd.KeysDir)))
	}
	if createdDir {
		if err := a.relabel(ctx, dd.KeysDir); err != nil {
			a.ui.Warn(fmt.Sprintf(ui.MsgRelabelFail, dd.KeysDir, err, dd.KeysDir))
		}
	}
	if err := writeKeyfile(dd.Keyfile); err != nil {
		if createdDir {
			_ = os.Remove(dd.KeysDir)
		}
		return failed(fmt.Errorf(ui.MsgKeyfileWrite, dd.Keyfile, err))
	}
	if err := a.relabel(ctx, dd.Keyfile); err != nil {
		a.ui.Warn(fmt.Sprintf(ui.MsgRelabelFail, dd.Keyfile, err, dd.Keyfile))
	}

	res, err := a.execute(ctx, p, read, nil)
	if err != nil { // refused before any step ran
		a.ui.KeyfileRemoved(dd.Keyfile, sysconf.RemoveKeyfile(dd.Keyfile, createdDir))
		return err
	}
	switch res.Outcome {
	case execute.Done:
	case execute.Interrupted:
		// The new keyslot may exist, so keep the key file that opens it;
		// the intent record's revert command names both slot and file.
		a.ui.Outcome(res.Outcome, res.Err, res.Final)
		a.ui.KeyfileKept(dd.Keyfile)
		return &exitErr{code: exitInterrupted}
	default:
		// Failed or aborted: the header is back where it was (the executor
		// rolled back), so the key file opens nothing; delete it.
		a.ui.Outcome(res.Outcome, res.Err, res.Final)
		a.ui.KeyfileRemoved(dd.Keyfile, sysconf.RemoveKeyfile(dd.Keyfile, createdDir))
		return &exitErr{code: outcomeCode(res.Outcome)}
	}

	out := ui.DataDiskResult{Device: dev, Plan: dd, Fstab: a.paths.fstab}
	if fst, err := os.ReadFile(a.paths.fstab); err == nil {
		out.InFstab = sysconf.FstabMountsMapper(fst, dd.Name)
	}
	if dd.Append != "" {
		ar, err := sysconf.AppendFile(dd.Crypttab, snap, dd.Append, time.Now(), func(p string) error { return a.relabel(ctx, p) })
		if err != nil {
			a.ui.DataDiskCrypttabFailed(out, err, res.Final)
			return &exitErr{code: exitError}
		}
		if ar.Warning != nil {
			a.ui.Warn(fmt.Sprintf(ui.MsgWrittenWarn, dd.Crypttab, ar.Warning, dd.Crypttab))
		}
		out.Backup, out.Created, out.Appended = ar.Backup, ar.Created, true
	}
	a.ui.Outcome(res.Outcome, nil, res.Final)
	a.ui.DataDiskDone(out)
	return nil
}

// writeKeyfile writes fresh random key material to path and zeroes it. The
// bytes never leave this function except into the file (design I8).
func writeKeyfile(path string) error {
	key, err := secret.GenerateKeyfile()
	if err != nil {
		return err
	}
	defer secret.Zero(key)
	return sysconf.WriteKeyfile(path, key)
}
