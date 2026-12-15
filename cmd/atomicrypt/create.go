package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/execute"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/sysconf"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/ui"
)

func (a *app) datadiskCreateCmd() *cobra.Command {
	var (
		generate string
		keymap   bool
	)
	c := &cobra.Command{
		Use:   "create DEVICE",
		Short: "Format a blank, unused disk or partition as LUKS2 and set its first passphrase",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			o := createOpts{keymap: keymap}
			if cmd.Flags().Changed("generate") {
				o.generate = &generate
			}
			return a.datadiskCreate(cmd.Context(), args[0], o)
		},
	}
	c.Flags().StringVar(&generate, "generate", "", "generate a passphrase instead of typing one: words (default) or letters")
	c.Flags().Lookup("generate").NoOptDefVal = ui.StyleWords
	c.Flags().BoolVar(&keymap, "keymap-confirmed", false, "I tested typing the generated passphrase at the boot prompt")
	return c
}

// createOpts are the flags of `datadisk create`.
type createOpts struct {
	generate *string // words or letters; nil = type a passphrase
	keymap   bool
}

// blankAwareReader is the volume reader of datadisk create: a fresh
// snapshot on every call, but a device without a LUKS header (cryptsetup
// isLuks: exit 1) is reported as execute.ErrNoHeader, which the executor
// accepts only for a plan that starts on a blank device. The UUID is read
// on every call: it only exists once the device is formatted.
func blankAwareReader(rn runner.Runner) execute.VolumeReader {
	return func(ctx context.Context, device string) (*luks.Volume, error) {
		res, err := rn.Run(ctx, runner.Cmd{Path: runner.Cryptsetup, Args: []string{"isLuks", device}, Stdin: runner.StdinNull})
		if err != nil {
			return nil, err
		}
		switch res.ExitCode {
		case 0:
		case 1:
			return nil, execute.ErrNoHeader
		default:
			return nil, fmt.Errorf("cryptsetup isLuks %s: exit %d: %s", device, res.ExitCode, strings.TrimSpace(string(res.Stderr)))
		}
		uuid, err := luksUUID(ctx, rn, device)
		if err != nil {
			return nil, err
		}
		raw, err := probe.ReadVolumeJSON(ctx, rn, device)
		if err != nil {
			return nil, err
		}
		return luks.Parse(device, uuid, raw)
	}
}

// createFacts gathers every fact design §5.6 decides on into req: the
// device and its disk (lsblk, /sys, /proc/swaps, wipefs, blkid) and the
// crypttab/fstab lines that refer to it. All of it is read-only. A check
// that cannot be made is a refusal.
func (a *app) createFacts(ctx context.Context, req *plan.DataDiskCreate) error {
	bp := probe.BlockProber{Runner: a.rn, FS: os.DirFS("/"), ID: probe.PathID, Fake: a.h.fakeDisk}
	t, err := bp.Describe(ctx, req.Device)
	if err != nil {
		return plan.CreateUnknownRefusal(req.Device, err)
	}
	req.Target, req.Refs, req.RefsProblem = t, nil, ""
	same := func(p string) (bool, error) { return sameDevice(p, req.Device) }
	for _, f := range []struct {
		path string
		refs func(data []byte) ([]sysconf.Ref, string)
	}{
		{a.paths.crypttab, func(d []byte) ([]sysconf.Ref, string) {
			return sysconf.CrypttabRefs(a.paths.crypttab, sysconf.ParseCrypttab(d), same)
		}},
		{a.paths.fstab, func(d []byte) ([]sysconf.Ref, string) { return sysconf.FstabRefs(a.paths.fstab, d, same) }},
	} {
		data, err := os.ReadFile(f.path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			req.RefsProblem = fmt.Sprintf(ui.MsgCrypttabRead, f.path, err)
			return nil
		}
		refs, problem := f.refs(data)
		req.Refs = append(req.Refs, refs...)
		if problem != "" {
			req.RefsProblem = problem
			return nil
		}
	}
	return nil
}

// datadiskCreate implements `datadisk create DEVICE` (design §5.6): plan
// and confirm, the typed serial/size confirmation, then generate (optional),
// format and verify through the executor, which re-checks the device right
// before formatting.
func (a *app) datadiskCreate(ctx context.Context, dev string, o createOpts) error {
	if a.device != "" {
		a.ui.RenderRefusal(plan.CreateDeviceFlagRefusal(a.device))
		return &exitErr{code: exitRefused}
	}
	if dev == "" || strings.HasPrefix(dev, "-") {
		return refused(fmt.Sprintf(ui.MsgInvalidDevice, dev))
	}
	req := plan.DataDiskCreate{Device: dev, KeymapConfirmed: o.keymap}
	if g := o.generate; g != nil {
		if *g != ui.StyleWords && *g != ui.StyleLetters {
			return refused(fmt.Sprintf(ui.MsgBadGenerate, *g))
		}
		a.genStyle, req.Generate = *g, true
	}

	release, err := a.guard()
	if err != nil {
		return err
	}
	defer release()

	facts, err := probe.Gather(ctx, a.rn)
	if err != nil {
		return failed(err)
	}
	if err := checkBlockDevice(dev, a.h.allowFile); err != nil {
		return err
	}
	if err := a.createFacts(ctx, &req); err != nil {
		return a.planOrRefuse(err)
	}
	p, err := plan.Build(req, &luks.Volume{Device: dev}, facts)
	if err != nil {
		return a.planOrRefuse(err)
	}
	if a.genStyle != "" {
		a.ui.SecretStyle = a.genStyle
	}
	switch err := a.present(ctx, p); {
	case errors.Is(err, errDryRun):
		return nil
	case err != nil:
		return err
	}
	// The typed serial/size confirmation is never skipped, not even by --yes.
	ok, err := a.ui.ConfirmDevice(ctx, dev, p.Create)
	if err != nil {
		return failed(err)
	}
	if !ok {
		a.ui.Aborted()
		return &exitErr{code: exitAborted}
	}

	recheck := func(ctx context.Context) error {
		now := req
		if err := a.createFacts(ctx, &now); err != nil {
			return err
		}
		if r := plan.CreateRecheck(req, now); r != nil {
			return r
		}
		return nil
	}
	res, err := a.execute(ctx, p, blankAwareReader(a.rn), recheck)
	if err != nil {
		return err
	}
	if r, ok := asRefusal(res.Err); ok && res.Outcome == execute.Failed {
		// The re-check before formatting refused: nothing was written.
		a.ui.RenderRefusal(r)
		a.ui.Line(ui.MsgNothingChanged)
		return &exitErr{code: exitRefused}
	}
	a.ui.Outcome(res.Outcome, res.Err, res.Final)
	switch res.Outcome {
	case execute.Done:
		uuid := ""
		if res.Final != nil {
			uuid = res.Final.UUID
		}
		a.ui.CreateDone(dev, uuid)
		return nil
	case execute.Interrupted:
		a.ui.CreateInterrupted(dev)
	}
	return &exitErr{code: outcomeCode(res.Outcome)}
}
