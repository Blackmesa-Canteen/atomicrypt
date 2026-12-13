package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/ui"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/ui/tui"
)

// wantDashboard reports whether `atomicrypt` without a subcommand opens the
// dashboard (design §6.1): stdin and stdout are terminals and line mode is
// not requested. Otherwise it prints the help.
func (a *app) wantDashboard() bool {
	out, ok := a.stdout.(*os.File)
	return ok && ui.UseRich(a.accessible, a.in, out)
}

// dashboard shows the full-screen view until the user quits. A chosen
// action leaves the alternate screen and runs exactly as its subcommand
// would on the selected device; then the user presses Enter and the view
// returns with freshly read state. The dashboard itself only reads.
func (a *app) dashboard(ctx context.Context) error {
	flagDevice := a.device
	for {
		a.device = flagDevice
		rep, err := a.collectStatus(ctx)
		if err != nil {
			return err
		}
		res, err := tui.Run(ctx, rep, a.in, a.stdout)
		if err != nil {
			return failed(err)
		}
		switch res.Outcome {
		case tui.Quit:
			return nil
		case tui.Refresh:
			continue
		}
		// Per-run state, as a fresh process would have it.
		a.device, a.genStyle, a.ui.SecretStyle = res.Device, "", ""
		err = a.runAction(ctx, res.Action)
		if ctx.Err() != nil { // interrupted or terminated: stop here
			if err == nil {
				err = failed(ctx.Err())
			}
			return err
		}
		exitCode(err, a.stderr)
		if err := a.ui.WaitEnter(); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return failed(err)
		}
	}
}

// runAction runs the subcommand flow behind a dashboard action, with the
// subcommand's default flags, on a.device.
func (a *app) runAction(ctx context.Context, act tui.Action) error {
	switch act {
	case tui.ActPassphrase:
		return a.passphraseChange(ctx, passphraseOpts{})
	case tui.ActPassphraseGenerate:
		words := ui.StyleWords
		return a.passphraseChange(ctx, passphraseOpts{generate: &words})
	case tui.ActRecoveryAdd:
		return a.recoveryAdd(ctx, false)
	case tui.ActTPMEnroll:
		return a.tpmEnroll(ctx, tpmOpts{})
	case tui.ActTPMChangePIN:
		return a.tpmChangePIN(ctx)
	case tui.ActAutoUnlock:
		return a.autoUnlock(ctx, "")
	case tui.ActResume:
		return a.resume(ctx, false)
	}
	return failed(fmt.Errorf("unknown dashboard action %d", act))
}
