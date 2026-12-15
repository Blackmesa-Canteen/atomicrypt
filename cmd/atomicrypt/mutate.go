package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/execute"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/secret"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/ui"
)

// openAudit opens the append-only audit log and forces mode 0600, also on a
// file that already existed.
func openAudit(path string) (*os.File, error) {
	if err := os.MkdirAll(dirOf(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // G304: audit log path comes from validated config, opened 0600
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func dirOf(p string) string { return filepath.Dir(p) }

// asRefusal extracts a *plan.Refusal from err.
func asRefusal(err error) (*plan.Refusal, bool) {
	var r *plan.Refusal
	ok := errors.As(err, &r)
	return r, ok
}

// generator returns the secret generator for the chosen style.
func (a *app) generator() execute.SecretGenerator {
	if a.genStyle == ui.StyleLetters {
		return secret.GenerateLetters
	}
	return secret.GenerateWords
}

// guard prepares a mutation: harden the process, take the run lock and
// refuse while an earlier run's intent record exists. The caller defers
// release.
func (a *app) guard() (release func(), err error) {
	warns, err := secret.Harden()
	if err != nil {
		return nil, failed(fmt.Errorf(ui.MsgHardenFail, err))
	}
	for _, w := range warns {
		fmt.Fprintln(a.stderr, "WARNING: "+w)
	}
	release, err = acquireLock(a.paths.lock)
	if err != nil {
		return nil, err
	}
	in, err := execute.FileJournal{Path: a.paths.journal}.Read()
	if err != nil {
		release()
		return nil, failed(err)
	}
	if in != nil {
		release()
		return nil, refused(fmt.Sprintf(ui.MsgIntentPresent, in.Op, in.StepID, in.Device) + "\n" + ui.MsgIntentHint)
	}
	return release, nil
}

// errDryRun ends a run after the plan was shown (exit 0).
var errDryRun = errors.New("dry run")

// planOrRefuse turns a plan.Build error into the CLI's exit error.
func (a *app) planOrRefuse(err error) error {
	if r, ok := asRefusal(err); ok {
		a.ui.RenderRefusal(r)
		return &exitErr{code: exitRefused}
	}
	return failed(err)
}

// present renders p and asks for confirmation (unless --yes). It returns
// errDryRun after a dry run and an exit error when the user declines.
func (a *app) present(ctx context.Context, p *plan.Plan) error {
	a.ui.RenderPlan(p)
	if a.dryRun {
		a.ui.DryRun()
		return errDryRun
	}
	if !a.yes {
		ok, err := a.ui.ConfirmPlan(ctx)
		if err != nil {
			return failed(err)
		}
		if !ok {
			a.ui.Aborted()
			return &exitErr{code: exitAborted}
		}
	}
	return nil
}

// execute runs p with the executor, writing the audit log. recheck is the
// executor's re-check before a format step (nil for other plans).
func (a *app) execute(ctx context.Context, p *plan.Plan, read execute.VolumeReader, recheck func(context.Context) error) (execute.Result, error) {
	audit, err := openAudit(a.paths.audit)
	if err != nil {
		return execute.Result{}, failed(fmt.Errorf(ui.MsgAuditFail, a.paths.audit, err))
	}
	defer audit.Close()
	ex := execute.Executor{
		Runner:   a.rn,
		Read:     read,
		Journal:  execute.FileJournal{Path: a.paths.journal},
		Audit:    audit,
		UI:       a.ui,
		Generate: a.generator(),
		Recheck:  recheck,
	}
	res := ex.Run(ctx, p)
	if errors.Is(res.Err, execute.ErrPendingIntent) {
		return res, refused(res.Err.Error() + "\n" + ui.MsgIntentHint)
	}
	return res, nil
}

// mutate is the flow shared by all commands that change a header: harden,
// lock, refuse leftovers, probe, plan, render, confirm, execute, report.
func (a *app) mutate(ctx context.Context, req plan.Request) error {
	release, err := a.guard()
	if err != nil {
		return err
	}
	defer release()

	facts, err := probe.Gather(ctx, a.rn)
	if err != nil {
		return failed(err)
	}
	dev, err := resolveDevice(a.device, facts.Devices)
	if err != nil {
		return err
	}
	if err := checkBlockDevice(dev, a.h.allowFile); err != nil {
		return err
	}
	read, err := volumeReader(ctx, a.rn, dev)
	if err != nil {
		return failed(err)
	}
	vol, err := read(ctx, dev)
	if err != nil {
		return failed(err)
	}

	p, err := plan.Build(req, vol, facts)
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

	res, err := a.execute(ctx, p, read, nil)
	if err != nil {
		return err
	}
	a.ui.Outcome(res.Outcome, res.Err, res.Final)
	if code := outcomeCode(res.Outcome); code != exitOK {
		return &exitErr{code: code}
	}
	return nil
}
