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

// openAudit opens the append-only audit log (0600).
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

// mutate is the flow shared by all commands that change a header: harden,
// lock, refuse leftovers, probe, plan, render, confirm, execute, report.
func (a *app) mutate(ctx context.Context, req plan.Request) error {
	warns, err := secret.Harden()
	if err != nil {
		return failed(fmt.Errorf(ui.MsgHardenFail, err))
	}
	for _, w := range warns {
		fmt.Fprintln(a.stderr, "WARNING: "+w)
	}
	release, err := acquireLock(a.paths.lock)
	if err != nil {
		return err
	}
	defer release()

	journal := execute.FileJournal{Path: a.paths.journal}
	in, err := journal.Read()
	if err != nil {
		return failed(err)
	}
	if in != nil {
		return refused(fmt.Sprintf(ui.MsgIntentPresent, in.Op, in.StepID, in.Device) + "\n" + ui.MsgIntentHint)
	}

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
		if r, ok := asRefusal(err); ok {
			a.ui.RenderRefusal(r)
			return &exitErr{code: exitRefused}
		}
		return failed(err)
	}
	if a.genStyle != "" {
		a.ui.SecretStyle = a.genStyle
	}
	a.ui.RenderPlan(p)
	if a.dryRun {
		a.ui.DryRun()
		return nil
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

	audit, err := openAudit(a.paths.audit)
	if err != nil {
		return failed(fmt.Errorf(ui.MsgAuditFail, a.paths.audit, err))
	}
	defer audit.Close()

	ex := execute.Executor{
		Runner:   a.rn,
		Read:     read,
		Journal:  journal,
		Audit:    audit,
		UI:       a.ui,
		Generate: a.generator(),
	}
	res := ex.Run(ctx, p)
	if errors.Is(res.Err, execute.ErrPendingIntent) {
		return refused(res.Err.Error() + "\n" + ui.MsgIntentHint)
	}
	a.ui.Outcome(res.Outcome, res.Err, res.Final)
	if code := outcomeCode(res.Outcome); code != exitOK {
		return &exitErr{code: code}
	}
	return nil
}
