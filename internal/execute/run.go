package execute

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/secret"
)

// IntentVersion is the schema version of Intent records written by Run.
const IntentVersion = 1

// ErrPendingIntent is returned (outcome Failed, nothing run) when the journal
// already holds an intent record: an earlier run did not finish, and its
// record must be reviewed (atomicrypt resume) before anything else changes
// the header. Run never overwrites or clears such a record.
var ErrPendingIntent = errors.New("execute: an unfinished operation's intent record exists")

func (o Outcome) String() string {
	switch o {
	case Done:
		return "done"
	case Failed:
		return "failed"
	case Aborted:
		return "aborted"
	case Interrupted:
		return "interrupted"
	}
	return "outcome(" + strconv.Itoa(int(o)) + ")"
}

// mutating reports whether action a changes the header, so the intent record
// must be written before it runs (I7).
func mutating(a plan.Action) bool {
	switch a {
	case plan.ActAddPassphrase, plan.ActKillSlot, plan.ActEnrollTPM2, plan.ActEnrollRecovery, plan.ActWipeSlots, plan.ActAddKeyfile, plan.ActFormat:
		return true
	}
	return false
}

type run struct {
	e        *Executor
	p        *plan.Plan
	bg       context.Context // never cancelled: children and rollbacks run to completion
	started  time.Time
	resolved map[string]string
	expected *luks.Volume // last verified snapshot
	last     *luks.Volume // last snapshot taken
	done     []int        // completed mutating steps whose rollback is pending
	pnr      string       // ID of the point-of-no-return step once it took effect
	pnrWhy   string       // why reverting is impossible once pnr is set ("" = default text)
	changed  bool         // a mutation of ours may have taken effect
	journal  bool         // this run wrote (or tried to write) the intent record
	secret   []byte
}

// stepStatus classifies how a step ended.
type stepStatus int

const (
	stepOK        stepStatus = iota
	stepSkipped              // nothing left to do (ExceptRemovedBy); header verified unchanged
	stepUnchanged            // failed, header unchanged: safe to roll back
	stepUnknown              // header is in an unexpected state: stop, touch nothing
)

// Run executes p. It never returns with a secret still in memory.
func (e *Executor) Run(ctx context.Context, p *plan.Plan) Result {
	r := &run{e: e, p: p, bg: context.WithoutCancel(ctx), resolved: map[string]string{}}
	defer func() {
		secret.Zero(r.secret)
		r.secret = nil
	}()
	if e.Runner == nil || e.Read == nil || e.Journal == nil || e.UI == nil {
		return Result{Outcome: Failed, Err: errors.New("execute: executor is missing a required dependency")}
	}
	if err := plan.Check(p); err != nil {
		return Result{Outcome: Failed, Err: fmt.Errorf("execute: plan fails the safety check: %w", err)}
	}
	if p.BlankBefore && e.Recheck == nil {
		return Result{Outcome: Failed, Err: errors.New("execute: a plan that formats a device needs the re-check before formatting")}
	}
	r.started = r.now()

	// Never start over an unfinished run's record, and never clear it.
	switch in, err := e.Journal.Read(); {
	case err != nil:
		return r.result(Failed, fmt.Errorf("reading the intent record: %w", err))
	case in != nil:
		return r.result(Failed, fmt.Errorf("%w (operation %s on %s, UUID %s, at step %q); review it with atomicrypt resume",
			ErrPendingIntent, in.Op, in.Device, in.UUID, in.StepID))
	}

	cur, err := r.read()
	if err != nil {
		return r.result(Failed, err)
	}
	if err := sameState(&p.Before, cur); err != nil {
		return r.result(Failed, fmt.Errorf("the volume changed since the plan was made: %w", err))
	}
	r.expected = cur

	for i := range p.Steps {
		st := &p.Steps[i]
		if err := ctx.Err(); err != nil {
			return r.fail(i, true, fmt.Errorf("aborted before step %q: %w", st.ID, err))
		}
		if st.Action == plan.ActGenerateSecret {
			if aborted, err := r.generate(ctx, st); err != nil {
				return r.fail(i, aborted, err)
			}
			continue
		}
		status, aborted, err := r.step(ctx, i, st)
		if st.UsesSecret {
			secret.Zero(r.secret) // no later step needs it
			r.secret = nil
		}
		switch status {
		case stepOK:
			// A step that became the point of no return by itself (an old
			// slot replaced by systemd-cryptenroll) is never rolled back.
			if mutating(st.Action) && st.Rollback != nil && r.pnr != st.ID {
				r.done = append(r.done, i)
			}
			if st.PointOfNoReturn {
				r.pnr, r.pnrWhy = st.ID, ""
			}
		case stepSkipped:
		case stepUnchanged:
			return r.fail(i, aborted, err)
		default:
			return r.interruptedOrFailed(i, err)
		}
	}
	if r.journal {
		if err := e.Journal.Clear(); err != nil {
			e.UI.Warn("the change is complete, but the intent record could not be removed: " + err.Error())
		}
	}
	return r.result(Done, nil)
}

func (r *run) now() time.Time {
	if r.e.Now != nil {
		return r.e.Now()
	}
	return time.Now()
}

func (r *run) result(o Outcome, err error) Result {
	return Result{Outcome: o, Final: r.last, Err: err}
}

func (r *run) read() (*luks.Volume, error) {
	v, err := r.e.Read(r.bg, r.p.Device)
	if errors.Is(err, ErrNoHeader) && r.p.BlankBefore {
		// Only a blank-device plan (datadisk create, enforced by
		// plan.Check) accepts "no header". It reads as an empty volume, so
		// it equals the plan's empty Before and no state after formatting.
		v, err = &luks.Volume{Device: r.p.Device}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("re-reading the LUKS header: %w", err)
	}
	if v == nil {
		return nil, errors.New("re-reading the LUKS header returned nothing")
	}
	r.last = v
	return v, nil
}

func (r *run) generate(ctx context.Context, st *plan.Step) (aborted bool, err error) {
	if r.e.Generate == nil {
		return false, errors.New("no secret generator configured")
	}
	sec, err := r.e.Generate()
	if err != nil {
		secret.Zero(sec)
		return false, fmt.Errorf("generating the passphrase: %w", err)
	}
	r.secret = sec
	r.audit(st, nil, 0, nil)
	if err := r.e.UI.ShowSecret(ctx, "new disk passphrase", sec); err != nil {
		return true, fmt.Errorf("the generated passphrase was not confirmed; nothing was changed: %w", err)
	}
	return false, nil
}

// step runs one step other than ActGenerateSecret, with the I6 checks before
// and after and up to st.Attempts tries while the header stays unchanged.
// The bool reports whether the user aborted.
func (r *run) step(ctx context.Context, idx int, st *plan.Step) (stepStatus, bool, error) {
	pre, err := r.read()
	if err != nil {
		return stepUnknown, false, err
	}
	if err := sameState(r.expected, pre); err != nil {
		return stepUnknown, false, fmt.Errorf("I6: unexpected change before step %q (another tool?): %w", st.ID, err)
	}
	cmd, exp, skip, err := r.command(st)
	if err != nil {
		return stepUnchanged, false, err
	}
	if skip {
		why := fmt.Sprintf("step %s already removed slot(s) %s", st.ExceptRemovedBy, r.resolved[plan.PlaceholderKey(plan.KeyRemoved, st.ExceptRemovedBy)])
		r.auditSkip(st, why)
		r.e.UI.Info(fmt.Sprintf("skipping %q: nothing left to remove (%s)", st.ID, why))
		return stepSkipped, false, nil
	}
	if st.Action == plan.ActFormat {
		if err := r.e.Recheck(ctx); err != nil {
			return stepUnchanged, ctx.Err() != nil, fmt.Errorf("re-check before formatting: %w", err)
		}
	}
	if mutating(st.Action) {
		if err := r.writeIntent(r.intent(idx, st.ID)); err != nil {
			return stepUnchanged, false, fmt.Errorf("writing the intent record: %w", err)
		}
		r.changed = true
	}

	attempts := max(st.Attempts, 1)
	for a := 1; ; a++ {
		if st.Prompt != "" {
			r.e.UI.Banner(st.Prompt)
		}
		res, rerr := r.e.Runner.Run(r.bg, cmd)
		r.audit(st, cmd.Args, res.ExitCode, rerr)
		if rerr == nil && res.ExitCode == 0 {
			break
		}
		cause := rerr
		if cause == nil {
			cause = fmt.Errorf("%s exited with status %d", cmd.Path, res.ExitCode)
		}
		post, err := r.read()
		if st.Action == plan.ActFormat {
			// luksFormat may have written part of a header (or wiped
			// signatures) before it failed, and "no header" does not prove
			// it wrote nothing: the device is no longer provably blank.
			return stepUnknown, false, errors.Join(fmt.Errorf("step %q failed; %s may be partly written: %w", st.ID, r.p.Device, cause), err)
		}
		if err != nil {
			return stepUnknown, false, err
		}
		if sameState(pre, post) == nil {
			aborted := ctx.Err() != nil
			if rerr != nil || a >= attempts || aborted {
				return stepUnchanged, aborted, fmt.Errorf("step %q failed: %w", st.ID, cause)
			}
			r.e.UI.Warn(fmt.Sprintf("that did not work (attempt %d of %d); try again", a, attempts))
			continue
		}
		// The command failed but the header changed. Even a change that looks
		// exactly like the planned one may be another tool's slot that landed
		// on our planned ID: rolling it back could destroy that slot. Stop,
		// keep the intent record and let the user review the state.
		return stepUnknown, false, fmt.Errorf("step %q failed but the header changed (%s -> %s); the state is unknown: %w",
			st.ID, describe(pre), describe(post), cause)
	}

	post, err := r.read()
	if err != nil {
		return stepUnknown, false, err
	}
	if st.Action == plan.ActFormat {
		if err := formatted(pre, post, exp); err != nil {
			return stepUnknown, false, fmt.Errorf("I6: step %q left an unexpected state: %w", st.ID, err)
		}
		r.resolved[plan.PlaceholderKey(plan.PHNewSlot, st.ID)] = strconv.Itoa(int(post.Slots[0].ID))
		r.expected = post
		return stepOK, false, nil
	}
	c, err := diff(pre, post)
	var gone []luks.SlotID
	if err == nil {
		gone, err = match(c, exp, r.resolved)
	}
	if err != nil {
		return stepUnknown, false, fmt.Errorf("I6: step %q left an unexpected state: %w", st.ID, err)
	}
	r.record(st, c, gone, post)
	return stepOK, false, nil
}

// formatted checks a format step's post-state (design §5.6): the device had
// no header, and now has a LUKS2 header with exactly the planned slots (one
// ordinary password slot 0) and no tokens.
func formatted(pre, post *luks.Volume, e plan.Expect) error {
	if pre.UUID != "" || len(pre.Slots)+len(pre.Tokens) > 0 {
		return errors.New("the device had a LUKS header before formatting")
	}
	if post.UUID == "" {
		return errors.New("no LUKS header after formatting")
	}
	if len(post.Tokens) > 0 {
		return fmt.Errorf("expected no tokens after formatting, got %d", len(post.Tokens))
	}
	if len(post.Slots) != len(e.Added) || len(e.AddedIDs) != len(e.Added) {
		return fmt.Errorf("expected %d new slot(s) after formatting, got %s", len(e.Added), describe(post))
	}
	for i, s := range post.Slots {
		if s.ID != e.AddedIDs[i] || s.Kind != e.Added[i] || s.Type != luks.KeyslotTypeLUKS2 || s.Unbound || s.Shared || s.Token != nil {
			return fmt.Errorf("expected new slots %v, got %s", e.AddedIDs, describe(post))
		}
	}
	return nil
}

func (r *run) record(st *plan.Step, c change, gone []luks.SlotID, post *luks.Volume) {
	if len(c.added) == 1 {
		r.resolved[plan.PlaceholderKey(plan.PHNewSlot, st.ID)] = strconv.Itoa(int(c.added[0].ID))
	}
	if len(c.addedTokens) == 1 {
		r.resolved[plan.PlaceholderKey(plan.PHNewToken, st.ID)] = strconv.Itoa(c.addedTokens[0].ID)
	}
	if len(st.Expect.MayRemove) > 0 {
		list := plan.FormatSlotList(gone)
		r.resolved[plan.PlaceholderKey(plan.KeyRemoved, st.ID)] = list
		if len(gone) > 0 {
			// The old slot is gone for good: rolling this step back would
			// remove the only replacement. This step is the point of no
			// return.
			r.pnr = st.ID
			r.pnrWhy = fmt.Sprintf("not possible: systemd-cryptenroll already replaced old slot(s) %s in step %q", list, st.ID)
			r.e.UI.Info(fmt.Sprintf("systemd-cryptenroll replaced the old TPM2 slot %s with the new one itself", list))
		}
	}
	r.expected = post
}

// effective returns the argv and expectation st runs with, leaving out what
// the step named by st.ExceptRemovedBy removed. known is false when that
// step has not run yet; skip is true when nothing is left to do.
func (r *run) effective(st *plan.Step) (args []string, exp plan.Expect, skip, known bool, err error) {
	exp = st.Expect
	if st.ExceptRemovedBy == "" {
		return st.Cmd.Args, exp, false, true, nil
	}
	v, ok := r.resolved[plan.PlaceholderKey(plan.KeyRemoved, st.ExceptRemovedBy)]
	if !ok {
		return st.Cmd.Args, exp, false, false, nil
	}
	gone, err := plan.ParseSlotList(v)
	if err != nil {
		return nil, exp, false, true, err
	}
	args, exp.Removed, skip, err = plan.ExceptRemoved(st, gone)
	return args, exp, skip, true, err
}

// command returns the command st runs and the change it must cause; skip
// means there is nothing left to do (Step.ExceptRemovedBy).
func (r *run) command(st *plan.Step) (cmd runner.Cmd, exp plan.Expect, skip bool, err error) {
	raw, exp, skip, known, err := r.effective(st)
	switch {
	case err != nil:
		return runner.Cmd{}, exp, false, err
	case !known:
		return runner.Cmd{}, exp, false, fmt.Errorf("step %q depends on step %q, which has not run", st.ID, st.ExceptRemovedBy)
	case skip:
		return runner.Cmd{}, exp, true, nil
	}
	args, err := plan.ResolveArgs(raw, r.resolved)
	if err != nil {
		return runner.Cmd{}, exp, false, err
	}
	cmd = runner.Cmd{Path: st.Cmd.Path, Args: args, Stdin: st.Cmd.Stdin}
	if st.UsesSecret {
		if len(r.secret) == 0 {
			return runner.Cmd{}, exp, false, errors.New("no generated secret available")
		}
		cmd.Secret = r.secret
	}
	return cmd, exp, false, nil
}

// writeIntent writes the intent record and remembers that this run owns it.
func (r *run) writeIntent(in Intent) error {
	r.journal = true // even a failed write may have left the record behind
	return r.e.Journal.Write(in)
}

// fail handles a failure that left the header in a known state; steps from
// index next on have not taken effect. Past the point of no return it stops
// (Interrupted). Otherwise it rolls back the completed steps, newest first,
// and clears the intent record only if this run wrote it.
func (r *run) fail(next int, aborted bool, cause error) Result {
	if r.pnr != "" {
		return r.interrupted(next, cause)
	}
	for len(r.done) > 0 {
		i := r.done[len(r.done)-1]
		if err := r.rollback(i); err != nil {
			return r.interrupted(next, fmt.Errorf("%w; rollback of step %q failed: %w", cause, r.p.Steps[i].ID, err))
		}
		r.done = r.done[:len(r.done)-1]
	}
	if r.journal {
		if err := r.e.Journal.Clear(); err != nil {
			r.e.UI.Warn("the volume is back to its previous state, but the intent record could not be removed: " + err.Error())
		}
	}
	if aborted {
		return r.result(Aborted, cause)
	}
	return r.result(Failed, cause)
}

// rollback runs the rollback of step i with the same safeguards as a forward
// step: I6 check before, intent record, retries while the header is
// unchanged, and an exact post-state check.
func (r *run) rollback(i int) error {
	rb := r.p.Steps[i].Rollback
	pre, err := r.read()
	if err != nil {
		return err
	}
	if err := sameState(r.expected, pre); err != nil {
		return fmt.Errorf("I6: unexpected change before rollback: %w", err)
	}
	cmd, exp, _, err := r.command(rb)
	if err != nil {
		return err
	}
	if err := r.writeIntent(r.intent(i+1, rb.ID)); err != nil {
		return fmt.Errorf("writing the intent record: %w", err)
	}
	r.e.UI.Info("rolling back: " + rb.Description)
	var res runner.Result
	for a := 1; a <= max(rb.Attempts, 1); a++ {
		res, err = r.e.Runner.Run(r.bg, cmd)
		r.audit(rb, cmd.Args, res.ExitCode, err)
		if err == nil && res.ExitCode == 0 {
			break
		}
		if post, rerr := r.read(); rerr != nil || sameState(pre, post) != nil {
			break // something happened; the post-check below decides
		}
	}
	post, rerr := r.read()
	if rerr != nil {
		return rerr
	}
	c, derr := diff(pre, post)
	if derr == nil {
		_, derr = match(c, exp, r.resolved)
	}
	if derr != nil {
		if err == nil && res.ExitCode != 0 {
			err = fmt.Errorf("%s exited with status %d", cmd.Path, res.ExitCode)
		}
		return errors.Join(err, derr)
	}
	r.expected = post
	return nil
}

// interruptedOrFailed stops without touching the header after an unexpected
// state: Failed if no mutation of ours may have taken effect (nothing to
// resume), else Interrupted.
func (r *run) interruptedOrFailed(idx int, cause error) Result {
	if !r.changed {
		return r.result(Failed, cause)
	}
	return r.interrupted(idx, cause)
}

// interrupted keeps the intent record, updated with how to finish or revert.
func (r *run) interrupted(next int, cause error) Result {
	id := ""
	if next < len(r.p.Steps) {
		id = r.p.Steps[next].ID
	}
	in := r.intent(next, id)
	if err := r.writeIntent(in); err != nil {
		cause = errors.Join(cause, fmt.Errorf("updating the intent record: %w", err))
	}
	return r.result(Interrupted, cause)
}

// intent describes the run as of step idx (which has not taken effect yet);
// stepID names the step about to run (a main step or a rollback).
func (r *run) intent(idx int, stepID string) Intent {
	in := Intent{
		Version:   IntentVersion,
		Op:        r.p.Op,
		Device:    r.p.Device,
		UUID:      r.uuid(),
		StepIndex: idx,
		StepID:    stepID,
		Resolved:  make(map[string]string, len(r.resolved)),
		StartedAt: r.started.UTC().Format(time.RFC3339),
	}
	for k, v := range r.resolved {
		in.Resolved[k] = v
	}
	var finish []string
	for i := idx; i < len(r.p.Steps); i++ {
		st := &r.p.Steps[i]
		if st.Cmd.Path == "" {
			continue
		}
		args, _, skip, known, err := r.effective(st)
		switch {
		case err != nil || !known:
			finish = append(finish, fmt.Sprintf("(leaving out slots that step %s already removed) %s", st.ExceptRemovedBy, r.render(st.Cmd)))
		case !skip:
			c := st.Cmd
			c.Args = args
			finish = append(finish, r.render(c))
		}
	}
	if dd := r.p.DataDisk; dd != nil && dd.Append != "" {
		// Crypttab case A (design §5.5): the CLI appends the line only
		// after the last step, so finishing includes appending it.
		finish = append(finish, "printf '%s\\n' "+shellQuoteLines(dd.Append)+" >> "+shellQuote(dd.Crypttab))
	}
	if len(finish) == 0 {
		in.FinishCmd = "nothing left to do"
	} else {
		in.FinishCmd = strings.Join(finish, " && ")
	}
	if r.p.BlankBefore {
		// Nothing can undo luksFormat (design §5.6). The device held no
		// data, so starting over loses nothing; atomicrypt never wipes.
		dev := shellQuote(r.p.Device)
		redo := fmt.Sprintf("check that %s is the right disk, then: wipefs -a %s; atomicrypt resume --clear; atomicrypt datadisk create %s", dev, dev, dev)
		if r.pnr == "" { // the format step may or may not have written
			in.FinishCmd = redo
		}
		in.RevertCmd = "not possible: luksFormat cannot be undone (the device was blank, so no data was lost); to start over: " + redo
		return in
	}
	if r.pnr != "" {
		in.RevertCmd = r.pnrWhy
		if in.RevertCmd == "" {
			in.RevertCmd = fmt.Sprintf("not possible: step %q already removed the old unlock method", r.pnr)
		}
		return in
	}
	var revert []string
	var cur *plan.Step
	if idx < len(r.p.Steps) && r.p.Steps[idx].ID == stepID {
		cur = &r.p.Steps[idx]
	}
	if cur != nil && cur.Rollback != nil {
		// The step about to run may complete before a crash.
		cond := "if step " + stepID + " completed"
		if may := cur.Expect.MayRemove; len(may) > 0 {
			// If it also replaced an old slot, nothing can bring that back.
			cond += " and old slot(s) " + plan.FormatSlotList(may) + " all still exist (else not possible)"
		}
		revert = append(revert, cond+": "+r.render(cur.Rollback.Cmd))
	}
	for j := len(r.done) - 1; j >= 0; j-- {
		if rb := r.p.Steps[r.done[j]].Rollback; rb != nil {
			revert = append(revert, r.render(rb.Cmd))
		}
	}
	switch {
	case len(revert) == 0:
		in.RevertCmd = "nothing to revert"
	case cur != nil && cur.PointOfNoReturn:
		// If the point of no return took effect, the earlier rollbacks would
		// remove the only proven replacement.
		in.RevertCmd = "only if step " + stepID + " did NOT complete (else not possible): " + strings.Join(revert, " && ")
	default:
		in.RevertCmd = strings.Join(revert, " && ")
	}
	if dd := r.p.DataDisk; dd != nil {
		// The CLI wrote the key file before the first step; reverting the
		// slot without deleting it would leave a stray secret behind.
		rm := "rm -f -- " + shellQuote(dd.Keyfile)
		if len(revert) == 0 {
			in.RevertCmd = rm
		} else {
			in.RevertCmd += "; in any case: " + rm
		}
	}
	return in
}

// uuid is the volume UUID for the intent record: the plan's, or for a
// datadisk-create plan the one the format step created.
func (r *run) uuid() string {
	if r.p.UUID == "" && r.expected != nil {
		return r.expected.UUID
	}
	return r.p.UUID
}

// render formats a command for humans, resolving placeholders where known.
func (r *run) render(c runner.Cmd) string {
	parts := []string{c.Path}
	for _, a := range c.Args {
		if v, err := plan.ResolveArgs([]string{a}, r.resolved); err == nil {
			a = v[0]
		} else {
			a = strings.NewReplacer("{"+plan.PHNewSlot+":", "<slot added by step ", "{"+plan.PHNewToken+":", "<token added by step ", "}", ">").Replace(a)
		}
		parts = append(parts, shellQuote(a))
	}
	return strings.Join(parts, " ")
}

// shellQuoteLines quotes each line of text as a separate shell word.
func shellQuoteLines(text string) string {
	var out []string
	for _, l := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		out = append(out, shellQuote(l))
	}
	return strings.Join(out, " ")
}

func shellQuote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n'\"\\$`;&|<>()*?![]{}#~") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// auditSkip records a step that had nothing left to do.
func (r *run) auditSkip(st *plan.Step, why string) {
	if r.e.Audit == nil {
		return
	}
	line := fmt.Sprintf("%s uuid=%s op=%s step=%s action=%s skipped=%q",
		r.now().UTC().Format(time.RFC3339), r.p.UUID, r.p.Op, st.ID, st.Action, why)
	_, _ = io.WriteString(r.e.Audit, line+"\n")
}

// audit appends one line per command attempt. It never logs Cmd.Secret.
func (r *run) audit(st *plan.Step, args []string, exit int, err error) {
	if r.e.Audit == nil {
		return
	}
	if err != nil {
		exit = -1
	}
	argv := ""
	if st.Cmd.Path != "" {
		parts := []string{st.Cmd.Path}
		for _, a := range args {
			parts = append(parts, shellQuote(a))
		}
		argv = strings.Join(parts, " ")
	}
	line := fmt.Sprintf("%s uuid=%s op=%s step=%s action=%s exit=%d argv=%q",
		r.now().UTC().Format(time.RFC3339), r.p.UUID, r.p.Op, st.ID, st.Action, exit, argv)
	if err != nil {
		line += fmt.Sprintf(" error=%q", err.Error())
	}
	_, _ = io.WriteString(r.e.Audit, line+"\n")
}
