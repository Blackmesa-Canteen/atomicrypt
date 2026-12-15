package execute

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
)

// createSetup is a blank fake disk, a datadisk-create plan for it and an
// executor whose re-check records its calls (and returns recheckErr).
func createSetup(t *testing.T, generate bool) (*env, *plan.Plan, *int) {
	t.Helper()
	d := newDisk(t)
	d.blank, d.uuid = true, ""
	n := probe.BlockDev{Name: "vda", Path: testDev, MajMin: "252:0", Type: "disk", Size: 1 << 30, Serial: "S1"}
	req := plan.DataDiskCreate{Device: testDev, Generate: generate, KeymapConfirmed: true,
		Target: probe.CreateTarget{ID: "b:252:0", Found: true, Node: n, Roots: []probe.BlockDev{n}}}
	p, err := plan.Build(req, &luks.Volume{Device: testDev}, facts())
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, d)
	rechecks := new(int)
	e.ex.Recheck = func(context.Context) error {
		*rechecks++
		*d.events = append(*d.events, "recheck")
		return nil
	}
	return e, p, rechecks
}

var formatTyped = runner.Cryptsetup + " luksFormat -q --type luks2 --verify-passphrase " + testDev

func TestCreateRunTyped(t *testing.T) {
	e, p, rechecks := createSetup(t, false)
	res := e.ex.Run(context.Background(), p)
	if res.Outcome != Done || res.Err != nil {
		t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
	}
	d := e.disk
	if len(d.calls) != 2 || d.argv(0) != formatTyped ||
		d.argv(1) != runner.Cryptsetup+" open --test-passphrase --disable-external-tokens --tries=1 --key-slot 0 "+testDev {
		t.Fatalf("calls %v", d.calls)
	}
	if d.calls[0].Stdin != runner.StdinTTY || d.calls[0].Secret != nil {
		t.Errorf("format wiring %+v", d.calls[0])
	}
	// Re-check, then the intent record, then luksFormat.
	ev := strings.Join(*d.events, ",")
	if !strings.HasPrefix(ev, "recheck,journal:format,banner,run,") || *rechecks != 1 {
		t.Fatalf("events %s (rechecks %d)", ev, *rechecks)
	}
	if w := e.j.writes[0]; w.Op != plan.OpCreate || w.UUID != "" || w.StepID != "format" ||
		!strings.Contains(w.RevertCmd, "cannot be undone") || !strings.Contains(w.FinishCmd, "wipefs -a "+testDev) {
		t.Errorf("intent before format %+v", w)
	}
	if e.j.cur != nil || e.j.clears != 1 {
		t.Fatal("intent record not cleared after success")
	}
	if f := res.Final; f == nil || f.UUID == "" || len(f.Slots) != 1 || f.Slots[0].ID != 0 || len(f.Tokens) != 0 {
		t.Fatalf("final %+v", res.Final)
	}
}

func TestCreateRunGenerated(t *testing.T) {
	e, p, _ := createSetup(t, true)
	res := e.ex.Run(context.Background(), p)
	if res.Outcome != Done {
		t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
	}
	d := e.disk
	if d.argv(0) != runner.Cryptsetup+" luksFormat -q --type luks2 "+testDev+" /dev/fd/3" || !bytes.Equal(d.secrets[0], []byte(genSecret)) {
		t.Fatalf("format %q, secrets %q", d.argv(0), d.secrets)
	}
	if len(e.ui.shown) != 1 || d.calls[1].Secret != nil {
		t.Fatal("secret not shown once, or passed to the verify step")
	}
	ev := strings.Join(*d.events, ",")
	if !strings.HasPrefix(ev, "show,recheck,journal:format,run") {
		t.Fatalf("events %s", ev)
	}
	for _, g := range e.gen {
		if bytes.Count(g, []byte{0}) != len(g) {
			t.Fatal("generated secret not zeroed")
		}
	}
}

// interrupted fails the test unless the run ended Interrupted (exit 4) and
// kept the intent record, with the start-over advice as its revert command.
func interrupted(t *testing.T, e *env, res Result, step string) {
	t.Helper()
	if res.Outcome != Interrupted {
		t.Fatalf("outcome %v (%v), want interrupted", res.Outcome, res.Err)
	}
	in := e.j.cur
	if in == nil || e.j.clears != 0 {
		t.Fatal("intent record not kept")
	}
	if in.StepID != step || !strings.Contains(in.RevertCmd, "cannot be undone") || !strings.Contains(in.RevertCmd, "wipefs -a "+testDev) {
		t.Fatalf("intent %+v", in)
	}
}

func TestCreateFormatFails(t *testing.T) {
	cases := []struct {
		name  string
		fault func(d *fakeDisk)
		err   string
	}{
		// luksFormat exits 1 and no header can be seen: still interrupted,
		// it may have written part of one.
		{"header unchanged", func(d *fakeDisk) { d.fail[0] = true }, "may be partly written"},
		// luksFormat wrote a header, then failed.
		{"header partially present", func(d *fakeDisk) {
			d.applyFail[0] = true
			d.after[0] = func(d *fakeDisk) { d.slots[1] = true }
		}, "may be partly written"},
		{"could not start", func(d *fakeDisk) { d.runErr[0] = errBoom }, "boom"},
		// luksFormat succeeded but the header is not the planned one.
		{"extra slot", func(d *fakeDisk) { d.after[0] = func(d *fakeDisk) { d.slots[1] = true } }, "I6"},
		{"token added", func(d *fakeDisk) {
			d.after[0] = func(d *fakeDisk) {
				d.tokens[0] = luks.Token{ID: 0, Type: luks.TokenRecovery, Keyslots: []luks.SlotID{0}}
			}
		}, "I6"},
		{"no header afterwards", func(d *fakeDisk) { d.after[0] = func(d *fakeDisk) { d.blank = true } }, "no LUKS header after formatting"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, p, _ := createSetup(t, false)
			c.fault(e.disk)
			res := e.ex.Run(context.Background(), p)
			interrupted(t, e, res, "format")
			if !strings.Contains(res.Err.Error(), c.err) {
				t.Errorf("error %v, want %q", res.Err, c.err)
			}
			if len(e.disk.calls) != 1 {
				t.Errorf("ran after the failed format: %v", e.disk.calls)
			}
			if !strings.Contains(e.j.cur.FinishCmd, "atomicrypt datadisk create "+testDev) {
				t.Errorf("finish %q", e.j.cur.FinishCmd)
			}
		})
	}
}

func TestCreateVerifyFailsThreeTimes(t *testing.T) {
	e, p, _ := createSetup(t, false)
	e.disk.verifyFails = 3
	res := e.ex.Run(context.Background(), p)
	interrupted(t, e, res, "verify")
	if n := len(e.disk.calls); n != 4 {
		t.Fatalf("%d calls, want format + 3 verify attempts", n)
	}
	in := e.j.cur
	if in.UUID == "" || !strings.Contains(in.FinishCmd, "open --test-passphrase") {
		t.Errorf("intent %+v", in)
	}
	// Nothing tries to undo the format.
	for _, c := range e.disk.calls[1:] {
		if c.Args[0] != "open" {
			t.Fatalf("unexpected call %q", c.Args)
		}
	}
}

func TestCreateRecheckRefuses(t *testing.T) {
	e, p, _ := createSetup(t, true)
	ref := &plan.Refusal{Invariant: "precondition", Reason: "it changed"}
	e.ex.Recheck = func(context.Context) error { return ref }
	res := e.ex.Run(context.Background(), p)
	var got *plan.Refusal
	if res.Outcome != Failed || !errors.As(res.Err, &got) || got != ref {
		t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
	}
	if len(e.disk.calls) != 0 || len(e.j.writes) != 0 || !e.disk.blank {
		t.Fatalf("something ran or was recorded: calls %v writes %v", e.disk.calls, e.j.writes)
	}
}

func TestCreateHeaderAppeared(t *testing.T) {
	e, p, rechecks := createSetup(t, false)
	e.disk.blank, e.disk.uuid, e.disk.slots[0] = false, testUUID, true // another tool formatted it
	res := e.ex.Run(context.Background(), p)
	if res.Outcome != Failed || !strings.Contains(res.Err.Error(), "changed since the plan") {
		t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
	}
	if len(e.disk.calls) != 0 || len(e.j.writes) != 0 || *rechecks != 0 {
		t.Fatal("ran on a device that has a header")
	}
}

func TestCreateNeedsRecheck(t *testing.T) {
	e, p, _ := createSetup(t, false)
	e.ex.Recheck = nil
	res := e.ex.Run(context.Background(), p)
	if res.Outcome != Failed || !strings.Contains(res.Err.Error(), "re-check") || len(e.disk.calls) != 0 {
		t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
	}
}

// The "no header" answer is fenced: any other plan treats it as an error.
func TestNoHeaderOnlyForBlankPlans(t *testing.T) {
	d := newDisk(t, pw(0))
	e := newEnv(t, d)
	p := build(t, plan.PassphraseChange{}, d)
	d.blank = true
	res := e.ex.Run(context.Background(), p)
	if res.Outcome != Failed || !errors.Is(res.Err, ErrNoHeader) || len(d.calls) != 0 {
		t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
	}
	// A header plan forged into a blank one is refused by Check.
	p.BlankBefore = true
	if res := e.ex.Run(context.Background(), p); res.Outcome != Failed || !strings.Contains(res.Err.Error(), "safety check") {
		t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
	}
}

func TestMutatingIncludesFormat(t *testing.T) {
	if !mutating(plan.ActFormat) {
		t.Fatal("format must write the intent record first")
	}
}
