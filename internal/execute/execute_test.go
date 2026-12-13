package execute

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/sysconf"
)

type flow struct {
	name  string
	specs []sspec
	req   plan.Request
	// drift: PCR values changed since the old TPM2 enrollment, so
	// systemd-cryptenroll replaces no old slot by itself and every step
	// runs as planned (TestRunSystemdReplaces covers the other case).
	drift bool
}

var flows = []flow{
	{"passphrase typed", []sspec{pw(0), tpm(1, 0, 7, 14), rec(2)}, plan.PassphraseChange{}, false},
	{"passphrase generated", []sspec{pw(0), tpm(1, 0, 7, 14)}, plan.PassphraseChange{Generate: true}, false},
	{"recovery add", []sspec{pw(0), tpm(1, 7)}, plan.RecoveryAdd{}, false},
	{"recovery replace", []sspec{pw(0), rec(1), fido(3)}, plan.RecoveryAdd{Replace: true}, false},
	{"tpm first", []sspec{pw(0), rec(2)}, plan.TPMEnroll{}, false},
	{"tpm re-enroll", []sspec{tpm(0, 0, 7, 14), pw(1), fido(2)}, plan.TPMEnroll{}, true},
	{"tpm change pin", []sspec{pw(0), tpm(1, 7), tpm(3, 7)}, plan.TPMEnroll{ChangePIN: true}, true},
	{"datadisk auto-unlock", []sspec{pw(0), rec(1), tpm(3, 7)}, ddReq(), false},
}

const ddKeyfile = "/etc/cryptsetup-keys.d/data.key"

// ddReq is a case-A data-disk request for the fake disk.
func ddReq() plan.DataDiskAutoUnlock {
	return plan.DataDiskAutoUnlock{
		Disk:         probe.LUKSDevice{Path: testDev, UUID: testUUID, Version: 2},
		Crypttab:     sysconf.Decision{Case: sysconf.CaseA, Name: "data"},
		CrypttabPath: "/etc/crypttab",
		KeysDir:      "/etc/cryptsetup-keys.d",
		Date:         "2026-12-13",
	}
}

func setup(t *testing.T, f flow) (*env, *plan.Plan) {
	t.Helper()
	d := newDisk(t, f.specs...)
	d.pcrDrift = f.drift
	return newEnv(t, d), build(t, f.req, d)
}

// nonGen returns the indices of steps that run a command.
func nonGen(p *plan.Plan) []int {
	var out []int
	for i, s := range p.Steps {
		if s.Action != plan.ActGenerateSecret {
			out = append(out, i)
		}
	}
	return out
}

func kinds(v *luks.Volume) map[luks.SlotID]luks.SlotKind {
	m := map[luks.SlotID]luks.SlotKind{}
	for _, s := range v.Slots {
		m[s.ID] = s.Kind
	}
	return m
}

// sameShape requires final to match the planned end state; placeholder IDs
// (>= PlaceholderBase) match any new slot of the same kind.
func sameShape(t *testing.T, after luks.Volume, final *luks.Volume) {
	t.Helper()
	fk := kinds(final)
	var wantNew, gotNew []luks.SlotKind
	for _, s := range after.Slots {
		if s.ID >= plan.PlaceholderBase {
			wantNew = append(wantNew, s.Kind)
			continue
		}
		if fk[s.ID] != s.Kind {
			t.Fatalf("slot %d: got %q, want %q (final %v)", s.ID, fk[s.ID], s.Kind, fk)
		}
		delete(fk, s.ID)
	}
	for _, k := range fk {
		gotNew = append(gotNew, k)
	}
	slices.Sort(wantNew)
	slices.Sort(gotNew)
	if !slices.Equal(wantNew, gotNew) {
		t.Fatalf("new slots %v, want %v", gotNew, wantNew)
	}
}

func requireUnchanged(t *testing.T, p *plan.Plan, d *fakeDisk) {
	t.Helper()
	if err := sameState(&p.Before, d.volume()); err != nil {
		t.Fatalf("volume not restored: %v", err)
	}
}

// newSlotOf returns the slot the fake disk would allocate for the plan's
// single adding step: the lowest free slot of the original volume.
func newSlotOf(p *plan.Plan) string {
	id, _ := p.Before.FreeSlot()
	return strconv.Itoa(int(id))
}

func rollbackArgv(p *plan.Plan, i int) string {
	rb := p.Steps[i].Rollback
	args := strings.Join(rb.Cmd.Args, " ")
	args = strings.ReplaceAll(args, "{new-slot:"+p.Steps[i].ID+"}", newSlotOf(p))
	return rb.Cmd.Path + " " + args
}

func TestRunHappyPaths(t *testing.T) {
	for _, f := range flows {
		t.Run(f.name, func(t *testing.T) {
			e, p := setup(t, f)
			res := e.ex.Run(context.Background(), p)
			if res.Outcome != Done || res.Err != nil {
				t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
			}
			sameShape(t, p.After, e.disk.volume())
			if err := sameState(e.disk.volume(), res.Final); err != nil {
				t.Errorf("Final is not the last snapshot: %v", err)
			}
			// Event order: intent before each mutation, banner before each
			// prompt, journal cleared at the end.
			var want []string
			for _, s := range p.Steps {
				if s.Action == plan.ActGenerateSecret {
					want = append(want, "show")
					continue
				}
				if mutating(s.Action) {
					want = append(want, "journal:"+s.ID)
				}
				if s.Prompt != "" {
					want = append(want, "banner")
				}
				want = append(want, "run")
			}
			want = append(want, "clear")
			if got := *e.disk.events; !slices.Equal(got, want) {
				t.Errorf("events\n got %v\nwant %v", got, want)
			}
			if e.j.cur != nil {
				t.Error("journal not cleared")
			}
			// Argv as planned, placeholders resolved.
			for k, si := range nonGen(p) {
				want := p.Steps[si].Cmd.Path + " " + strings.Join(p.Steps[si].Cmd.Args, " ")
				want = strings.ReplaceAll(want, "{new-slot:enroll}", newSlotOf(p))
				if strings.Contains(want, "{new-token:enroll}") {
					var tid int
					for _, tk := range e.disk.volume().Tokens {
						if strings.HasPrefix(want, runner.Cryptsetup) && tk.Type == luks.TokenTPM2 && len(tk.Keyslots) == 1 && strconv.Itoa(int(tk.Keyslots[0])) == newSlotOf(p) {
							tid = tk.ID
						}
					}
					want = strings.ReplaceAll(want, "{new-token:enroll}", strconv.Itoa(tid))
				}
				if got := e.disk.argv(k); got != want {
					t.Errorf("call %d:\n got %s\nwant %s", k, got, want)
				}
				if got, want := e.disk.calls[k].Stdin, p.Steps[si].Cmd.Stdin; got != want {
					t.Errorf("call %d stdin %v, want %v", k, got, want)
				}
			}
			checkAudit(t, e, p)
		})
	}
}

var (
	auditRE     = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ uuid=` + testUUID + ` op=[a-z-]+ step=[a-z-]+ action=[a-z0-9-]+ exit=-?\d+ argv="[^"]*"( error=".*")?$`)
	auditSkipRE = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ uuid=` + testUUID + ` op=[a-z-]+ step=[a-z-]+ action=[a-z0-9-]+ skipped="[^"]+"$`)
)

func checkAudit(t *testing.T, e *env, p *plan.Plan) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(e.audit.String()), "\n")
	gen := 0
	if p.Steps[0].Action == plan.ActGenerateSecret {
		gen = 1
	}
	skips := strings.Count(e.audit.String(), " skipped=")
	if len(lines) != len(e.disk.calls)+gen+skips {
		t.Errorf("audit has %d lines for %d calls and %d skipped steps", len(lines), len(e.disk.calls), skips)
	}
	for _, l := range lines {
		if !auditRE.MatchString(l) && !auditSkipRE.MatchString(l) {
			t.Errorf("bad audit line %q", l)
		}
		if strings.Contains(l, genSecret) {
			t.Errorf("secret in audit log: %q", l)
		}
	}
}

// TestRunFaultInjection fails every step of every flow, in three ways.
func TestRunFaultInjection(t *testing.T) {
	for _, f := range flows {
		_, p := setup(t, f)
		steps := nonGen(p)
		for k, si := range steps {
			st := p.Steps[si]
			// Rollbacks of mutating steps completed before step k, newest first.
			var prior []int
			for _, j := range steps[:k] {
				if p.Steps[j].Rollback != nil {
					prior = append([]int{j}, prior...)
				}
			}

			t.Run(f.name+"/fail "+st.ID, func(t *testing.T) {
				e, p := setup(t, f)
				for a := range st.Attempts {
					e.disk.fail[k+a] = true
				}
				res := e.ex.Run(context.Background(), p)
				if res.Outcome != Failed || res.Err == nil {
					t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
				}
				requireUnchanged(t, p, e.disk)
				if e.j.cur != nil {
					t.Error("journal kept after full rollback")
				}
				if got, want := len(e.disk.calls), k+st.Attempts+len(prior); got != want {
					t.Fatalf("%d calls, want %d", got, want)
				}
				for n, j := range prior {
					if got, want := e.disk.argv(k+st.Attempts+n), rollbackArgv(p, j); got != want {
						t.Errorf("rollback:\n got %s\nwant %s", got, want)
					}
				}
				checkAudit(t, e, p)
			})

			if !mutating(st.Action) {
				continue
			}
			// A failed command that changed the header leaves an unknown
			// state: even the expected change may be another tool's. Stop,
			// keep the record, roll nothing back.
			t.Run(f.name+"/effect but failure "+st.ID, func(t *testing.T) {
				e, p := setup(t, f)
				e.disk.applyFail[k] = true
				res := e.ex.Run(context.Background(), p)
				if res.Outcome != Interrupted || !strings.Contains(res.Err.Error(), "unknown") {
					t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
				}
				if len(e.disk.calls) != k+1 {
					t.Fatalf("%d calls; nothing may run after an unknown state", len(e.disk.calls))
				}
				in := e.j.cur
				if in == nil || in.StepID != st.ID || in.FinishCmd == "" || in.UUID != testUUID || e.j.clears != 0 {
					t.Fatalf("journal %+v clears %d", in, e.j.clears)
				}
				if st.PointOfNoReturn && len(prior) > 0 && !strings.HasPrefix(in.RevertCmd, "only if step "+st.ID+" did NOT complete") {
					t.Errorf("revert %q", in.RevertCmd)
				}
			})

			if len(prior) == 0 {
				continue
			}
			t.Run(f.name+"/rollback fails after "+st.ID, func(t *testing.T) {
				e, p := setup(t, f)
				for a := range st.Attempts {
					e.disk.fail[k+a] = true
				}
				e.disk.fail[k+st.Attempts] = true // the first rollback
				res := e.ex.Run(context.Background(), p)
				if res.Outcome != Interrupted {
					t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
				}
				if e.j.cur == nil || !strings.Contains(e.j.cur.RevertCmd, rollbackArgv(p, prior[0])) {
					t.Fatalf("journal %+v, want revert %q", e.j.cur, rollbackArgv(p, prior[0]))
				}
			})
		}
		// Rollback failures of non-mutating steps are covered above; failing
		// verify steps also exercise this path for every flow.
		if len(steps) < 2 {
			t.Fatalf("%s: unexpectedly short plan", f.name)
		}
	}
}

// A failure after the point of no return keeps the journal and rolls nothing back.
func TestRunFailureAfterPointOfNoReturn(t *testing.T) {
	d := newDisk(t, pw(0), tpm(1, 7))
	e := newEnv(t, d)
	p := build(t, plan.PassphraseChange{}, d)
	again := p.Steps[1] // verify the new slot once more
	again.ID = "verify-again"
	p.Steps = append(p.Steps, again)
	if err := plan.Check(p); err != nil {
		t.Fatal(err)
	}
	for a := range 3 {
		d.fail[3+a] = true
	}
	res := e.ex.Run(context.Background(), p)
	if res.Outcome != Interrupted {
		t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
	}
	if len(d.calls) != 6 {
		t.Fatalf("%d calls; nothing may be rolled back after the point of no return", len(d.calls))
	}
	if got := kinds(d.volume()); got[0] != "" || got[2] != luks.KindPassword {
		t.Fatalf("state %v", got)
	}
	in := e.j.cur
	if in == nil || in.StepID != "verify-again" || !strings.Contains(in.RevertCmd, "not possible") ||
		!strings.Contains(in.FinishCmd, "open --test-passphrase") || !strings.Contains(in.FinishCmd, "--key-slot 2") {
		t.Fatalf("intent %+v", in)
	}
}

func TestRunForeignChange(t *testing.T) {
	addFido := func(d *fakeDisk) { d.addSlot(luks.KindFIDO2, nil) }

	t.Run("before the run", func(t *testing.T) {
		d := newDisk(t, pw(0), tpm(1, 7))
		e := newEnv(t, d)
		p := build(t, plan.PassphraseChange{}, d)
		addFido(d)
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Failed || len(d.calls) != 0 || len(e.j.writes) != 0 {
			t.Fatalf("outcome %v calls %d writes %d", res.Outcome, len(d.calls), len(e.j.writes))
		}
	})
	t.Run("between add and verify", func(t *testing.T) {
		d := newDisk(t, pw(0), tpm(1, 7))
		e := newEnv(t, d)
		p := build(t, plan.PassphraseChange{}, d)
		d.after[0] = addFido // right after luksAddKey
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Interrupted || !strings.Contains(res.Err.Error(), "I6") {
			t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
		}
		if len(d.calls) != 1 {
			t.Fatalf("ran %d commands after a foreign change; want no rollback either", len(d.calls))
		}
		if e.j.cur == nil {
			t.Fatal("journal must be kept")
		}
	})
	t.Run("old slot removed by someone else", func(t *testing.T) {
		// Rolling back here would kill the only remaining passphrase.
		d := newDisk(t, pw(0), tpm(1, 7))
		e := newEnv(t, d)
		p := build(t, plan.PassphraseChange{}, d)
		d.after[0] = func(d *fakeDisk) { d.removeSlot(0) }
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Interrupted || len(d.calls) != 1 || !d.slots[2] {
			t.Fatalf("outcome %v calls %d slots %v", res.Outcome, len(d.calls), d.slots)
		}
	})
	t.Run("step does more than expected", func(t *testing.T) {
		d := newDisk(t, tpm(0, 7), pw(1), tpm(2, 7))
		e := newEnv(t, d)
		p := build(t, plan.TPMEnroll{}, d)
		d.after[2] = func(d *fakeDisk) { d.removeSlot(1) } // wipe also hits the passphrase
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Interrupted || e.j.cur == nil {
			t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
		}
	})
	t.Run("before the first mutation", func(t *testing.T) {
		d := newDisk(t, pw(0))
		e := newEnv(t, d)
		p := build(t, plan.PassphraseChange{Generate: true}, d)
		e.ui.showErr = nil
		e.ex.Generate = func() ([]byte, error) { addFido(d); s := []byte(genSecret); e.gen = append(e.gen, s); return s, nil }
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Failed || len(d.calls) != 0 || len(e.j.writes) != 0 {
			t.Fatalf("outcome %v calls %d writes %d", res.Outcome, len(d.calls), len(e.j.writes))
		}
		if !isZero(e.gen[0]) {
			t.Error("secret not zeroed")
		}
	})
	t.Run("verify changes the header", func(t *testing.T) {
		d := newDisk(t, pw(0))
		e := newEnv(t, d)
		p := build(t, plan.RecoveryAdd{}, d)
		d.after[1] = addFido
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Interrupted || len(d.calls) != 2 {
			t.Fatalf("outcome %v calls %d", res.Outcome, len(d.calls))
		}
	})
}

func isZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return len(b) > 0
}

func TestRunGeneratedSecret(t *testing.T) {
	gen := flows[1]
	t.Run("success", func(t *testing.T) {
		e, p := setup(t, gen)
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Done {
			t.Fatalf("%v: %v", res.Outcome, res.Err)
		}
		if len(e.disk.secrets) != 1 || string(e.disk.secrets[0]) != genSecret {
			t.Fatalf("fd 3 got %q", e.disk.secrets)
		}
		if len(e.ui.shown) != 1 || string(e.ui.shown[0]) != genSecret {
			t.Fatal("secret not shown before use")
		}
		if !isZero(e.gen[0]) {
			t.Fatalf("secret not zeroed: %q", e.gen[0])
		}
		for i, c := range e.disk.calls {
			if strings.Contains(strings.Join(c.Args, " "), genSecret) {
				t.Errorf("secret in argv of call %d", i)
			}
			if i > 0 && c.Secret != nil {
				t.Errorf("secret passed to call %d", i)
			}
		}
		js, _ := json.Marshal(e.j.writes)
		if bytes.Contains(js, []byte(genSecret)) || strings.Contains(e.audit.String(), genSecret) {
			t.Error("secret leaked into journal or audit log")
		}
	})
	t.Run("add fails", func(t *testing.T) {
		e, p := setup(t, gen)
		e.disk.fail[0] = true
		if res := e.ex.Run(context.Background(), p); res.Outcome != Failed {
			t.Fatalf("%v", res.Outcome)
		}
		if !isZero(e.gen[0]) {
			t.Fatal("secret not zeroed")
		}
	})
	t.Run("verify fails, rolled back", func(t *testing.T) {
		e, p := setup(t, gen)
		e.disk.verifyFails = 3
		if res := e.ex.Run(context.Background(), p); res.Outcome != Failed {
			t.Fatalf("%v", res.Outcome)
		}
		requireUnchanged(t, p, e.disk)
		if !isZero(e.gen[0]) {
			t.Fatal("secret not zeroed")
		}
	})
	t.Run("not confirmed", func(t *testing.T) {
		e, p := setup(t, gen)
		e.ui.showErr = errors.New("typed back wrong 3 times")
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Aborted || len(e.disk.calls) != 0 || len(e.j.writes) != 0 {
			t.Fatalf("outcome %v calls %d writes %d", res.Outcome, len(e.disk.calls), len(e.j.writes))
		}
		if !isZero(e.gen[0]) {
			t.Fatal("secret not zeroed")
		}
	})
	t.Run("generator fails", func(t *testing.T) {
		e, p := setup(t, gen)
		e.ex.Generate = func() ([]byte, error) { return nil, errBoom }
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Failed || len(e.disk.calls) != 0 {
			t.Fatalf("outcome %v calls %d", res.Outcome, len(e.disk.calls))
		}
	})
}

func countCalls(d *fakeDisk, sub string) int {
	n := 0
	for i := range d.calls {
		if strings.Contains(d.argv(i), sub) {
			n++
		}
	}
	return n
}

func TestRunRetries(t *testing.T) {
	t.Run("passphrase verify succeeds on second try", func(t *testing.T) {
		e, p := setup(t, flows[0])
		e.disk.verifyFails = 1
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Done {
			t.Fatalf("%v: %v", res.Outcome, res.Err)
		}
		if n := countCalls(e.disk, "--test-passphrase"); n != 2 {
			t.Errorf("%d verify calls", n)
		}
		if len(e.ui.warns) != 1 || len(e.ui.banners) != 3 {
			t.Errorf("warns %q banners %q", e.ui.warns, e.ui.banners)
		}
	})
	t.Run("passphrase verify at most 3", func(t *testing.T) {
		e, p := setup(t, flows[0])
		e.disk.verifyFails = 99
		if res := e.ex.Run(context.Background(), p); res.Outcome != Failed {
			t.Fatalf("%v", res.Outcome)
		}
		if n := countCalls(e.disk, "--test-passphrase"); n != 3 {
			t.Errorf("%d verify calls", n)
		}
		requireUnchanged(t, p, e.disk)
	})
	t.Run("tpm verify at most 2 (I9)", func(t *testing.T) {
		for _, f := range flows {
			if _, ok := f.req.(plan.TPMEnroll); !ok {
				continue
			}
			e, p := setup(t, f)
			e.disk.verifyFails = 99
			if res := e.ex.Run(context.Background(), p); res.Outcome != Failed {
				t.Fatalf("%s: %v", f.name, res.Outcome)
			}
			if n := countCalls(e.disk, "--token-only"); n != 2 {
				t.Errorf("%s: %d TPM PIN attempts", f.name, n)
			}
			requireUnchanged(t, p, e.disk)
		}
	})
	t.Run("runner error is not retried", func(t *testing.T) {
		e, p := setup(t, flows[0])
		e.disk.runErr[1] = errBoom
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Failed || !errors.Is(res.Err, errBoom) {
			t.Fatalf("%v: %v", res.Outcome, res.Err)
		}
		if n := countCalls(e.disk, "--test-passphrase"); n != 1 {
			t.Errorf("%d verify calls", n)
		}
		requireUnchanged(t, p, e.disk)
		if !strings.Contains(e.audit.String(), "exit=-1") {
			t.Error("runner error not in audit log")
		}
	})
	t.Run("failed attempt that changes state stops retrying", func(t *testing.T) {
		e, p := setup(t, flows[0])
		e.disk.verifyFails = 1
		e.disk.after[1] = func(d *fakeDisk) { d.addSlot(luks.KindFIDO2, nil) }
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Interrupted || countCalls(e.disk, "--test-passphrase") != 1 {
			t.Fatalf("%v: %v", res.Outcome, res.Err)
		}
	})
}

func TestRunContextCancel(t *testing.T) {
	t.Run("during add: rollback, then aborted", func(t *testing.T) {
		e, p := setup(t, flows[0])
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		e.disk.hook = func(idx int, c runner.Cmd) {
			if idx == 0 {
				cancel()
			}
		}
		res := e.ex.Run(ctx, p)
		if res.Outcome != Aborted {
			t.Fatalf("%v: %v", res.Outcome, res.Err)
		}
		requireUnchanged(t, p, e.disk)
		if len(e.disk.calls) != 2 || e.disk.argv(1) != rollbackArgv(p, 0) {
			t.Fatalf("calls %d", len(e.disk.calls))
		}
		if e.j.cur != nil {
			t.Error("journal kept")
		}
	})
	t.Run("during failed verify: no retry", func(t *testing.T) {
		e, p := setup(t, flows[0])
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		e.disk.verifyFails = 99
		e.disk.hook = func(idx int, c runner.Cmd) {
			if idx == 1 {
				cancel()
			}
		}
		if res := e.ex.Run(ctx, p); res.Outcome != Aborted {
			t.Fatalf("%v", res.Outcome)
		}
		if n := countCalls(e.disk, "--test-passphrase"); n != 1 {
			t.Errorf("%d verify calls", n)
		}
		requireUnchanged(t, p, e.disk)
	})
	t.Run("already cancelled", func(t *testing.T) {
		e, p := setup(t, flows[0])
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if res := e.ex.Run(ctx, p); res.Outcome != Aborted || len(e.disk.calls) != 0 {
			t.Fatalf("%v", res.Outcome)
		}
	})
	t.Run("after the point of no return", func(t *testing.T) {
		d := newDisk(t, pw(0))
		e := newEnv(t, d)
		p := build(t, plan.PassphraseChange{}, d)
		again := p.Steps[1]
		again.ID = "verify-again"
		p.Steps = append(p.Steps, again)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		d.hook = func(idx int, c runner.Cmd) {
			if idx == 2 {
				cancel()
			}
		}
		if res := e.ex.Run(ctx, p); res.Outcome != Interrupted || e.j.cur == nil {
			t.Fatalf("%v", res.Outcome)
		}
	})
}

func TestRunIntentRecords(t *testing.T) {
	e, p := setup(t, flows[0])
	if res := e.ex.Run(context.Background(), p); res.Outcome != Done {
		t.Fatal(res.Err)
	}
	if len(e.j.writes) != 2 {
		t.Fatalf("%d intents", len(e.j.writes))
	}
	first, second := e.j.writes[0], e.j.writes[1]
	if first.Version != IntentVersion || first.Op != "passphrase-change" || first.Device != testDev || first.UUID != testUUID ||
		first.StepID != "add" || first.StepIndex != 0 || first.StartedAt != "2026-12-13T10:00:00Z" {
		t.Errorf("first %+v", first)
	}
	kill := runner.Cryptsetup + " luksKillSlot -q " + testDev
	if !strings.Contains(first.FinishCmd, "luksAddKey") || !strings.Contains(first.FinishCmd, kill+" 0") {
		t.Errorf("finish %q", first.FinishCmd)
	}
	if !strings.Contains(first.RevertCmd, "if step add completed: "+kill+" 3") {
		t.Errorf("revert %q", first.RevertCmd)
	}
	if second.StepID != "kill-old" || second.Resolved["new-slot:add"] != "3" ||
		second.RevertCmd != "only if step kill-old did NOT complete (else not possible): "+kill+" 3" || second.FinishCmd != kill+" 0" {
		t.Errorf("second %+v", second)
	}
}

func TestRunIntentPlaceholders(t *testing.T) {
	e, p := setup(t, flows[4]) // tpm first: slots 0, 2 -> new slot 1
	e.disk.verifyFails = 99
	e.disk.fail[3] = true // enroll, verify x2, then the rollback wipe fails
	res := e.ex.Run(context.Background(), p)
	if res.Outcome != Interrupted {
		t.Fatalf("%v", res.Outcome)
	}
	in := e.j.cur
	if in.Resolved["new-slot:enroll"] != "1" || in.Resolved["new-token:enroll"] != "1" {
		t.Errorf("resolved %v", in.Resolved)
	}
	if !strings.Contains(in.RevertCmd, "--wipe-slot=1 "+testDev) {
		t.Errorf("revert %q", in.RevertCmd)
	}
	// Before enrollment the new slot is unknown and rendered readably.
	if !strings.Contains(e.j.writes[0].RevertCmd, "<slot added by step enroll>") {
		t.Errorf("first revert %q", e.j.writes[0].RevertCmd)
	}
}

func TestRunJournalWriteFails(t *testing.T) {
	e, p := setup(t, flows[0])
	e.j.failAt[1] = errBoom // before kill-old
	res := e.ex.Run(context.Background(), p)
	if res.Outcome != Failed || !errors.Is(res.Err, errBoom) {
		t.Fatalf("%v: %v", res.Outcome, res.Err)
	}
	requireUnchanged(t, p, e.disk)
	if countCalls(e.disk, "luksKillSlot -q "+testDev+" 0") != 0 {
		t.Fatal("removed the old slot without an intent record")
	}
}

func TestRunRejects(t *testing.T) {
	t.Run("plan fails Check", func(t *testing.T) {
		e, p := setup(t, flows[0])
		p.Steps = slices.Delete(p.Steps, 1, 2) // drop verify
		if res := e.ex.Run(context.Background(), p); res.Outcome != Failed || len(e.disk.calls) != 0 {
			t.Fatalf("%v", res.Outcome)
		}
	})
	t.Run("missing dependency", func(t *testing.T) {
		e, p := setup(t, flows[0])
		e.ex.Journal = nil
		if res := e.ex.Run(context.Background(), p); res.Outcome != Failed || len(e.disk.calls) != 0 {
			t.Fatalf("%v", res.Outcome)
		}
	})
	t.Run("nil plan", func(t *testing.T) {
		e, _ := setup(t, flows[0])
		if res := e.ex.Run(context.Background(), nil); res.Outcome != Failed {
			t.Fatalf("%v", res.Outcome)
		}
	})
	t.Run("read error", func(t *testing.T) {
		e, p := setup(t, flows[0])
		e.ex.Read = func(context.Context, string) (*luks.Volume, error) { return nil, errBoom }
		if res := e.ex.Run(context.Background(), p); res.Outcome != Failed || !errors.Is(res.Err, errBoom) {
			t.Fatalf("%v", res.Outcome)
		}
	})
	t.Run("nil audit is fine", func(t *testing.T) {
		e, p := setup(t, flows[0])
		e.ex.Audit = nil
		if res := e.ex.Run(context.Background(), p); res.Outcome != Done {
			t.Fatalf("%v", res.Outcome)
		}
	})
}

func TestDiffMatch(t *testing.T) {
	d := newDisk(t, pw(0), tpm(1, 7))
	pre := d.volume()
	d.addSlot(luks.KindTPM2, &luks.TPM2{PIN: true})
	post := d.volume()
	c, err := diff(pre, post)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := match(c, plan.Expect{Added: []luks.SlotKind{luks.KindTPM2}}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := match(c, plan.Expect{Added: []luks.SlotKind{luks.KindPassword}}, nil); err == nil {
		t.Error("wrong kind accepted")
	}
	if _, err := match(c, plan.Expect{Added: []luks.SlotKind{luks.KindTPM2}, AddedIDs: []luks.SlotID{5}}, nil); err == nil {
		t.Error("wrong ID accepted")
	}
	// Untouched token changed -> diff error.
	d2 := newDisk(t, pw(0), tpm(1, 7))
	pre = d2.volume()
	tk := d2.tokens[0]
	tk.TPM2 = &luks.TPM2{PIN: false, PCRs: []int{7}}
	d2.tokens[0] = tk
	if _, err := diff(pre, d2.volume()); err == nil {
		t.Error("changed token accepted")
	}
	// Slot kind changed (token moved) -> diff error.
	d3 := newDisk(t, pw(0), tpm(1, 7))
	pre = d3.volume()
	tk = d3.tokens[0]
	tk.Keyslots = []luks.SlotID{0}
	d3.tokens[0] = tk
	if _, err := diff(pre, d3.volume()); err == nil {
		t.Error("moved token accepted")
	}
}

// I7: a leftover intent record blocks the run and is never cleared by it.
func TestRunPendingIntent(t *testing.T) {
	e, p := setup(t, flows[0])
	old := Intent{Version: 1, Op: "tpm-enroll", Device: testDev, UUID: testUUID, StepID: "wipe-old"}
	e.j.cur = &old
	res := e.ex.Run(context.Background(), p)
	if res.Outcome != Failed || !errors.Is(res.Err, ErrPendingIntent) || !strings.Contains(res.Err.Error(), testUUID) {
		t.Fatalf("%v: %v", res.Outcome, res.Err)
	}
	if len(e.disk.calls) != 0 || len(e.j.writes) != 0 || e.j.clears != 0 || e.j.cur == nil || e.j.cur.StepID != "wipe-old" {
		t.Fatalf("calls %d writes %d clears %d cur %+v", len(e.disk.calls), len(e.j.writes), e.j.clears, e.j.cur)
	}

	e, p = setup(t, flows[0])
	e.ex.Journal = errJournal{e.j}
	if res := e.ex.Run(context.Background(), p); res.Outcome != Failed || !errors.Is(res.Err, errBoom) || len(e.disk.calls) != 0 {
		t.Fatalf("unreadable journal: %v: %v", res.Outcome, res.Err)
	}
}

type errJournal struct{ *fakeJournal }

func (errJournal) Read() (*Intent, error) { return nil, errBoom }

// fail() clears only a record this run wrote.
func TestRunClearsOnlyOwnRecord(t *testing.T) {
	t.Run("not confirmed before any write", func(t *testing.T) {
		e, p := setup(t, flows[1])
		e.ui.showErr = errBoom
		if res := e.ex.Run(context.Background(), p); res.Outcome != Aborted || e.j.clears != 0 {
			t.Fatalf("%v clears %d", res.Outcome, e.j.clears)
		}
	})
	t.Run("first intent write fails", func(t *testing.T) {
		e, p := setup(t, flows[0])
		e.j.failAt[0] = errBoom
		if res := e.ex.Run(context.Background(), p); res.Outcome != Failed || len(e.disk.calls) != 0 {
			t.Fatalf("%v calls %d", res.Outcome, len(e.disk.calls))
		}
		// The write was attempted, so a partial record may be ours: clearing
		// it is allowed; Run refused up front if a foreign one existed.
		if e.j.cur != nil {
			t.Fatal("record left")
		}
	})
	t.Run("own record cleared after rollback", func(t *testing.T) {
		e, p := setup(t, flows[0])
		e.disk.verifyFails = 99
		if res := e.ex.Run(context.Background(), p); res.Outcome != Failed || e.j.clears != 1 || e.j.cur != nil {
			t.Fatalf("%v clears %d", res.Outcome, e.j.clears)
		}
	})
}

// A foreign slot appears exactly where our step would put its slot while our
// command fails: rolling "our" slot back would destroy the other tool's.
func TestRunForeignSlotAtPlannedID(t *testing.T) {
	t.Run("luksAddKey", func(t *testing.T) {
		e, p := setup(t, flows[0]) // pw0 tpm1 rec2 -> new slot 3
		e.disk.before[0] = func(d *fakeDisk) { d.slots[3] = true; d.fp[3] = "foreign" }
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Interrupted || !strings.Contains(res.Err.Error(), "unknown") {
			t.Fatalf("%v: %v", res.Outcome, res.Err)
		}
		if len(e.disk.calls) != 1 || !e.disk.slots[3] || e.disk.fp[3] != "foreign" {
			t.Fatalf("calls %d slots %v", len(e.disk.calls), e.disk.slots)
		}
		if e.j.cur == nil || e.j.cur.StepID != "add" || e.j.clears != 0 {
			t.Fatalf("intent %+v", e.j.cur)
		}
	})
	t.Run("recovery enroll", func(t *testing.T) {
		e, p := setup(t, flows[2]) // pw0 tpm1 -> recovery would land in slot 2
		e.disk.before[0] = func(d *fakeDisk) { d.addSlot(luks.KindRecovery, nil) }
		e.disk.fail[0] = true
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Interrupted || len(e.disk.calls) != 1 || !e.disk.slots[2] || e.j.cur == nil {
			t.Fatalf("%v: %v (calls %d)", res.Outcome, res.Err, len(e.disk.calls))
		}
		if countCalls(e.disk, "--wipe-slot") != 0 {
			t.Fatal("wiped a slot after an unknown change")
		}
	})
}

// I6: a slot or token replaced in place (same ID, same kind) is a change.
func TestRunReplacedInPlace(t *testing.T) {
	t.Run("slot between add and verify", func(t *testing.T) {
		e, p := setup(t, flows[0])
		e.disk.after[0] = func(d *fakeDisk) { d.fp[1] = "replaced" }
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Interrupted || !strings.Contains(res.Err.Error(), "I6") || len(e.disk.calls) != 1 {
			t.Fatalf("%v: %v", res.Outcome, res.Err)
		}
	})
	t.Run("token between add and verify", func(t *testing.T) {
		e, p := setup(t, flows[0])
		e.disk.after[0] = func(d *fakeDisk) { d.tfp[0] = "replaced" }
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Interrupted || !strings.Contains(res.Err.Error(), "I6") || len(e.disk.calls) != 1 {
			t.Fatalf("%v: %v", res.Outcome, res.Err)
		}
	})
	t.Run("before the run", func(t *testing.T) {
		d := newDisk(t, pw(0), tpm(1, 7))
		d.fp[0] = "orig"
		e := newEnv(t, d)
		p := build(t, plan.PassphraseChange{}, d)
		d.fp[0] = "replaced"
		if res := e.ex.Run(context.Background(), p); res.Outcome != Failed || len(d.calls) != 0 {
			t.Fatalf("%v calls %d", res.Outcome, len(d.calls))
		}
	})
}

// The fake disk only lets --token-only verify a TPM2 token enrolled in this run.
func TestFakeDiskTokenOnlyRequiresNewToken(t *testing.T) {
	d := newDisk(t, pw(0), tpm(1, 7))
	verify := func(tok int) int {
		res, _ := d.Run(context.Background(), runner.Cmd{Path: runner.Cryptsetup, Stdin: runner.StdinTTY,
			Args: []string{"open", "--test-passphrase", "--tries=1", "--token-only", "--token-id", strconv.Itoa(tok), testDev}})
		return res.ExitCode
	}
	if verify(0) == 0 {
		t.Fatal("pre-existing token accepted")
	}
	_, _ = d.Run(context.Background(), runner.Cmd{Path: runner.SystemdCryptenroll, Args: []string{"--tpm2-device=auto", "--tpm2-pcrs=7", testDev}})
	if verify(1) != 0 {
		t.Fatal("token enrolled in this run rejected")
	}
}

// TestRunDataDisk covers the data-disk plan's failure paths explicitly: a
// failed luksAddKey changes nothing; a failed key-file verification rolls
// the new slot back; an interruption keeps an intent record whose revert
// names both the slot and the key file, and whose finish adds the crypttab
// line.
func TestRunDataDisk(t *testing.T) {
	setupDD := func(t *testing.T) (*env, *plan.Plan) {
		d := newDisk(t, pw(0), tpm(1, 7))
		return newEnv(t, d), build(t, ddReq(), d)
	}
	t.Run("add fails", func(t *testing.T) {
		e, p := setupDD(t)
		e.disk.fail[0] = true
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Failed || len(e.disk.calls) != 1 || e.j.cur != nil {
			t.Fatalf("outcome %v calls %d journal %+v", res.Outcome, len(e.disk.calls), e.j.cur)
		}
		requireUnchanged(t, p, e.disk)
	})
	t.Run("verify fails", func(t *testing.T) {
		e, p := setupDD(t)
		e.disk.verifyFails = 1
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Failed || e.j.cur != nil {
			t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
		}
		if got, want := e.disk.argv(2), runner.Cryptsetup+" luksKillSlot -q "+testDev+" 2"; got != want {
			t.Fatalf("rollback %q, want %q", got, want)
		}
		requireUnchanged(t, p, e.disk)
	})
	t.Run("interrupted", func(t *testing.T) {
		e, p := setupDD(t)
		e.disk.verifyFails = 1
		e.disk.fail[2] = true // the rollback fails too
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Interrupted {
			t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
		}
		in := e.j.cur
		if in == nil || in.Op != "datadisk-auto-unlock" {
			t.Fatalf("intent %+v", in)
		}
		for _, want := range []string{runner.Cryptsetup + " luksKillSlot -q " + testDev + " 2", "rm -f -- " + ddKeyfile} {
			if !strings.Contains(in.RevertCmd, want) {
				t.Errorf("revert %q lacks %q", in.RevertCmd, want)
			}
		}
		for _, want := range []string{"--key-file " + ddKeyfile, "printf '%s\\n' '# atomicrypt 2026-12-13: key in " + ddKeyfile + "' 'data UUID=" + testUUID + " none nofail,headless=true' >> /etc/crypttab"} {
			if !strings.Contains(in.FinishCmd, want) {
				t.Errorf("finish %q lacks %q", in.FinishCmd, want)
			}
		}
		if got := kinds(e.disk.volume()); got[2] != luks.KindPassword {
			t.Errorf("state %v: the slot must be kept after a failed rollback", got)
		}
	})
	t.Run("intent before add names the key file", func(t *testing.T) {
		e, p := setupDD(t)
		e.disk.applyFail[0] = true
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Interrupted || e.j.writes[0].StepID != "add-keyfile" {
			t.Fatalf("outcome %v writes %+v", res.Outcome, e.j.writes)
		}
		if r := e.j.writes[0].RevertCmd; !strings.HasPrefix(r, "if step add-keyfile completed: ") || !strings.HasSuffix(r, "; in any case: rm -f -- "+ddKeyfile) {
			t.Errorf("revert %q", r)
		}
	})
}
