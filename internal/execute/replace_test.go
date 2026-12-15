package execute

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
)

// systemd-cryptenroll, enrolling TPM2 with a PIN, replaces an old TPM2+PIN
// slot with the same PCR policy by itself (VM finding, systemd 262): the
// enroll step may remove one slot of Expect.MayRemove, the explicit wipe
// then leaves it out, and a later failure cannot roll the enroll back.
func TestRunSystemdReplaces(t *testing.T) {
	changePIN := plan.TPMEnroll{ChangePIN: true}
	run := func(t *testing.T, drift bool, specs ...sspec) (*env, *plan.Plan, Result) {
		t.Helper()
		d := newDisk(t, specs...)
		d.pcrDrift = drift
		e := newEnv(t, d)
		p := build(t, changePIN, d)
		return e, p, e.ex.Run(context.Background(), p)
	}
	done := func(t *testing.T, e *env, p *plan.Plan, res Result, want map[luks.SlotID]luks.SlotKind) {
		t.Helper()
		if res.Outcome != Done || res.Err != nil {
			t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
		}
		if got := kinds(e.disk.volume()); !equalKinds(got, want) {
			t.Fatalf("final %v, want %v", got, want)
		}
		sameShape(t, p.After, e.disk.volume())
		if e.j.cur != nil {
			t.Error("journal not cleared")
		}
		checkAudit(t, e, p)
	}

	t.Run("old slot replaced by systemd, wipe skipped", func(t *testing.T) {
		e, p, res := run(t, false, pw(0), tpm(1, 7))
		done(t, e, p, res, map[luks.SlotID]luks.SlotKind{0: luks.KindPassword, 2: luks.KindTPM2})
		if len(e.disk.calls) != 2 || countCalls(e.disk, "--wipe-slot") != 0 {
			t.Fatalf("calls %d: %v", len(e.disk.calls), e.disk.calls)
		}
		if !strings.Contains(e.audit.String(), `step=wipe-old action=wipe-slots skipped="step enroll already removed slot(s) 1"`) {
			t.Errorf("audit %s", e.audit.String())
		}
		if len(e.j.writes) != 1 || e.j.writes[0].StepID != "enroll" {
			t.Errorf("intents %+v", e.j.writes)
		}
		if !slices.ContainsFunc(e.ui.infos, func(s string) bool { return strings.Contains(s, "replaced the old TPM2 slot 1") }) {
			t.Errorf("infos %q", e.ui.infos)
		}
		// Before enrolling, the record says when reverting is impossible
		// and that finishing must leave out what systemd removed.
		in := e.j.writes[0]
		if !strings.Contains(in.RevertCmd, "if step enroll completed and old slot(s) 1 all still exist (else not possible): ") ||
			!strings.Contains(in.FinishCmd, "(leaving out slots that step enroll already removed) ") {
			t.Errorf("intent %+v", in)
		}
	})

	t.Run("PCR drift: systemd keeps the old slot, wipe runs", func(t *testing.T) {
		e, p, res := run(t, true, pw(0), tpm(1, 7))
		done(t, e, p, res, map[luks.SlotID]luks.SlotKind{0: luks.KindPassword, 2: luks.KindTPM2})
		if len(e.disk.calls) != 3 || !strings.HasSuffix(e.disk.argv(2), " --wipe-slot=1 "+testDev) {
			t.Fatalf("calls %d", len(e.disk.calls))
		}
		if strings.Contains(e.audit.String(), "skipped=") || len(e.j.writes) != 2 {
			t.Errorf("audit %s intents %d", e.audit.String(), len(e.j.writes))
		}
	})

	t.Run("two old slots: one replaced by systemd, one wiped", func(t *testing.T) {
		e, p, res := run(t, false, pw(0), tpm(1, 7), tpm(3, 7))
		done(t, e, p, res, map[luks.SlotID]luks.SlotKind{0: luks.KindPassword, 2: luks.KindTPM2})
		if len(e.disk.calls) != 3 || !strings.HasSuffix(e.disk.argv(2), " --wipe-slot=3 "+testDev) {
			t.Fatalf("calls %d: %s", len(e.disk.calls), e.disk.argv(len(e.disk.calls)-1))
		}
		if in := e.j.writes[1]; in.StepID != "wipe-old" || in.Resolved["removed:enroll"] != "1" ||
			!strings.HasSuffix(in.FinishCmd, " --wipe-slot=3 "+testDev) || !strings.Contains(in.RevertCmd, "not possible") {
			t.Errorf("intent %+v", in)
		}
	})

	t.Run("the slot systemd replaces need not be the first old one", func(t *testing.T) {
		e, p, res := run(t, false, pw(0), tpmNoPIN(1, 7), tpm(3, 7))
		if got := p.Steps[0].Expect.MayRemove; !slices.Equal(got, []luks.SlotID{3}) {
			t.Fatalf("MayRemove %v", got)
		}
		done(t, e, p, res, map[luks.SlotID]luks.SlotKind{0: luks.KindPassword, 2: luks.KindTPM2})
		if !strings.HasSuffix(e.disk.argv(2), " --wipe-slot=1 "+testDev) {
			t.Fatal(e.disk.argv(2))
		}
	})

	t.Run("enroll fails: nothing wiped", func(t *testing.T) {
		d := newDisk(t, pw(0), tpm(1, 7))
		e := newEnv(t, d)
		p := build(t, changePIN, d)
		d.fail[0] = true
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Failed || len(d.calls) != 1 || e.j.cur != nil {
			t.Fatalf("outcome %v calls %d journal %+v", res.Outcome, len(d.calls), e.j.cur)
		}
		requireUnchanged(t, p, d)
	})

	t.Run("verify fails after systemd replaced the old slot", func(t *testing.T) {
		d := newDisk(t, pw(0), tpm(1, 7), tpm(3, 7))
		e := newEnv(t, d)
		p := build(t, changePIN, d)
		d.verifyFails = 99
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Interrupted {
			t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
		}
		// Enroll + 2 PIN attempts; the new slot is NOT rolled back: it is
		// now the only TPM2 slot besides the one never touched.
		if len(d.calls) != 3 || countCalls(d, "--wipe-slot") != 0 {
			t.Fatalf("calls %d", len(d.calls))
		}
		if got := kinds(d.volume()); !equalKinds(got, map[luks.SlotID]luks.SlotKind{0: luks.KindPassword, 2: luks.KindTPM2, 3: luks.KindTPM2}) {
			t.Fatalf("state %v", got)
		}
		in := e.j.cur
		if in == nil || e.j.clears != 0 || in.StepID != "verify" || in.Resolved["removed:enroll"] != "1" || in.Resolved["new-slot:enroll"] != "2" {
			t.Fatalf("intent %+v", in)
		}
		if !strings.HasPrefix(in.RevertCmd, "not possible: systemd-cryptenroll already replaced old slot(s) 1") ||
			!strings.Contains(in.FinishCmd, "--token-only") || !strings.HasSuffix(in.FinishCmd, " --wipe-slot=3 "+testDev) {
			t.Errorf("intent %+v", in)
		}
	})

	t.Run("verify fails with PCR drift: rolled back", func(t *testing.T) {
		d := newDisk(t, pw(0), tpm(1, 7))
		d.pcrDrift = true
		e := newEnv(t, d)
		p := build(t, changePIN, d)
		d.verifyFails = 99
		if res := e.ex.Run(context.Background(), p); res.Outcome != Failed || e.j.cur != nil {
			t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
		}
		requireUnchanged(t, p, d)
	})

	t.Run("enroll removes two old slots", func(t *testing.T) {
		d := newDisk(t, pw(0), tpm(1, 7), tpm(3, 7))
		e := newEnv(t, d)
		p := build(t, changePIN, d)
		d.after[0] = func(d *fakeDisk) { d.removeSlot(3) }
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Interrupted || !strings.Contains(res.Err.Error(), "at most one of [1 3]") || len(d.calls) != 1 || e.j.cur == nil {
			t.Fatalf("outcome %v: %v (calls %d)", res.Outcome, res.Err, len(d.calls))
		}
	})

	t.Run("enroll removes a slot it may not", func(t *testing.T) {
		// The new PCRs differ, so systemd cannot have matched the old
		// slot: its disappearance is someone else's doing, and this step
		// has no MayRemove to allow it.
		d := newDisk(t, pw(0), tpm(1, 7))
		e := newEnv(t, d)
		p := build(t, plan.TPMEnroll{PCRs: []int{0, 7}}, d)
		d.after[0] = func(d *fakeDisk) { d.removeSlot(1) }
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Interrupted || !strings.Contains(res.Err.Error(), "expected slots [] removed, got [1]") || len(d.calls) != 1 {
			t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
		}
	})

	t.Run("MayRemove naming a human slot is rejected", func(t *testing.T) {
		d := newDisk(t, pw(0), tpm(1, 7))
		e := newEnv(t, d)
		p := build(t, changePIN, d)
		p.Steps[0].Expect.MayRemove = []luks.SlotID{0}
		res := e.ex.Run(context.Background(), p)
		if res.Outcome != Failed || len(d.calls) != 0 || len(e.j.writes) != 0 || !strings.Contains(res.Err.Error(), "I4") {
			t.Fatalf("outcome %v: %v", res.Outcome, res.Err)
		}
	})
}

func equalKinds(a, b map[luks.SlotID]luks.SlotKind) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
