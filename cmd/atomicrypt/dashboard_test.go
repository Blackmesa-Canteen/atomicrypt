package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/ui"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/ui/tui"
)

func devNull(t *testing.T) *os.File {
	t.Helper()
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// Without a terminal, `atomicrypt` with no subcommand prints the help and
// exits 0, skipping the environment checks (so no root needed).
func TestNoSubcommandWithoutTTYPrintsHelp(t *testing.T) {
	for _, args := range [][]string{nil, {"--accessible"}} {
		var out, errb bytes.Buffer
		code := runCLI(context.Background(), args, devNull(t), &out, &errb)
		if code != 0 || !strings.Contains(out.String(), "Available Commands:") || !strings.Contains(out.String(), "passphrase") {
			t.Errorf("%v: exit %d\nstdout:\n%s\nstderr:\n%s", args, code, out.String(), errb.String())
		}
	}
}

// capturingApp is an app whose mutations only record the request.
func capturingApp(t *testing.T, got *[]plan.Request) *app {
	t.Helper()
	h := hooks{allowNonRoot: true, allowContainer: true, skipBinary: true, stateDir: t.TempDir()}
	var out bytes.Buffer
	a := &app{h: h, paths: h.paths(), in: devNull(t), stdout: &out, stderr: &out}
	a.mutateFn = func(_ context.Context, req plan.Request) error {
		*got = append(*got, req)
		return nil
	}
	return a
}

// Each dashboard action builds exactly the request of its subcommand with
// default flags, on the selected device, with the same secret style.
func TestDashboardActionsMatchSubcommands(t *testing.T) {
	cases := []struct {
		act  tui.Action
		args []string
	}{
		{tui.ActPassphrase, []string{"passphrase", "change"}},
		{tui.ActPassphraseGenerate, []string{"passphrase", "change", "--generate"}},
		{tui.ActRecoveryAdd, []string{"recovery", "add"}},
		{tui.ActTPMEnroll, []string{"tpm", "enroll"}},
		{tui.ActTPMChangePIN, []string{"tpm", "change-pin"}},
	}
	const dev = "/dev/test-disk"
	for _, c := range cases {
		t.Run(strings.Join(c.args, " "), func(t *testing.T) {
			var cli, dash []plan.Request
			ca := capturingApp(t, &cli)
			root := ca.rootCommand()
			root.SetArgs(append([]string{"--device", dev}, c.args...))
			if err := root.ExecuteContext(context.Background()); err != nil {
				t.Fatal(err)
			}
			da := capturingApp(t, &dash)
			da.device = dev
			if err := da.runAction(context.Background(), c.act); err != nil {
				t.Fatal(err)
			}
			if len(cli) != 1 || len(dash) != 1 {
				t.Fatalf("requests: cli %v, dashboard %v", cli, dash)
			}
			if !reflect.DeepEqual(cli[0], dash[0]) {
				t.Errorf("dashboard request %#v, CLI request %#v", dash[0], cli[0])
			}
			if ca.genStyle != da.genStyle || ca.device != da.device {
				t.Errorf("style %q/%q device %q/%q", da.genStyle, ca.genStyle, da.device, ca.device)
			}
		})
	}
	if want := (plan.PassphraseChange{Generate: true}); !reflect.DeepEqual(firstRequest(t, tui.ActPassphraseGenerate), want) {
		t.Errorf("--generate request is not %#v", want)
	}
}

func firstRequest(t *testing.T, act tui.Action) plan.Request {
	t.Helper()
	var got []plan.Request
	a := capturingApp(t, &got)
	if err := a.runAction(context.Background(), act); err != nil || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	return got[0]
}

// The resume action is the read-only `resume` (no --clear).
func TestDashboardResumeIsReadOnly(t *testing.T) {
	var got []plan.Request
	a := capturingApp(t, &got)
	var out bytes.Buffer
	a.ui = ui.New(a.in, &out, false)
	if err := a.runAction(context.Background(), tui.ActResume); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "No intent record exists") || len(got) != 0 {
		t.Fatalf("output %q, requests %v", out.String(), got)
	}
	if _, err := os.Stat(filepath.Join(a.h.stateDir, "atomicrypt.lock")); err == nil {
		t.Error("read-only resume took the run lock")
	}
}

func TestDashboardActionCommand(t *testing.T) {
	a := &app{device: "/dev/x"}
	if got := a.actionCommand(tui.ActPassphraseGenerate); got != "atomicrypt passphrase change --generate --device /dev/x" {
		t.Errorf("got %q", got)
	}
	a.dryRun, a.yes = true, true
	if got := a.actionCommand(tui.ActAutoUnlock); got != "atomicrypt datadisk auto-unlock --device /dev/x --dry-run --yes" {
		t.Errorf("got %q", got)
	}
	if got := a.actionCommand(tui.ActResume); got != "atomicrypt resume" {
		t.Errorf("got %q", got)
	}
}

// The screen is cleared and the equivalent command printed before the action
// reads the disks, which can take seconds without output.
func TestDashboardActionStartsOnClearedScreen(t *testing.T) {
	var got []plan.Request
	a := capturingApp(t, &got)
	var out bytes.Buffer
	a.ui = ui.New(a.in, &out, true)
	var before string
	a.mutateFn = func(context.Context, plan.Request) error {
		before = out.String()
		return nil
	}
	if err := a.startAction(context.Background(), tui.Result{Outcome: tui.RunAction, Action: tui.ActTPMEnroll, Device: "/dev/sys"}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(before, "\x1b[2J\x1b[H") || !strings.Contains(before, "Running: atomicrypt tpm enroll --device /dev/sys") {
		t.Errorf("output before the action ran: %q", before)
	}
}
