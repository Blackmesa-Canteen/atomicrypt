package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/ui"
)

// app holds the global flags and the wiring shared by all commands.
type app struct {
	h     hooks
	paths paths

	device     string
	dryRun     bool
	yes        bool
	accessible bool

	args   []string
	in     *os.File
	stdout io.Writer
	stderr io.Writer

	genStyle string // generated-secret style: words or letters

	rn runner.Runner
	ui *ui.UI

	// mutateFn replaces mutate in tests that only check which request a
	// command builds. Nil in normal runs.
	mutateFn func(context.Context, plan.Request) error
}

// runCLI runs the CLI and returns the process exit code.
func runCLI(ctx context.Context, args []string, in *os.File, stdout, stderr io.Writer) int {
	h := loadHooks()
	a := &app{
		h: h, paths: h.paths(), args: args,
		in: in, stdout: stdout, stderr: stderr,
		rn: runner.Exec{},
	}
	root := a.rootCommand()
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)
	err := root.ExecuteContext(ctx)
	return exitCode(err, stderr)
}

func (a *app) rootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:           "atomicrypt",
		Short:         "Safely manage LUKS2 unlock methods",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Name() == "version" || cmd.Name() == "help" {
				return nil
			}
			if !cmd.HasParent() && !a.wantDashboard() {
				return nil // root RunE only prints the help: no checks needed
			}
			return a.startup(cmd)
		},
		// No subcommand: the dashboard on a terminal, else the help.
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !a.wantDashboard() {
				return cmd.Help()
			}
			return a.dashboard(cmd.Context())
		},
	}
	f := root.PersistentFlags()
	f.StringVar(&a.device, "device", "", "LUKS2 block device (default: the only LUKS2 device; for datadisk, the only one that is not the system disk)")
	f.BoolVar(&a.dryRun, "dry-run", false, "print the plan and exit without changing anything")
	f.BoolVar(&a.yes, "yes", false, "skip the plan confirmation (never skips secret prompts or safety checks)")
	f.BoolVar(&a.accessible, "accessible", false, "plain line mode for screen readers (also ACCESSIBLE=1)")

	root.AddCommand(a.statusCmd(), a.passphraseCmd(), a.recoveryCmd(), a.tpmCmd(), a.datadiskCmd(), a.resumeCmd(), a.versionCmd())
	return root
}

// startup runs for every command: environment checks and the UI choice.
func (a *app) startup(cmd *cobra.Command) error {
	if err := checkEnvironment(a.h, inContainer(), os.Geteuid(), a.args); err != nil {
		return err
	}
	a.ui = ui.New(a.in, a.stdout, ui.UseRich(a.accessible, a.in, os.Stdout))
	if !a.h.skipBinary {
		for _, w := range binaryWarnings() {
			fmt.Fprintln(a.stderr, "WARNING: "+w)
		}
	}
	return nil
}

func (a *app) versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			fmt.Fprintf(a.stdout, ui.MsgVersionFmt+"\n", version)
			return nil
		},
	}
}

func (a *app) passphraseCmd() *cobra.Command {
	pp := &cobra.Command{Use: "passphrase", Short: "Manage the disk passphrase"}
	var (
		generate string
		keymap   bool
		slot     int
	)
	change := &cobra.Command{
		Use:   "change",
		Short: "Replace a passphrase (add, verify by typing, then remove the old one)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			o := passphraseOpts{keymap: keymap}
			if cmd.Flags().Changed("generate") {
				o.generate = &generate
			}
			if cmd.Flags().Changed("slot") {
				o.slot = &slot
			}
			return a.passphraseChange(cmd.Context(), o)
		},
	}
	change.Flags().StringVar(&generate, "generate", "", "generate a passphrase instead of typing one: words (default) or letters")
	change.Flags().Lookup("generate").NoOptDefVal = ui.StyleWords
	change.Flags().IntVar(&slot, "slot", 0, "passphrase slot to replace (needed when there are several)")
	change.Flags().BoolVar(&keymap, "keymap-confirmed", false, "I tested typing the generated passphrase at the boot prompt")
	pp.AddCommand(change)
	return pp
}

func (a *app) recoveryCmd() *cobra.Command {
	rc := &cobra.Command{Use: "recovery", Short: "Manage the recovery key"}
	var replace bool
	add := &cobra.Command{
		Use:   "add",
		Short: "Enroll a recovery key and verify it by typing it back",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.recoveryAdd(cmd.Context(), replace)
		},
	}
	add.Flags().BoolVar(&replace, "replace", false, "remove the existing recovery key after the new one is verified")
	rc.AddCommand(add)
	return rc
}

func (a *app) tpmCmd() *cobra.Command {
	tpm := &cobra.Command{Use: "tpm", Short: "Manage TPM2+PIN unlock"}
	var (
		pcrs    string
		pinMode string
		expert  bool
	)
	enroll := &cobra.Command{
		Use:   "enroll",
		Short: "Enroll TPM2 with a PIN, replacing existing TPM2 slots",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.tpmEnroll(cmd.Context(), tpmOpts{pcrs: pcrs, pinMode: pinMode, expert: expert})
		},
	}
	enroll.Flags().StringVar(&pcrs, "pcrs", "", "PCRs to bind, e.g. 0+7+14 (default: existing or platform profile)")
	enroll.Flags().StringVar(&pinMode, "pin-mode", "", "PIN derivation: yes (Argon2id) or direct (default: automatic)")
	enroll.Flags().BoolVar(&expert, "expert", false, "allow PCRs outside the stable allowlist")

	change := &cobra.Command{
		Use:   "change-pin",
		Short: "Change the TPM2 PIN, keeping the existing PCRs",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.tpmChangePIN(cmd.Context())
		},
	}
	tpm.AddCommand(enroll, change)
	return tpm
}

// passphraseOpts are the flags of `passphrase change`; zero values mean
// the flag was not given.
type passphraseOpts struct {
	generate *string // words or letters; nil = type a passphrase
	slot     *int
	keymap   bool
}

// passphraseChange runs `passphrase change`.
func (a *app) passphraseChange(ctx context.Context, o passphraseOpts) error {
	req := plan.PassphraseChange{Generate: o.generate != nil, KeymapConfirmed: o.keymap}
	if g := o.generate; g != nil {
		if *g != ui.StyleWords && *g != ui.StyleLetters {
			return refused(fmt.Sprintf(ui.MsgBadGenerate, *g))
		}
		a.genStyle = *g
	}
	if o.slot != nil {
		if *o.slot < 0 || *o.slot > 31 {
			return refused(fmt.Sprintf(ui.MsgBadSlot, *o.slot))
		}
		s := luks.SlotID(*o.slot)
		req.Slot = &s
	}
	return a.runMutate(ctx, req)
}

// recoveryAdd runs `recovery add`.
func (a *app) recoveryAdd(ctx context.Context, replace bool) error {
	return a.runMutate(ctx, plan.RecoveryAdd{Replace: replace})
}

// tpmOpts are the flags of `tpm enroll`.
type tpmOpts struct {
	pcrs, pinMode string
	expert        bool
}

// tpmEnroll runs `tpm enroll`.
func (a *app) tpmEnroll(ctx context.Context, o tpmOpts) error {
	req := plan.TPMEnroll{PinMode: o.pinMode, Expert: o.expert}
	if o.pcrs != "" {
		p, err := parsePCRs(o.pcrs)
		if err != nil {
			return err
		}
		req.PCRs = p
	}
	if o.pinMode != "" && o.pinMode != "yes" && o.pinMode != "direct" {
		return refused(fmt.Sprintf(ui.MsgBadPinMode, o.pinMode))
	}
	return a.runMutate(ctx, req)
}

// tpmChangePIN runs `tpm change-pin`.
func (a *app) tpmChangePIN(ctx context.Context) error {
	return a.runMutate(ctx, plan.TPMEnroll{ChangePIN: true})
}

// runMutate hands req to mutate, or to the test seam mutateFn when set.
func (a *app) runMutate(ctx context.Context, req plan.Request) error {
	if a.mutateFn != nil {
		return a.mutateFn(ctx, req)
	}
	return a.mutate(ctx, req)
}

// parsePCRs parses "0+7+14" (commas also accepted).
func parsePCRs(s string) ([]int, error) {
	var out []int
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == '+' || r == ',' }) {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || n > 23 {
			return nil, refused(fmt.Sprintf(ui.MsgBadPCRs, s))
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, refused(fmt.Sprintf(ui.MsgBadPCRs, s))
	}
	return out, nil
}
