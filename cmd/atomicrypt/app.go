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
			return a.startup(cmd)
		},
	}
	f := root.PersistentFlags()
	f.StringVar(&a.device, "device", "", "LUKS2 block device (default: the only LUKS2 device)")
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
			req := plan.PassphraseChange{Generate: cmd.Flags().Changed("generate"), KeymapConfirmed: keymap}
			if req.Generate {
				if generate != ui.StyleWords && generate != ui.StyleLetters {
					return refused(fmt.Sprintf(ui.MsgBadGenerate, generate))
				}
				a.genStyle = generate
			}
			if cmd.Flags().Changed("slot") {
				if slot < 0 || slot > 31 {
					return refused(fmt.Sprintf(ui.MsgBadSlot, slot))
				}
				s := luks.SlotID(slot)
				req.Slot = &s
			}
			return a.mutate(cmd.Context(), req)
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
			return a.mutate(cmd.Context(), plan.RecoveryAdd{Replace: replace})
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
			req := plan.TPMEnroll{PinMode: pinMode, Expert: expert}
			if pcrs != "" {
				p, err := parsePCRs(pcrs)
				if err != nil {
					return err
				}
				req.PCRs = p
			}
			if pinMode != "" && pinMode != "yes" && pinMode != "direct" {
				return refused(fmt.Sprintf(ui.MsgBadPinMode, pinMode))
			}
			return a.mutate(cmd.Context(), req)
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
			return a.mutate(cmd.Context(), plan.TPMEnroll{ChangePIN: true})
		},
	}
	tpm.AddCommand(enroll, change)
	return tpm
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
