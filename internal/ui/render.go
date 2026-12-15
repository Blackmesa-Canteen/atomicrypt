package ui

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/execute"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/status"
)

// slotCells returns the table cells for one slot: kind, token, PIN/format, PCRs.
func slotCells(s luks.Slot) (kind, token, pin, pcrs string) {
	kind, token, pin, pcrs = string(s.Kind), "-", "-", "-"
	if s.Shared {
		kind += " (shared)"
	}
	if s.FileBacked {
		kind += " (file-backed)"
	}
	if s.Token != nil {
		token = fmt.Sprintf("%s (id %d)", s.Token.Type, s.Token.ID)
		if t := s.Token.TPM2; t != nil {
			switch {
			case !t.PIN:
				pin = "no PIN"
			case t.PinFormat != luks.PinNone:
				pin = "PIN, " + string(t.PinFormat)
			default:
				pin = "PIN"
			}
			if len(t.PCRs) > 0 {
				parts := make([]string, len(t.PCRs))
				for i, p := range t.PCRs {
					parts[i] = strconv.Itoa(p)
				}
				pcrs = strings.Join(parts, "+")
			}
			if t.PCRLock {
				pcrs += " +pcrlock"
			}
			if t.SignedPolicy {
				pcrs += " +signed-policy"
			}
		}
	}
	return
}

func slotLabel(id luks.SlotID) string {
	if id >= plan.PlaceholderBase {
		return "NEW"
	}
	return strconv.Itoa(int(id))
}

func newTab(w io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(w, 0, 4, 2, ' ', 0) }

// slotTable prints v's slots; mark(slot) fills the last column (may be nil).
func slotTable(w io.Writer, v *luks.Volume, lastHeader string, mark func(luks.Slot) string) {
	tw := newTab(w)
	head := "  SLOT\tKIND\tTOKEN\tPIN/FORMAT\tPCRS"
	if mark != nil {
		head += "\t" + lastHeader
	}
	fmt.Fprintln(tw, head)
	if len(v.Slots) == 0 {
		fmt.Fprintln(tw, "  (none)")
	}
	for _, s := range v.Slots {
		k, t, p, c := slotCells(s)
		row := fmt.Sprintf("  %s\t%s\t%s\t%s\t%s", slotLabel(s.ID), k, t, p, c)
		if mark != nil {
			row += "\t" + mark(s)
		}
		fmt.Fprintln(tw, row)
	}
	_ = tw.Flush()
}

// cmdString renders a command for humans; placeholders become <...>.
func cmdString(c runner.Cmd) string {
	parts := []string{c.Path}
	repl := strings.NewReplacer(
		"{"+plan.PHNewSlot+":", "<slot added by step ",
		"{"+plan.PHNewToken+":", "<token added by step ",
		"}", ">")
	for _, a := range c.Args {
		a = repl.Replace(a)
		if a == "" || strings.ContainsAny(a, " \t'\"\\$`;&|*?[]#~") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		parts = append(parts, a)
	}
	return strings.Join(parts, " ")
}

// RenderPlan prints the plan: before/after tables, numbered steps with the
// exact command lines, what is and is not proven, warnings, and the point of
// no return.
func (u *UI) RenderPlan(p *plan.Plan) {
	w := u.Out
	fmt.Fprintf(w, "\n%s\n", u.bold(fmt.Sprintf(msgPlanTitleFmt, p.Op, p.Device)))
	if p.UUID != "" {
		fmt.Fprintf(w, msgPlanUUIDFmt+"\n", p.UUID)
	}

	beforeIDs := map[luks.SlotID]bool{}
	for _, s := range p.Before.Slots {
		beforeIDs[s.ID] = true
	}
	afterIDs := map[luks.SlotID]bool{}
	for _, s := range p.After.Slots {
		afterIDs[s.ID] = true
	}
	if p.Create != nil {
		u.renderCreateTarget(p)
	}
	if p.BlankBefore {
		fmt.Fprintf(w, "\n%s\n", u.bold(msgPlanNoHeader))
	} else {
		fmt.Fprintf(w, "\n%s\n", u.bold(msgPlanBefore))
		slotTable(w, &p.Before, "AFTER", func(s luks.Slot) string {
			if afterIDs[s.ID] {
				return "kept"
			}
			return "REMOVED"
		})
	}
	fmt.Fprintf(w, "\n%s\n", u.bold(msgPlanAfter))
	slotTable(w, &p.After, "BEFORE", func(s luks.Slot) string {
		if beforeIDs[s.ID] {
			return "unchanged"
		}
		return "NEW"
	})
	for _, s := range p.After.Slots {
		if s.ID >= plan.PlaceholderBase {
			fmt.Fprintln(w, msgPlanAfterNote)
			break
		}
	}

	fmt.Fprintf(w, "\n%s\n", u.bold(msgPlanSteps))
	for i, st := range p.Steps {
		fmt.Fprintf(w, "  %d. %s\n", i+1, st.Description)
		if st.Cmd.Path != "" {
			fmt.Fprintf(w, "       $ %s\n", cmdString(st.Cmd))
		}
		if st.UsesSecret {
			fmt.Fprintf(w, "       %s\n", msgPlanSecretFd)
		}
		if st.Prompt != "" {
			fmt.Fprintf(w, "       "+msgPlanPromptF+"\n", st.Prompt)
		}
		if st.Attempts > 1 {
			fmt.Fprintf(w, "       "+msgPlanRetriesFmt+"\n", st.Attempts)
		}
		if st.Rollback != nil {
			fmt.Fprintf(w, "       "+msgPlanRollbackF+"\n", st.Rollback.Description)
		}
		if st.PointOfNoReturn {
			pnr := msgPlanPNR
			if st.Action == plan.ActFormat {
				pnr = msgPlanPNRFormat
			}
			fmt.Fprintf(w, "       %s\n", u.bold("*** "+pnr+" ***"))
		}
	}
	if dd := p.DataDisk; dd != nil {
		u.renderDataDiskFiles(dd)
	}
	list := func(title string, items []string) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(w, "\n%s\n", u.bold(title))
		for _, it := range items {
			fmt.Fprintf(w, "  - %s\n", it)
		}
	}
	list(msgPlanProves, p.Proves)
	list(msgPlanNotProves, p.NotProv)
	list(msgPlanWarns, p.Warns)
	if c := p.Create; c != nil {
		what := msgWhatSize
		if c.BySerial {
			what = msgWhatSerial
		}
		fmt.Fprintf(w, "\n"+msgCreateConfirmBy+"\n", what, p.Device)
	}
	fmt.Fprintln(w)
}

// RenderVolume prints a labelled slot table.
func (u *UI) RenderVolume(title string, v *luks.Volume) {
	fmt.Fprintf(u.Out, "%s\n", u.bold(title))
	slotTable(u.Out, v, "", nil)
}

// RenderIntent prints the intent record and, when known, the current slots.
func (u *UI) RenderIntent(in *execute.Intent, cur *luks.Volume, curErr error) {
	w := u.Out
	fmt.Fprintf(w, "%s\n", u.bold(msgResumeTitle))
	fmt.Fprintf(w, "  operation:  %s\n  device:     %s\n  uuid:       %s\n  step:       %d (%s)\n  started:    %s\n",
		in.Op, in.Device, in.UUID, in.StepIndex, in.StepID, in.StartedAt)
	fmt.Fprintf(w, "\n%s\n", msgResumeHowTo)
	fmt.Fprintf(w, "  finish: %s\n  revert: %s\n", in.FinishCmd, in.RevertCmd)
	fmt.Fprintln(w)
	switch {
	case cur != nil:
		u.RenderVolume(msgResumeSlots, cur)
	case curErr != nil:
		fmt.Fprintf(w, "Could not read the current key slots: %v\n", curErr)
	}
}

func triState(t probe.Tristate) string {
	switch t {
	case probe.Yes:
		return "yes"
	case probe.No:
		return "no"
	}
	return "unknown"
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// RenderStatus prints the status report as text.
func (u *UI) RenderStatus(r status.Report) {
	u.statusSystem(r.Facts)
	fmt.Fprintf(u.Out, "\n%s\n", u.bold(msgStatusVolumes))
	if len(r.Volumes) == 0 {
		fmt.Fprintf(u.Out, "  %s\n", msgStatusNoVols)
	}
	for _, sv := range r.Volumes {
		fmt.Fprintln(u.Out)
		u.statusVolume(sv)
	}
	u.statusDeployments(r.Facts)
	u.statusFindings(r.Findings)
}

// RenderVolumeStatus prints the part of the status report that concerns
// volume i (the dashboard's detail pane): its slot table, the findings for
// it and the system-wide ones (an intent-record finding is always shown,
// whatever its device), then the system facts and deployments. The sections
// are the same as in RenderStatus.
func (u *UI) RenderVolumeStatus(r status.Report, i int) {
	sv := r.Volumes[i]
	u.statusVolume(sv)
	var fs []status.Finding
	for _, fd := range r.Findings {
		if fd.Device == "" || fd.Device == sv.Device || fd.Code == status.IntentPresent {
			fs = append(fs, fd)
		}
	}
	u.statusFindings(fs)
	fmt.Fprintln(u.Out)
	u.statusSystem(r.Facts)
	u.statusDeployments(r.Facts)
}

func (u *UI) statusSystem(f probe.Facts) {
	w := u.Out
	fmt.Fprintf(w, "%s\n", u.bold(msgStatusSystem))
	fmt.Fprintf(w, "  platform:        %s\n", orUnknown(f.Platform))
	fmt.Fprintf(w, "  systemd:         %s\n", versionOrUnknown(f.SystemdVersion))
	fmt.Fprintf(w, "  cryptsetup:      %s\n", orUnknown(f.CryptsetupVersion))
	fmt.Fprintf(w, "  TPM2 present:    %s\n", triState(f.TPMPresent))
	fmt.Fprintf(w, "  Secure Boot:     %s\n", triState(f.SecureBoot))
	if f.Lockout != nil {
		fmt.Fprintf(w, "  TPM lockout:     %d of %d failed attempts used\n", f.Lockout.Counter, f.Lockout.MaxAuthFail)
	} else {
		fmt.Fprintf(w, "  TPM lockout:     unknown\n")
	}
	fmt.Fprintf(w, "  desktop keymap:  %s\n", orUnknown(f.DesktopKeymap))
	fmt.Fprintf(w, "  boot keymap:     %s\n", orUnknown(f.BootKeymap))
}

func (u *UI) statusVolume(sv status.Volume) {
	w := u.Out
	root := ""
	if sv.Root {
		root = " [root volume]"
	}
	if sv.Vol == nil {
		fmt.Fprintf(w, "%s%s\n  could not read the header: %s\n", sv.Device, root, sv.Err)
		return
	}
	fmt.Fprintf(w, "%s%s  UUID %s\n", sv.Device, root, sv.Vol.UUID)
	slotTable(w, sv.Vol, "", nil)
}

func (u *UI) statusDeployments(f probe.Facts) {
	if len(f.Deployments) == 0 {
		return
	}
	w := u.Out
	fmt.Fprintf(w, "\n%s\n", u.bold(msgStatusDeploys))
	tw := newTab(w)
	fmt.Fprintln(tw, "  DEPLOYMENT\tSYSTEMD\tTPM2 IN INITRAMFS\tKEYMAP")
	for _, d := range f.Deployments {
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", status.DeploymentLabel(d),
			versionOrUnknown(d.SystemdVersion), triState(d.TPM2Support), orUnknown(d.Keymap))
	}
	_ = tw.Flush()
}

func (u *UI) statusFindings(fs []status.Finding) {
	w := u.Out
	fmt.Fprintf(w, "\n%s\n", u.bold(msgStatusFindings))
	if len(fs) == 0 {
		fmt.Fprintf(w, "  %s\n", msgStatusNoFind)
	}
	for i, fd := range fs {
		msg, cmd := Describe(fd)
		fmt.Fprintf(w, "  %d. [%s] %s\n", i+1, strings.ToUpper(string(fd.Severity)), msg)
		if fd.Device != "" {
			fmt.Fprintf(w, "     device: %s\n", fd.Device)
		}
		if cmd != "" {
			fmt.Fprintf(w, "     suggested: %s\n", cmd)
		}
	}
}

func versionOrUnknown(n int) string {
	if n == 0 {
		return "unknown"
	}
	return strconv.Itoa(n)
}

// Describe returns the user-facing message of a finding and a suggested
// command (empty when there is none).
func Describe(f status.Finding) (msg, cmd string) {
	dev := ""
	if f.Device != "" {
		dev = " --device " + f.Device
	}
	p := func(i int) string {
		if i < len(f.Params) {
			return f.Params[i]
		}
		return "?"
	}
	rest := ""
	if len(f.Params) > 1 {
		rest = strings.Join(f.Params[1:], ", ")
	}
	switch f.Code {
	case status.NoRecovery:
		return "There is no recovery key. If you forget the passphrase, the data is lost.",
			"atomicrypt recovery add" + dev
	case status.NoHuman:
		return "No passphrase or recovery key can unlock this volume by typing.", ""
	case status.SingleHuman:
		return "Only one method can be typed at the boot prompt.", "atomicrypt recovery add" + dev
	case status.TPM2NoPIN:
		return fmt.Sprintf("TPM2 token %s has no PIN: anyone who boots this machine unlocks it.", p(0)),
			"atomicrypt tpm enroll" + dev
	case status.PCR7NoSecureBoot:
		return fmt.Sprintf("TPM2 token %s is bound to PCR 7 but Secure Boot is off, so PCR 7 protects little.", p(0)),
			"atomicrypt tpm enroll" + dev
	case status.PCROutside:
		return fmt.Sprintf("TPM2 token %s uses PCRs that change between deployments or boots: %s (stable set: %s).",
			p(0), rest, intsString(plan.PCRAllowlist)), "atomicrypt tpm enroll" + dev
	case status.KeymapDiffers:
		return fmt.Sprintf("The desktop keyboard layout (%s) differs from the keymap of %s (%s); a passphrase typed here may not work at the boot prompt.", p(0), p(2), p(1)),
			"localectl set-keymap " + p(0)
	case status.DeploymentNoTPM2:
		return fmt.Sprintf("Deployment %s has no TPM2 support in its initramfs, but the root volume has a TPM2 slot; booting it falls back to the passphrase.", p(0)), ""
	case status.Argon2idOldSD:
		return fmt.Sprintf("TPM2 token %s uses an Argon2id PIN (systemd %d or newer) but these deployments have older systemd: %s.",
			p(0), status.Argon2idMinSystemd, rest), "atomicrypt tpm enroll --pin-mode direct" + dev
	case status.LockoutCounter:
		return fmt.Sprintf("The TPM lockout counter is %s of %s; PIN attempts are limited until it resets.", p(0), p(1)), ""
	case status.IntentPresent:
		return fmt.Sprintf("An unfinished %s operation is recorded (step %s).", p(0), p(1)), "atomicrypt resume"
	case status.UnsupportedToken:
		return fmt.Sprintf("TPM2 token %s uses a pcrlock or signed policy, which atomicrypt does not support; it will not modify it.", p(0)), ""
	}
	return f.Code, ""
}

func intsString(v []int) string {
	parts := make([]string, len(v))
	for i, n := range slices.Clone(v) {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ", ")
}

// RenderRefusal prints a refusal with its hint.
func (u *UI) RenderRefusal(r *plan.Refusal) {
	fmt.Fprintf(u.Out, "%s\n", u.bold(fmt.Sprintf(msgRefusedFmt, r.Invariant, r.Reason)))
	if r.Hint != "" {
		fmt.Fprintf(u.Out, msgHintFmt+"\n", r.Hint)
	}
}

// Outcome prints the closing message of a run.
func (u *UI) Outcome(o execute.Outcome, err error, final *luks.Volume) {
	switch o {
	case execute.Done:
		u.println(msgDone)
		if final != nil {
			u.RenderVolume(msgFinalSlots, final)
		}
	case execute.Failed:
		u.println(u.bold(msgFailed))
	case execute.Aborted:
		u.println(u.bold(msgAborted))
	case execute.Interrupted:
		u.println(u.bold(msgInterrupted))
		u.println(msgResumeHint)
	}
	if err != nil {
		u.println("Reason: " + err.Error())
	}
}

// DryRun prints the dry-run notice.
func (u *UI) DryRun() { u.println(msgDryRun) }

// Aborted prints the abort notice.
func (u *UI) Aborted() { u.println(msgAborted) }

// NoIntent tells `resume` that there is no intent record.
func (u *UI) NoIntent() { u.println(msgResumeNone) }

// IntentCleared confirms that `resume --clear` removed the intent record.
func (u *UI) IntentCleared() { u.println(msgResumeCleared) }

// IntentKept tells `resume --clear` that the intent record was kept.
func (u *UI) IntentKept() { u.println(msgResumeKeep) }
