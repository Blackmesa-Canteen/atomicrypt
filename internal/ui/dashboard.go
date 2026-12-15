package ui

import (
	"fmt"
	"strings"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/status"
)

// Messages of the full-screen dashboard (design §6.1). The dashboard lives
// in internal/ui/tui; its strings live here with all the others.
const (
	MsgDashTitle      = "atomicrypt"
	MsgDashVolumes    = "LUKS volumes"
	MsgDashNoVolumes  = "No LUKS volumes found."
	MsgDashSystemDisk = "system disk"
	MsgDashDataDisk   = "data disk"
	MsgDashOpenAs     = "open as %s"
	MsgDashNotOpen    = "not open"
	MsgDashMore       = "... more below; full report: atomicrypt status"
	MsgDashMoreList   = "... (more below)"
	MsgDashKeys       = "up/down or j/k: select · enter: actions · r: re-read · ?: help · q: quit"
	MsgDashMenuKeys   = "up/down or j/k: select · enter: run · esc: back"
	MsgDashHelpKeys   = "esc or ?: back"
	MsgDashMenuTitle  = "Actions for %s"
	MsgDashMenuIntent = "An unfinished operation is recorded; only resume is offered until it is resolved."
	MsgDashHelpTitle  = "Help"
	MsgDashSelected   = "> "
	MsgDashReturn     = "Press Enter to return to the dashboard."
	MsgDashRunning    = "Running: %s"
	MsgDashReading    = "Reading the disks and their status..."
)

// MsgDashHelp is the text of the `?` help view.
var MsgDashHelp = []string{
	"up, k        select the previous volume or action",
	"down, j      select the next volume or action",
	"enter        open the action menu / run the selected action",
	"r            re-read the volumes and their status",
	"?            show or hide this help",
	"esc          close the menu or this help; on the main view: quit",
	"q, ctrl+c    quit",
	"",
	"The dashboard only reads. An action leaves the full-screen view and runs exactly like the command shown, with its plan and confirmation.",
}

// Dashboard action labels: the CLI command each action runs, and a short
// description.
const (
	MsgActPassphrase         = "passphrase change"
	MsgActPassphraseGenerate = "passphrase change --generate"
	MsgActRecoveryAdd        = "recovery add"
	MsgActTPMEnroll          = "tpm enroll"
	MsgActTPMChangePIN       = "tpm change-pin"
	MsgActAutoUnlock         = "datadisk auto-unlock"
	MsgActResume             = "resume"

	MsgActPassphraseDesc         = "type a new passphrase" //nolint:gosec // G101: menu label, not a credential
	MsgActPassphraseGenerateDesc = "generate a new passphrase (words)"
	MsgActRecoveryAddDesc        = "add a recovery key"
	MsgActTPMEnrollDesc          = "enroll TPM2 with a PIN"
	MsgActTPMChangePINDesc       = "change the TPM2 PIN"
	MsgActAutoUnlockDesc         = "unlock at boot with a key file"
	MsgActResumeDesc             = "show the unfinished operation"
)

// VolumeStatusText returns the plain-text status of volume i of r, as
// RenderVolumeStatus prints it without colour.
func VolumeStatusText(r status.Report, i int) string {
	var b strings.Builder
	(&UI{Out: &b}).RenderVolumeStatus(r, i)
	return b.String()
}

// BeginAction clears the screen and prints the command line a dashboard
// action runs, followed by MsgDashReading.
func (u *UI) BeginAction(cmdline string) {
	u.printf("%s%s\n%s\n", clearScreen, u.bold(fmt.Sprintf(MsgDashRunning, cmdline)), MsgDashReading)
}

// Reading prints MsgDashReading. In rich mode the returned function erases
// it again.
func (u *UI) Reading() (done func()) {
	if !u.Rich {
		u.println(MsgDashReading)
		return func() {}
	}
	u.printf("%s", MsgDashReading)
	return func() { u.printf("\r%s", eraseLine) }
}

// WaitEnter prints the return prompt and waits for a line on the input.
func (u *UI) WaitEnter() error {
	u.printf("\n%s", MsgDashReturn)
	_, err := readLine(u.In)
	return err
}
