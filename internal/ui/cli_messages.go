package ui

import (
	"fmt"
	"strings"
)

// Messages for the CLI start-up checks and flow. They are functions or
// constants here so cmd/atomicrypt contains no user-facing prose.

// Refusals of the start-up checks.
const (
	MsgNotRoot          = "atomicrypt must run as root (it reads LUKS headers and changes key slots). Run it with sudo."
	MsgLockHeld         = "another atomicrypt is running (it holds %s)"
	MsgIntentPresent    = "an unfinished operation is recorded (%s, step %s on %s)"
	MsgIntentHint       = "run `atomicrypt resume` to review it before starting anything new"
	MsgNotBlockDevice   = "%s is not a block device"
	MsgNoLUKS2Device    = "no LUKS2 device found; pass --device DEV"
	MsgSeveralDevices   = "several LUKS2 devices found; choose one with --device DEV:"
	MsgInvalidDevice    = "invalid device %q"
	MsgBadPCRs          = "invalid --pcrs %q: use PCR numbers joined by +, for example 0+7+14"
	MsgBadPinMode       = "invalid --pin-mode %q: use yes or direct"
	MsgBadGenerate      = "invalid --generate value %q: use words or letters"
	MsgBadSlot          = "invalid --slot %d: slots are numbered 0 to 31"
	MsgAuditFail        = "cannot open the audit log %s: %v"
	MsgLockFail         = "cannot take the lock %s: %v"
	MsgHardenFail       = "cannot harden the process: %v"
	MsgNoTTYForPrompt   = "this operation needs a terminal for passphrase prompts"
	MsgResumeDeviceFail = "the device in the intent record could not be read"
)

// Messages of datadisk auto-unlock (design §5.5).
const (
	MsgDeviceConflict   = "DEVICE %s and --device %s differ; give the disk only once"
	MsgNoDataDisk       = "no LUKS2 data disk found (the system disk is never offered); pass DEVICE"
	MsgSeveralDataDisks = "several LUKS2 data disks found; choose one by passing DEVICE:"
	MsgDiskUnknown      = "%s is not among the LUKS devices that lsblk reports, so atomicrypt cannot tell whether it is the system disk"
	MsgNotLUKS          = "%s is not a LUKS volume"
	MsgUUIDMismatch     = "the header of %s has UUID %s, but lsblk reported %s"
	MsgCrypttabRead     = "cannot read %s: %v"
	MsgKeyfileWrite     = "cannot write the key file %s: %v"
	MsgRelabelFail      = "restorecon %s failed (%v); the SELinux label may be wrong, run: restorecon %s"
	MsgWrittenWarn      = "%s was updated, but a follow-up step failed (%v); check its SELinux label: restorecon -v %s"
)

// Messages of datadisk create (design §5.6).
const (
	MsgNothingChanged = "Nothing was changed."
)

// MsgContainer explains why containers are refused and how to run on the host.
func MsgContainer(args []string) string {
	return "atomicrypt must run on the host, not inside a container (toolbox, distrobox, podman). " +
		"Run it through the host instead: host-spawn sudo atomicrypt " + strings.Join(args, " ")
}

// MsgWritable warns about a binary or directory a non-root user can modify.
func MsgWritable(path, reason string) string {
	return fmt.Sprintf("%s %s; a non-root user could replace atomicrypt and gain root", path, reason)
}

// Reasons used with MsgWritable.
const (
	ReasonOwnedByUID   = "is owned by uid %d"
	ReasonGroupOrOther = "is writable by group or others (mode %04o)"
	MsgVersionFmt      = "atomicrypt %s"
)

// MsgDeviceLine formats one candidate device as an indented line of an
// error message. The data-disk picker also uses it, trimmed, as an option.
func MsgDeviceLine(path, uuid, mapper string, root bool) string {
	var extra []string
	if uuid != "" {
		extra = append(extra, "UUID "+uuid)
	}
	if mapper != "" {
		extra = append(extra, "open as "+mapper)
	}
	if root {
		extra = append(extra, "root volume")
	}
	if len(extra) == 0 {
		return "  " + path
	}
	return "  " + path + " (" + strings.Join(extra, ", ") + ")"
}
