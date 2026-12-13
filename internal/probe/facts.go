// Package probe gathers read-only facts about the running system. Nothing in
// this package may modify the system; every external command it runs must be
// side-effect free.
package probe

import (
	"context"
	"errors"
	"os"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
)

// Tristate is a fact that may be unknown.
type Tristate int

const (
	Unknown Tristate = iota
	Yes
	No
)

// Lockout is the TPM dictionary-attack state (TPM2_PT_LOCKOUT_COUNTER and
// TPM2_PT_MAX_AUTH_FAIL), read via tpm2_getcap when available.
type Lockout struct {
	Counter     int
	MaxAuthFail int
	InLockout   bool
}

// Remaining returns how many failed authorisations are left before lockout.
func (l Lockout) Remaining() int { return l.MaxAuthFail - l.Counter }

// Deployment is one bootable OS deployment (ostree) or, on non-ostree
// systems, the single installed initramfs.
type Deployment struct {
	ID       string // ostree checksum or kernel version
	Booted   bool
	Staged   bool
	Rollback bool
	Pinned   bool

	SystemdVersion int      // systemd in that deployment's initramfs; 0 = unknown
	TPM2Support    Tristate // tpm2 token plugin + tss2 libs present in initramfs
	Keymap         string   // KEYMAP= in that initramfs' etc/vconsole.conf ("" = none or unknown, see KeymapKnown)
	// KeymapKnown: the initramfs was inspected, so Keymap is authoritative.
	// Keymap "" with KeymapKnown means the initramfs has no vconsole.conf or
	// no KEYMAP= in it: the console uses the kernel's default map ("us").
	// A non-empty Keymap is known even if KeymapKnown is false.
	KeymapKnown bool
}

// LUKSDevice is a block device carrying a LUKS header.
type LUKSDevice struct {
	Path    string // e.g. /dev/nvme0n1p3
	UUID    string
	Version int // 1 or 2
	Active  bool
	Mapper  string // mapper name when active
	IsRoot  bool   // listed in kernel cmdline rd.luks.uuid / rd.luks.name
}

// Facts is everything the planner needs to know besides the LUKS header.
type Facts struct {
	InContainer bool
	IsRoot      bool // effective UID 0

	SystemdVersion    int
	CryptsetupVersion string

	TPMPresent Tristate
	SecureBoot Tristate
	Lockout    *Lockout // nil when unknown

	MemTotalBytes uint64 // MemTotal of /proc/meminfo; 0 = unknown

	Platform string // "fedora-atomic", "fedora", "generic"
	UBlue    bool   // Universal Blue image (Aurora, Bluefin, Bazzite)

	DesktopKeymap  string // X11/Wayland layout(s) as reported by localectl, e.g. "de" or "us,de" ("" = unknown)
	DesktopVariant string // X11 variant(s) as reported by localectl, e.g. "nodeadkeys" ("" = none or unknown)
	BootKeymap     string // vconsole keymap from BootKeymapSource ("" = unknown)
	// BootKeymapSource says where BootKeymap came from. Only
	// KeymapFromCmdline applies to every initramfs; KeymapFromVconsole is the
	// running system's /etc/vconsole.conf, which an initramfs may not contain
	// (see Deployment.Keymap).
	BootKeymapSource string

	Deployments []Deployment
	Devices     []LUKSDevice
}

// Values of Facts.BootKeymapSource.
const (
	KeymapFromCmdline  = "cmdline"       // rd.vconsole.keymap= / vconsole.keymap= on /proc/cmdline
	KeymapFromVconsole = "vconsole.conf" // /etc/vconsole.conf of the running system
)

// ErrNotImplemented marks contract stubs that are still being implemented.
var ErrNotImplemented = errors.New("not implemented")

// Gather collects Facts using r for every external command and the real root
// file system for file reads. Missing optional tools degrade facts to
// Unknown; they are not errors. Only context cancellation fails Gather.
func Gather(ctx context.Context, r runner.Runner) (Facts, error) {
	return GatherWith(ctx, r, os.DirFS("/"))
}
