// Package runner executes external programs for atomicrypt.
//
// Security contract (design §3 I8, I11):
//   - programs are run by absolute path only;
//   - the environment is replaced by a minimal one (PATH=/usr/sbin:/usr/bin,
//     LC_ALL=C.UTF-8 so systemd prints UTF-8 such as the recovery-key QR
//     code, TERM passed through); SYSTEMD_* and CRYPTSETUP_* never leak;
//   - secrets are passed only through Cmd.Secret on file descriptor 3, never
//     argv or environment; the pipe write end is closed after writing so the
//     child sees EOF; no trailing newline is added;
//   - TTY mode connects the child directly to the controlling terminal so it
//     can prompt for passphrases/PINs; atomicrypt never reads those bytes.
package runner

import "context"

// StdinMode selects what the child's stdin/stdout/stderr are connected to.
type StdinMode int

const (
	// StdinNull: stdin is /dev/null; stdout and stderr are captured.
	StdinNull StdinMode = iota
	// StdinTTY: stdin, stdout and stderr are the user's terminal (interactive
	// prompts). Nothing is captured.
	StdinTTY
	// StdinTTYCaptureStdout: stdin and stderr are the terminal, stdout is
	// captured. Not used for secrets.
	StdinTTYCaptureStdout
)

// Cmd describes one program invocation.
type Cmd struct {
	Path  string   // absolute path, e.g. /usr/sbin/cryptsetup
	Args  []string // argv[1:]
	Stdin StdinMode

	// Secret, if non-nil, is written to a pipe exposed to the child as fd 3
	// (reachable as /dev/fd/3). The caller owns and zeroes the slice.
	Secret []byte
}

// Result is the outcome of a finished command.
type Result struct {
	ExitCode int
	Stdout   []byte // empty in StdinTTY mode
	Stderr   []byte // empty in TTY modes
}

// Runner runs commands. A non-zero exit code is NOT an error: err is reserved
// for failures to start or wait for the process (or context cancellation).
type Runner interface {
	Run(ctx context.Context, c Cmd) (Result, error)
}

// Well-known absolute paths. Probe may override them for non-Fedora layouts.
var (
	Cryptsetup         = "/usr/sbin/cryptsetup"
	SystemdCryptenroll = "/usr/bin/systemd-cryptenroll"
	SystemdAnalyze     = "/usr/bin/systemd-analyze"
	Systemctl          = "/usr/bin/systemctl"
	Journalctl         = "/usr/bin/journalctl"
	Lsinitrd           = "/usr/bin/lsinitrd"
	RpmOstree          = "/usr/bin/rpm-ostree"
	Tpm2Getcap         = "/usr/bin/tpm2_getcap"
	Lsblk              = "/usr/bin/lsblk"
	Localectl          = "/usr/bin/localectl"
	Restorecon         = "/usr/sbin/restorecon"
	Wipefs             = "/usr/sbin/wipefs" // only ever with --no-act (v0.3 blank check)
	Blkid              = "/usr/sbin/blkid"
)
