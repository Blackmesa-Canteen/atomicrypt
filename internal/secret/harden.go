package secret

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Harden applies process hardening: PR_SET_DUMPABLE=0, RLIMIT_CORE=0,
// umask 077 and mlockall(MCL_CURRENT|MCL_FUTURE|MCL_ONFAULT). Failures of the
// first three are errors; an mlockall failure is returned as a warning.
//
// Why MCL_ONFAULT: the Go runtime reserves large virtual address ranges up
// front (heap arenas, stacks, GC metadata) and most of it is never touched.
// Plain MCL_FUTURE makes the kernel populate and lock every new mapping at
// mmap time, so those reservations count in full against RLIMIT_MEMLOCK
// (often only 8 MiB for non-root, or a cgroup limit) and mmap fails with
// ENOMEM, which crashes the runtime. MCL_ONFAULT locks pages only once they
// are first touched, so untouched reservations cost nothing while memory we
// actually use (including any secret) stays out of swap. It needs Linux 4.4+.
// MCL_CURRENT alone is also combined with ONFAULT so already-mapped but
// untouched pages are not force-populated.
func Harden() (warnings []string, err error) {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return nil, fmt.Errorf("secret: PR_SET_DUMPABLE: %w", err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return nil, fmt.Errorf("secret: RLIMIT_CORE: %w", err)
	}
	unix.Umask(0o077)
	if err := unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE | unix.MCL_ONFAULT); err != nil {
		warnings = append(warnings, fmt.Sprintf("mlockall failed (secrets may be swapped out): %v", err))
	}
	return warnings, nil
}
