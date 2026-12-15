package secret

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Harden applies process hardening: PR_SET_DUMPABLE=0, RLIMIT_CORE=0,
// umask 077 and mlockall(MCL_CURRENT|MCL_FUTURE|MCL_ONFAULT). Failures of the
// first three are errors; an mlockall failure is returned as a warning.
//
// Why MCL_ONFAULT (Linux 4.4+): the Go runtime reserves large virtual
// address ranges up front (heap arenas, stacks, GC metadata) and never
// touches most of them. Without ONFAULT the kernel populates and locks those
// ranges in full, both the existing ones (MCL_CURRENT) and every new mmap
// (MCL_FUTURE). They then count against RLIMIT_MEMLOCK (often only 8 MiB for
// non-root, or a cgroup limit), mmap fails with ENOMEM and the runtime
// crashes. With ONFAULT a page is locked when first touched, so memory in
// use (including any secret) stays out of swap and untouched reservations
// cost nothing.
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
