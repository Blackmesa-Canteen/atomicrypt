// Package platform holds per-distribution defaults and fix hints. It is pure:
// it only maps probe facts to static data.
package platform

import "github.com/Blackmesa-Canteen/atomicrypt/internal/probe"

// Profile is the platform-specific policy for TPM2 enrollment.
type Profile struct {
	Name              string // "fedora-atomic", "fedora" or "generic"
	DefaultPCRs       []int  // PCRs for a first enrollment
	InitramfsTPM2Hint string // how to get TPM2 unlock support into the initramfs
}

// For returns the profile matching the probed platform. Unknown platforms get
// the generic profile.
func For(f probe.Facts) Profile {
	switch f.Platform {
	case "fedora-atomic":
		p := Profile{
			Name:        "fedora-atomic",
			DefaultPCRs: []int{7},
			InitramfsTPM2Hint: "enable TPM2 in the initramfs with " +
				"`rpm-ostree initramfs --enable` (the image needs dracut with " +
				"systemd-cryptsetup, tpm2-tss and the systemd TPM2 token plugin), then reboot",
		}
		if f.UBlue {
			// Matches `ujust toggle-tpm2` on Universal Blue images.
			p.DefaultPCRs = []int{0, 7, 14}
		}
		return p
	case "fedora":
		return Profile{
			Name:        "fedora",
			DefaultPCRs: []int{7},
			InitramfsTPM2Hint: "install tpm2-tss, then rebuild the initramfs with " +
				"`dracut -f` and confirm with `lsinitrd | grep tpm2`",
		}
	}
	return Profile{
		Name:        "generic",
		DefaultPCRs: []int{7},
		InitramfsTPM2Hint: "make sure your initramfs generator includes " +
			"systemd-cryptsetup, tpm2-tss and the systemd TPM2 token plugin, then rebuild it",
	}
}
