package plan

import "github.com/Blackmesa-Canteen/atomicrypt/internal/probe"

// KeymapMismatch is a bootable keymap that differs from the desktop layout.
type KeymapMismatch struct {
	Where   string // e.g. "the kernel command line"
	Boot    string // boot keymap as configured
	Desktop string // desktop layout as reported
}

// KeymapMismatches reports where the boot keymap provably differs from the
// desktop layout, using the same comparison as the planner (I5). Unknown
// layouts are not mismatches here; the planner warns about those.
func KeymapMismatches(f probe.Facts) []KeymapMismatch {
	dk, ok := desktopLayout(f.DesktopKeymap, f.DesktopVariant)
	if !ok {
		return nil
	}
	var out []KeymapMismatch
	for _, b := range bootKeymaps(f) {
		if b.known && !dk.same(b.km) {
			out = append(out, KeymapMismatch{Where: b.where, Boot: b.km.raw, Desktop: dk.raw})
		}
	}
	return out
}
