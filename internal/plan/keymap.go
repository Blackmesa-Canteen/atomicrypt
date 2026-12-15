package plan

import (
	"fmt"
	"strings"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
)

// latinLayouts maps vconsole keymap base names and X11 layout names of the
// QWERTY, QWERTZ and AZERTY families to one canonical X11 layout name. On
// every layout listed here the letters of secret.Alphabet sit on the same
// physical keys, so a generated secret types identically on all of them.
// Anything not listed (Dvorak, Colemak, BÉPO, Neo, Cyrillic, Turkish F, …)
// is outside the families.
var latinLayouts = map[string]string{
	// QWERTY
	"us": "us", "uk": "gb", "gb": "gb", "ie": "ie", "dk": "dk", "no": "no",
	"se": "se", "fi": "fi", "es": "es", "it": "it", "it2": "it", "pt": "pt",
	"br": "br", "br-abnt": "br", "br-abnt2": "br", "latam": "latam", "la": "latam",
	"nl": "nl", "nl2": "nl", "pl": "pl", "pl1": "pl", "pl2": "pl", "ro": "ro",
	"ro_std": "ro", "is": "is", "ee": "ee", "et": "ee", "ca": "ca", "cf": "ca",
	// QWERTZ
	"de": "de", "at": "at", "ch": "ch", "sg": "ch", "sf": "ch", "de_ch": "ch",
	"fr_ch": "ch", "cz": "cz", "cz-us": "cz", "sk": "sk", "hu": "hu",
	"croat": "hr", "hr": "hr", "slovene": "si", "si": "si",
	// AZERTY
	"fr": "fr", "azerty": "fr", "be": "be",
}

// keymapSuffixes do not move letters; they are stripped from vconsole names
// (e.g. "de-latin1-nodeadkeys" -> "de").
var keymapSuffixes = []string{"-latin0", "-latin1", "-latin9", "-nodeadkeys", "-pc", "-acentos", "-qwerty", "-qwertz"}

// safeVariants are X11 variants that keep the letters of the base layout.
var safeVariants = map[string]bool{
	"": true, "nodeadkeys": true, "deadtilde": true, "deadacute": true,
	"deadgraveacute": true, "sundeadkeys": true, "intl": true, "altgr-intl": true,
	"latin9": true, "mac": true, "mac_nodeadkeys": true, "oss": true,
	"oss_latin9": true, "oss_nodeadkeys": true, "basic": true, "winkeys": true,
	"euro": true, "legacy": true, "qwerty": true, "qwertz": true, "extd": true,
	"de_nodeadkeys": true, "fr_nodeadkeys": true, "de": true, "fr": true,
}

// layout is a normalized keymap: canonical name and family membership.
type layout struct {
	raw   string // as reported, for messages
	canon string // canonical X11 layout name (or the lowercased raw name)
	latin bool   // QWERTY/QWERTZ/AZERTY family
}

func vconsoleLayout(name string) layout {
	n := strings.ToLower(strings.TrimSpace(name))
	base := n
	for changed := true; changed; {
		changed = false
		for _, suf := range keymapSuffixes {
			if b, ok := strings.CutSuffix(base, suf); ok && b != "" {
				base, changed = b, true
			}
		}
	}
	if c, ok := latinLayouts[base]; ok {
		return layout{raw: name, canon: c, latin: true}
	}
	return layout{raw: name, canon: n}
}

// desktopLayout normalizes the X11 layout list and variants from localectl.
// Only the first (default) layout is compared with the boot keymap, but the
// result counts as latin only if every configured layout and variant is.
func desktopLayout(layouts, variants string) (layout, bool) {
	ls := strings.Split(strings.TrimSpace(layouts), ",")
	if ls[0] == "" {
		return layout{}, false
	}
	vs := strings.Split(strings.TrimSpace(variants), ",")
	out := layout{raw: strings.TrimSpace(layouts), latin: true}
	if v := strings.Trim(strings.TrimSpace(variants), ","); v != "" {
		out.raw += " (" + v + ")"
	}
	for i, l := range ls {
		l = strings.ToLower(strings.TrimSpace(l))
		v := ""
		if i < len(vs) {
			v = strings.ToLower(strings.TrimSpace(vs[i]))
		}
		c, ok := latinLayouts[l]
		if !ok {
			c = l
		}
		if !safeVariants[v] {
			c += "(" + v + ")" // e.g. us(dvorak) is not us
		}
		if i == 0 {
			out.canon = c
		}
		out.latin = out.latin && ok && safeVariants[v]
	}
	return out, true
}

func (a layout) same(b layout) bool { return a.canon == b.canon }

// bootKeymap is the keymap a boot prompt of one or more deployments uses.
type bootKeymap struct {
	where string // e.g. "the kernel command line", "deployment abc123 (booted)"
	km    layout
	known bool
}

func depLabel(d probe.Deployment) string {
	var roles []string
	for _, r := range []struct {
		on   bool
		name string
	}{{d.Booted, "booted"}, {d.Staged, "staged"}, {d.Rollback, "rollback"}, {d.Pinned, "pinned"}} {
		if r.on {
			roles = append(roles, r.name)
		}
	}
	id := d.ID
	if len(id) > 12 {
		id = id[:12]
	}
	return fmt.Sprintf("deployment %s (%s)", id, strings.Join(roles, ", "))
}

// bootKeymaps determines the boot keymap of every bootable deployment:
// rd.vconsole.keymap= / vconsole.keymap= on the kernel command line (the
// running one; ostree carries kernel arguments forward to new deployments),
// else the initramfs' etc/vconsole.conf, else "us" when the initramfs has
// none. The running system's /etc/vconsole.conf is not used: the initramfs
// may hold an older copy.
func bootKeymaps(f probe.Facts) []bootKeymap {
	if f.BootKeymapSource == probe.KeymapFromCmdline && strings.TrimSpace(f.BootKeymap) != "" {
		return []bootKeymap{{where: "the kernel command line", km: vconsoleLayout(f.BootKeymap), known: true}}
	}
	var out []bootKeymap
	for _, d := range f.Deployments {
		if !d.Booted && !d.Staged && !d.Rollback && !d.Pinned {
			continue
		}
		b := bootKeymap{where: "the initramfs of " + depLabel(d)}
		switch {
		case strings.TrimSpace(d.Keymap) != "":
			b.km, b.known = vconsoleLayout(d.Keymap), true
		case d.KeymapKnown:
			b.km, b.known = vconsoleLayout("us"), true
		}
		out = append(out, b)
	}
	if len(out) == 0 {
		out = append(out, bootKeymap{where: "the boot prompt (no bootable deployment found)"})
	}
	return out
}

const keymapHint = "test typing the passphrase at the boot prompt and then confirm the keymap check, " +
	"or make the boot keymap match (localectl set-keymap, then rebuild the initramfs: " +
	"rpm-ostree initramfs-etc --track=/etc/vconsole.conf on Fedora Atomic, dracut -f elsewhere)"

// checkKeymap applies I5's keymap rule. Generated secrets use only letters
// that sit on the same keys in QWERTY, QWERTZ and AZERTY, so, unless the
// user confirmed, they are refused only when the desktop layout or a boot
// keymap is unknown, or the two differ and one is outside those families.
// Typed passphrases are never refused; they get a warning whenever the
// layouts differ or one is unknown.
func checkKeymap(f probe.Facts, generated, confirmed bool) (warns []string, ref *Refusal) {
	dk, dkKnown := desktopLayout(f.DesktopKeymap, f.DesktopVariant)
	seen := map[string]bool{}
	warn := func(w string) {
		if !seen[w] {
			seen[w] = true
			warns = append(warns, w)
		}
	}
	for _, b := range bootKeymaps(f) {
		switch {
		case !dkKnown || !b.known:
			what := "the desktop keyboard layout"
			if dkKnown {
				what = "the keymap of " + b.where
			}
			if generated && !confirmed {
				return nil, refuse("I5", fmt.Sprintf("could not determine %s; a generated passphrase might not be typeable at boot (keymap unknown)", what), keymapHint)
			}
			warn(fmt.Sprintf("could not compare the desktop keyboard layout with the keymap of %s; make sure you can type the new passphrase at the boot prompt", b.where))
		case dk.same(b.km):
		case generated && dk.latin && b.km.latin:
			warn(fmt.Sprintf("the keymap of %s (%s) differs from the desktop layout (%s); the generated passphrase uses only keys that are the same on both", b.where, b.km.raw, dk.raw))
		case generated && !confirmed:
			return nil, refuse("I5",
				fmt.Sprintf("the keymap of %s (%s) differs from the desktop layout (%s); a generated passphrase might not be typeable at boot", b.where, b.km.raw, dk.raw),
				keymapHint)
		default:
			warn(fmt.Sprintf("the keymap of %s (%s) differs from the desktop layout (%s); type the new passphrase as you would at boot", b.where, b.km.raw, dk.raw))
		}
	}
	return warns, nil
}
