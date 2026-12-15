// Package sysconf reads /etc/crypttab and /etc/fstab and appends to
// /etc/crypttab transactionally (design §3 I10, §5.5).
//
// Parsing and classification are pure: the one fact they need from the
// system, whether a device path names the target block device, is injected
// (Target.Same). The file operations live in write.go and keyfile.go.
package sysconf

import (
	"fmt"
	"strings"
)

// CrypttabLine is one line of /etc/crypttab.
type CrypttabLine struct {
	Num    int      // 1-based line number
	Raw    string   // the line without its newline
	Fields []string // nil for blank and comment lines
	// Bad says why the line cannot be parsed ("" = fine). A bad line is
	// never guessed at: it could refer to any disk.
	Bad string
}

// Entry reports whether the line is a crypttab entry (not blank, not a
// comment). Bad lines are entries too.
func (l CrypttabLine) Entry() bool { return l.Bad != "" || len(l.Fields) > 0 }

// Name is the first field: the mapper name.
func (l CrypttabLine) Name() string { return l.field(0) }

// Device is the second field: the encrypted device spec.
func (l CrypttabLine) Device() string { return l.field(1) }

// Key is the third field ("" when absent).
func (l CrypttabLine) Key() string { return l.field(2) }

// Options are the comma-separated options of the fourth field (nil when
// absent).
func (l CrypttabLine) Options() []string {
	if o := l.field(3); o != "" {
		return strings.Split(o, ",")
	}
	return nil
}

func (l CrypttabLine) field(i int) string {
	if i < len(l.Fields) {
		return l.Fields[i]
	}
	return ""
}

// ParseCrypttab splits data into lines. It never fails: a line it cannot
// parse is kept with Bad set, so the caller can refuse and show it.
//
// crypttab(5) fields are separated by spaces or tabs. systemd also accepts
// quoting and escapes in some fields; atomicrypt does not interpret them and
// marks such lines bad instead, because a misread line could hide a match.
func ParseCrypttab(data []byte) []CrypttabLine {
	if len(data) == 0 {
		return nil
	}
	text := strings.TrimSuffix(string(data), "\n")
	var out []CrypttabLine
	for i, raw := range strings.Split(text, "\n") {
		l := CrypttabLine{Num: i + 1, Raw: raw}
		trimmed := strings.TrimSpace(raw)
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
		case strings.ContainsAny(trimmed, "\"'\\\x00"):
			l.Bad = "quotes, backslashes and NUL bytes are not supported"
		default:
			f := strings.Fields(trimmed)
			if len(f) < 2 || len(f) > 4 {
				l.Bad = fmt.Sprintf("%d fields; a crypttab entry has 2 to 4", len(f))
			} else {
				l.Fields = f
			}
		}
		out = append(out, l)
	}
	return out
}

// Case is the crypttab situation of design §5.5. The zero value is CaseC
// (refuse), so a forgotten assignment can never allow a change.
type Case int

const (
	// CaseC: anything else; refuse and change nothing.
	CaseC Case = iota
	// CaseA: no line matches the disk and no line uses the name; a line is
	// appended.
	CaseA
	// CaseB: exactly one plain line matches; crypttab stays unchanged because
	// systemd-cryptsetup loads /etc/cryptsetup-keys.d/<name>.key by itself.
	CaseB
)

func (c Case) String() string {
	switch c {
	case CaseA:
		return "A"
	case CaseB:
		return "B"
	}
	return "C"
}

// Target identifies the disk crypttab lines are matched against.
type Target struct {
	UUID   string // LUKS UUID from the header
	Mapper string // active mapper name ("" = not open)
	// Same reports whether path names the target block device (following
	// /dev/disk/by-* symlinks). A path that does not exist is not the
	// target, since the target itself exists.
	Same func(path string) (bool, error)
}

// Decision is the result of Classify.
type Decision struct {
	Case   Case
	Name   string         // mapper name to use (cases A and B; may be set in C)
	Match  *CrypttabLine  // the matching line (case B)
	Lines  []CrypttabLine // lines to show the user (the reason for C, or the match)
	Reason string         // why case C
	// NoNofail is set in case B when the matching line lacks nofail, so
	// boot waits for the disk if it is absent.
	NoNofail bool
}

// optionAllowed reports whether a crypttab option keeps a line in case B.
// Anything else (noauto, tpm2-device=, keyfile-offset=, ...) changes how the
// disk is unlocked in ways atomicrypt does not reason about.
func optionAllowed(o string) bool {
	switch o {
	case "luks", "discard", "nofail", "headless":
		return true
	}
	for _, p := range []string{"headless=", "x-systemd.device-timeout=", "timeout="} {
		if strings.HasPrefix(o, p) && len(o) > len(p) {
			return true
		}
	}
	return false
}

// tagChars are the characters udev keeps unescaped in /dev/disk/by-label
// and similar link names. A tag value with any other character would need
// udev's \xNN escaping, which atomicrypt does not reproduce.
const tagChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789#+-.:=@_"

// tagDirs maps crypttab device tags to their /dev/disk directory. UUID= is
// compared with the header UUID directly.
var tagDirs = map[string]string{
	"PARTUUID":  "/dev/disk/by-partuuid/",
	"LABEL":     "/dev/disk/by-label/",
	"PARTLABEL": "/dev/disk/by-partlabel/",
}

// matches reports whether a crypttab device spec names the target. An
// error means atomicrypt cannot tell.
func matches(spec string, t Target) (bool, error) {
	if v, ok := strings.CutPrefix(spec, "UUID="); ok {
		return v != "" && strings.EqualFold(v, t.UUID), nil
	}
	if strings.HasPrefix(spec, "/") {
		return t.Same(spec)
	}
	tag, v, ok := strings.Cut(spec, "=")
	dir, known := tagDirs[tag]
	switch {
	case !ok || !known:
		return false, fmt.Errorf("unsupported device %q", spec)
	case v == "" || strings.Trim(v, tagChars) != "":
		return false, fmt.Errorf("cannot resolve %q", spec)
	}
	return t.Same(dir + v)
}

// Classify sorts crypttab into the three cases of design §5.5 for target t.
// It also picks the mapper name: the matching line's name, else the active
// mapper name, else luks-<UUID>. It does not validate the name's characters
// (the planner does).
func Classify(lines []CrypttabLine, t Target) Decision {
	refuse := func(name, reason string, show ...CrypttabLine) Decision {
		return Decision{Case: CaseC, Name: name, Reason: reason, Lines: show}
	}
	var bad, unknown, match []CrypttabLine
	var why []string
	for _, l := range lines {
		switch {
		case l.Bad != "":
			bad = append(bad, l)
		case l.Entry():
			ok, err := matches(l.Device(), t)
			switch {
			case err != nil:
				unknown = append(unknown, l)
				why = append(why, err.Error())
			case ok:
				match = append(match, l)
			}
		}
	}
	if len(bad) > 0 {
		return refuse("", fmt.Sprintf("line %d cannot be parsed (%s)", bad[0].Num, bad[0].Bad), bad...)
	}
	if len(unknown) > 0 {
		return refuse("", fmt.Sprintf("cannot tell whether line %d refers to this disk: %s", unknown[0].Num, why[0]), unknown...)
	}
	if len(match) > 1 {
		return refuse("", "several lines refer to this disk", match...)
	}

	if len(match) == 0 {
		name := t.Mapper
		if name == "" {
			name = "luks-" + t.UUID
		}
		var clash []CrypttabLine
		for _, l := range lines {
			if l.Entry() && l.Name() == name {
				clash = append(clash, l)
			}
		}
		if len(clash) > 0 {
			return refuse(name, fmt.Sprintf("line %d already uses the name %q for another device", clash[0].Num, name), clash...)
		}
		return Decision{Case: CaseA, Name: name}
	}

	m := match[0]
	name := m.Name()
	switch k := m.Key(); k {
	case "", "none", "-":
	default:
		return refuse(name, fmt.Sprintf("line %d already names a key file or key source (%s)", m.Num, k), m)
	}
	var other []string
	nofail := false
	for _, o := range m.Options() {
		if o == "nofail" {
			nofail = true
		}
		if !optionAllowed(o) {
			other = append(other, o)
		}
	}
	if len(other) > 0 {
		return refuse(name, fmt.Sprintf("line %d has option(s) atomicrypt does not handle: %s", m.Num, strings.Join(other, ",")), m)
	}
	if t.Mapper != "" && t.Mapper != name {
		return refuse(name, fmt.Sprintf("the disk is open as %q but line %d names it %q", t.Mapper, m.Num, name), m)
	}
	var clash []CrypttabLine
	for _, l := range lines {
		if l.Entry() && l.Num != m.Num && l.Name() == name {
			clash = append(clash, l)
		}
	}
	if len(clash) > 0 {
		return refuse(name, fmt.Sprintf("line %d also uses the name %q", clash[0].Num, name), append([]CrypttabLine{m}, clash...)...)
	}
	return Decision{Case: CaseB, Name: name, Match: &m, Lines: []CrypttabLine{m}, NoNofail: !nofail}
}

// CrypttabEntry returns the two lines case A appends: a comment that says
// who added the line and where the key is, and the entry itself. nofail
// keeps boot going when the disk is absent; headless=true stops a boot
// prompt for this disk (where someone might type the system-disk secret)
// when the key file is missing.
func CrypttabEntry(name, uuid, keyfile, date string) string {
	return fmt.Sprintf("# atomicrypt %s: key in %s\n%s UUID=%s none nofail,headless=true\n", date, keyfile, name, uuid)
}

// AppendText returns existing followed by add, inserting a newline first
// when existing is non-empty and does not end with one.
func AppendText(existing []byte, add string) []byte {
	out := make([]byte, 0, len(existing)+len(add)+1)
	out = append(out, existing...)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	return append(out, add...)
}

// FstabMountsMapper reports whether any fstab line's device field is
// /dev/mapper/<name>.
func FstabMountsMapper(data []byte, name string) bool {
	want := "/dev/mapper/" + name
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && !strings.HasPrefix(f[0], "#") && f[0] == want {
			return true
		}
	}
	return false
}
