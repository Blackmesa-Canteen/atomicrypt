package sysconf

import (
	"fmt"
	"strings"
)

// Ref is a crypttab or fstab line that refers to a device.
type Ref struct {
	File string
	Num  int
	Raw  string
}

func (r Ref) String() string { return fmt.Sprintf("%s:%d: %s", r.File, r.Num, r.Raw) }

// resolveSpec turns a device spec into a path whose target can be compared
// with a block device: UUID=, PARTUUID=, LABEL= and PARTLABEL= via their
// /dev/disk/by-* links, absolute paths as they are. device is false for a
// spec that does not name a block device at all (fstab's tmpfs, proc,
// server:/export); an error means atomicrypt cannot tell.
func resolveSpec(spec string) (p string, device bool, err error) {
	if strings.HasPrefix(spec, "/") {
		return spec, true, nil
	}
	tag, v, ok := strings.Cut(spec, "=")
	if !ok {
		return "", false, nil
	}
	dir, known := tagDirs[tag]
	if tag == "UUID" {
		dir, known = "/dev/disk/by-uuid/", true
	}
	switch {
	case !known:
		return "", false, fmt.Errorf("unsupported device %q", spec)
	case v == "" || strings.Trim(v, tagChars) != "":
		return "", false, fmt.Errorf("cannot resolve %q", spec)
	}
	return dir + v, true, nil
}

// CrypttabRefs returns the crypttab entries whose device (second field)
// resolves to the device same identifies (design §5.6). problem is set
// when a line cannot be parsed or its device cannot be resolved: such a
// line could refer to the device.
func CrypttabRefs(file string, lines []CrypttabLine, same func(path string) (bool, error)) (refs []Ref, problem string) {
	for _, l := range lines {
		if !l.Entry() {
			continue
		}
		if l.Bad != "" {
			return refs, fmt.Sprintf("%s line %d cannot be parsed (%s)", file, l.Num, l.Bad)
		}
		p, device, err := resolveSpec(l.Device())
		if err == nil && !device {
			err = fmt.Errorf("unsupported device %q", l.Device())
		}
		if err == nil {
			device, err = same(p)
		}
		if err != nil {
			return refs, fmt.Sprintf("cannot tell whether %s line %d refers to this device: %v", file, l.Num, err)
		}
		if device {
			refs = append(refs, Ref{File: file, Num: l.Num, Raw: l.Raw})
		}
	}
	return refs, ""
}

// FstabRefs returns the fstab lines whose first field resolves to the
// device same identifies. Specs that name no block device (tmpfs, proc,
// network shares) are skipped; a tag that cannot be resolved is a problem.
func FstabRefs(file string, data []byte, same func(path string) (bool, error)) (refs []Ref, problem string) {
	for i, raw := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		f := strings.Fields(raw)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		spec := f[0]
		if strings.ContainsAny(spec, "\"'\\") {
			return refs, fmt.Sprintf("cannot tell whether %s line %d refers to this device: quotes and escapes are not supported", file, i+1)
		}
		p, device, err := resolveSpec(spec)
		if err == nil && device {
			device, err = same(p)
		}
		if err != nil {
			return refs, fmt.Sprintf("cannot tell whether %s line %d refers to this device: %v", file, i+1, err)
		}
		if device {
			refs = append(refs, Ref{File: file, Num: i + 1, Raw: raw})
		}
	}
	return refs, ""
}
