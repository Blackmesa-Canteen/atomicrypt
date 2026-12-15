package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
)

// BlockDev is one node of lsblk's device tree, with the facts `datadisk
// create` needs (design §5.6).
type BlockDev struct {
	Name        string // kernel name (KNAME), e.g. "sdb1"
	Path        string // e.g. /dev/sdb1
	MajMin      string // e.g. "8:17"
	Type        string // disk, part, crypt, lvm, loop, rom, raid1, ...
	RO          bool
	Size        uint64 // bytes
	Model       string
	Serial      string
	FSType      string
	PTType      string
	UUID        string
	Mountpoints []string // includes "[SWAP]" for an active swap device
	Holders     []string // entries of /sys/class/block/<name>/holders
	Swap        bool     // listed as active swap in /proc/swaps
	RootLUKS    bool     // its UUID is named by rd.luks.uuid= / rd.luks.name= on the kernel command line
	Children    []BlockDev
}

// CreateTarget is everything `datadisk create` learns about its target. The
// planner decides from it alone; right before formatting, the target is
// gathered again and must be identical.
type CreateTarget struct {
	ID    string   // PathID of DEVICE: "b:MAJ:MIN" for a block device
	Found bool     // lsblk (or, in integration test builds, BlockProber.Fake) reported it
	Node  BlockDev // the target as reported, with its children
	// ParentPTType is the partition table type of the disk that holds a
	// partition target (lsblk reports that type for the partition too).
	ParentPTType string
	Roots        []BlockDev // the top-level disk(s) whose tree contains the target
	ByID         []string   // names in /dev/disk/by-id that point to it
	Wipefs       []string   // signatures from wipefs --no-act --json, "TYPE at OFFSET"
	Blkid        []string   // KEY=value tags from blkid --probe; empty when it found nothing
}

// PathID identifies what path names, following symlinks: "b:MAJ:MIN" for a
// block device, "f:DEV:INO" for anything else (the regular files that stand
// in for disks in tests).
func PathID(p string) (string, error) {
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		return "", &os.PathError{Op: "stat", Path: p, Err: err}
	}
	if st.Mode&unix.S_IFMT == unix.S_IFBLK {
		return fmt.Sprintf("b:%d:%d", unix.Major(st.Rdev), unix.Minor(st.Rdev)), nil
	}
	return fmt.Sprintf("f:%d:%d", st.Dev, st.Ino), nil
}

// BlockProber gathers CreateTarget facts. Everything it runs or reads is
// read-only: lsblk, wipefs --no-act, blkid --probe, /sys, /proc.
type BlockProber struct {
	Runner runner.Runner
	FS     fs.FS                             // the root file system ("/"), paths without a leading slash
	ID     func(path string) (string, error) // PathID outside tests
	// Fake describes a path lsblk does not know. Only integration test
	// builds set it, so a regular image file can stand in for a disk.
	Fake func(path string) (BlockDev, bool)
}

// lsblkColumns are the columns read for the target's tree. lsblk runs with
// -b, so SIZE is in bytes.
const lsblkColumns = "NAME,KNAME,PATH,MAJ:MIN,TYPE,RO,SIZE,MODEL,SERIAL,PKNAME,MOUNTPOINTS,FSTYPE,PTTYPE,UUID"

// Describe returns the facts about dev. An error means a check could not
// be made, and the caller must refuse.
func (b BlockProber) Describe(ctx context.Context, dev string) (CreateTarget, error) {
	var t CreateTarget
	if dev == "" || strings.HasPrefix(dev, "-") {
		return t, fmt.Errorf("invalid device %q", dev)
	}
	id, err := b.ID(dev)
	if err != nil {
		return t, err
	}
	t.ID = id
	rootUUIDs := rootLUKSUUIDs(b.readString("proc/cmdline"))
	swaps, err := b.swapIDs()
	if err != nil {
		return t, err
	}

	if b.Fake != nil {
		if n, ok := b.Fake(dev); ok {
			n.Swap = swaps[id]
			n.RootLUKS = n.UUID != "" && rootUUIDs[strings.ToLower(n.UUID)]
			t.Found, t.Node, t.Roots = true, n, []BlockDev{n}
		}
	}
	if !t.Found {
		tree, err := b.lsblk(ctx)
		if err != nil {
			return t, err
		}
		for _, root := range tree {
			var tmp []BlockDev
			if _, ok := findNode(root, id, &tmp); !ok {
				continue
			}
			if err := b.annotate(&root, swaps, rootUUIDs); err != nil {
				return t, err
			}
			// Find the target again in the annotated tree, so Node carries
			// Holders, Swap and RootLUKS.
			var parents []BlockDev
			node, _ := findNode(root, id, &parents)
			if !t.Found {
				t.Found, t.Node = true, node
				if len(parents) > 0 {
					t.ParentPTType = parents[len(parents)-1].PTType
				}
			}
			t.Roots = append(t.Roots, root)
		}
	}

	if t.ByID, err = b.byID(id); err != nil {
		return t, err
	}
	if t.Wipefs, err = b.wipefs(ctx, dev); err != nil {
		return t, err
	}
	if t.Blkid, err = b.blkid(ctx, dev); err != nil {
		return t, err
	}
	return t, nil
}

func (b BlockProber) readString(name string) string {
	data, err := fs.ReadFile(b.FS, name)
	if err != nil {
		return ""
	}
	return string(data)
}

// out runs a read-only command and returns stdout and the exit code.
func (b BlockProber) out(ctx context.Context, p string, args ...string) ([]byte, int, error) {
	res, err := b.Runner.Run(ctx, runner.Cmd{Path: p, Args: args, Stdin: runner.StdinNull})
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %w", path.Base(p), err)
	}
	return res.Stdout, res.ExitCode, nil
}

// lsblkJSON is one node of `lsblk -J -b`. Booleans and numbers are decoded
// leniently: older lsblk versions print them as strings.
type lsblkJSON struct {
	Name        string      `json:"name"`
	KName       string      `json:"kname"`
	Path        string      `json:"path"`
	MajMin      string      `json:"maj:min"`
	Type        string      `json:"type"`
	RO          flexBool    `json:"ro"`
	Size        flexUint    `json:"size"`
	Model       *string     `json:"model"`
	Serial      *string     `json:"serial"`
	MountPoints []*string   `json:"mountpoints"`
	FSType      *string     `json:"fstype"`
	PTType      *string     `json:"pttype"`
	UUID        *string     `json:"uuid"`
	Children    []lsblkJSON `json:"children"`
}

type flexBool bool

func (f *flexBool) UnmarshalJSON(b []byte) error {
	switch strings.Trim(string(b), `"`) {
	case "true", "1":
		*f = true
	case "false", "0", "null", "":
		*f = false
	default:
		return fmt.Errorf("not a boolean: %s", b)
	}
	return nil
}

type flexUint uint64

func (f *flexUint) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "null" {
		return errors.New("size is null")
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return fmt.Errorf("not a size in bytes: %s", b)
	}
	*f = flexUint(n)
	return nil
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

func (n lsblkJSON) node() BlockDev {
	d := BlockDev{
		Name: n.KName, Path: n.Path, MajMin: n.MajMin, Type: n.Type, RO: bool(n.RO), Size: uint64(n.Size),
		Model: str(n.Model), Serial: str(n.Serial), FSType: str(n.FSType), PTType: str(n.PTType), UUID: str(n.UUID),
	}
	if d.Name == "" {
		d.Name = n.Name
	}
	for _, m := range n.MountPoints {
		if m != nil && *m != "" {
			d.Mountpoints = append(d.Mountpoints, *m)
		}
	}
	for _, c := range n.Children {
		d.Children = append(d.Children, c.node())
	}
	return d
}

// ParseLsblk parses `lsblk -J -b -o lsblkColumns` output.
func ParseLsblk(out []byte) ([]BlockDev, error) {
	var doc struct {
		Blockdevices *[]lsblkJSON `json:"blockdevices"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("lsblk: unexpected output: %w", err)
	}
	if doc.Blockdevices == nil {
		return nil, errors.New("lsblk: output has no blockdevices list")
	}
	var tree []BlockDev
	for _, n := range *doc.Blockdevices {
		tree = append(tree, n.node())
	}
	return tree, nil
}

func (b BlockProber) lsblk(ctx context.Context) ([]BlockDev, error) {
	out, code, err := b.out(ctx, runner.Lsblk, "-J", "-b", "-o", lsblkColumns)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("lsblk exited with status %d", code)
	}
	return ParseLsblk(out)
}

// findNode returns the first node under root (root included) whose PathID
// "b:MAJ:MIN" is id. On success *parents holds its ancestors, outermost
// first.
func findNode(root BlockDev, id string, parents *[]BlockDev) (BlockDev, bool) {
	if "b:"+root.MajMin == id {
		return root, true
	}
	*parents = append(*parents, root)
	for _, c := range root.Children {
		if n, ok := findNode(c, id, parents); ok {
			return n, true
		}
	}
	*parents = (*parents)[:len(*parents)-1]
	return BlockDev{}, false
}

// annotate fills Holders, Swap and RootLUKS of n and every node under it.
func (b BlockProber) annotate(n *BlockDev, swaps, rootUUIDs map[string]bool) error {
	if n.Name == "" || strings.ContainsAny(n.Name, "/") || n.Name == "." || n.Name == ".." {
		return fmt.Errorf("lsblk reported an unusable kernel name %q", n.Name)
	}
	ents, err := fs.ReadDir(b.FS, "sys/class/block/"+n.Name+"/holders")
	if err != nil {
		return fmt.Errorf("cannot read the holders of %s: %w", n.Name, err)
	}
	for _, e := range ents {
		n.Holders = append(n.Holders, e.Name())
	}
	n.Swap = swaps["b:"+n.MajMin]
	n.RootLUKS = n.UUID != "" && rootUUIDs[strings.ToLower(n.UUID)]
	for i := range n.Children {
		if err := b.annotate(&n.Children[i], swaps, rootUUIDs); err != nil {
			return err
		}
	}
	return nil
}

// swapIDs returns the PathIDs of the active swap areas in /proc/swaps.
// An entry that cannot be stat'ed is skipped: the target has already been
// stat'ed, so such an entry cannot be the target.
func (b BlockProber) swapIDs() (map[string]bool, error) {
	data, err := fs.ReadFile(b.FS, "proc/swaps")
	if err != nil {
		return nil, fmt.Errorf("cannot read /proc/swaps: %w", err)
	}
	ids := map[string]bool{}
	for i, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) == 0 {
			continue // the header line, or an empty line
		}
		if id, err := b.ID(unescapeOctal(f[0])); err == nil {
			ids[id] = true
		}
	}
	return ids, nil
}

// unescapeOctal undoes the \ooo escapes the kernel uses in /proc/swaps.
func unescapeOctal(s string) string {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				out = append(out, byte(n))
				i += 3
				continue
			}
		}
		out = append(out, s[i])
	}
	return string(out)
}

// byID lists the /dev/disk/by-id names that point to id.
func (b BlockProber) byID(id string) ([]string, error) {
	ents, err := fs.ReadDir(b.FS, "dev/disk/by-id")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read /dev/disk/by-id: %w", err)
	}
	var out []string
	for _, e := range ents {
		if got, err := b.ID("/dev/disk/by-id/" + e.Name()); err == nil && got == id {
			out = append(out, e.Name())
		}
	}
	slices.Sort(out)
	return out, nil
}

// wipefs lists the signatures `wipefs --no-act --json DEV` finds. It never
// writes: --no-act is part of the fixed argv.
func (b BlockProber) wipefs(ctx context.Context, dev string) ([]string, error) {
	out, code, err := b.out(ctx, runner.Wipefs, "--no-act", "--json", dev)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("wipefs exited with status %d", code)
	}
	return ParseWipefs(out)
}

// ParseWipefs parses `wipefs --json` output; empty output means no
// signature (older versions print nothing then).
func ParseWipefs(out []byte) ([]string, error) {
	if len(bytes.TrimSpace(out)) == 0 {
		return nil, nil
	}
	var doc struct {
		Signatures *[]struct {
			Offset string  `json:"offset"`
			Type   *string `json:"type"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("wipefs: unexpected output: %w", err)
	}
	if doc.Signatures == nil {
		return nil, errors.New("wipefs: output has no signatures list")
	}
	var sigs []string
	for _, s := range *doc.Signatures {
		typ := str(s.Type)
		if typ == "" {
			typ = "unknown"
		}
		sigs = append(sigs, typ+" at "+s.Offset)
	}
	return sigs, nil
}

// blkid lists the tags `blkid --probe DEV` reports. Exit status 2 means it
// found nothing; any other failure is an error.
func (b BlockProber) blkid(ctx context.Context, dev string) ([]string, error) {
	out, code, err := b.out(ctx, runner.Blkid, "--probe", dev)
	switch {
	case err != nil:
		return nil, err
	case code == 2:
		return nil, nil
	case code != 0:
		return nil, fmt.Errorf("blkid exited with status %d", code)
	}
	tags, err := ParseBlkid(out, dev)
	if err == nil && len(tags) == 0 {
		err = errors.New("blkid: reported a match but printed no tags")
	}
	return tags, err
}

// ParseBlkid parses blkid's default output `DEV: KEY="value" ...` into
// KEY=value strings.
func ParseBlkid(out []byte, dev string) ([]string, error) {
	s := strings.TrimRight(string(out), "\n")
	if s == "" {
		return nil, nil
	}
	if strings.Contains(s, "\n") {
		return nil, fmt.Errorf("blkid: unexpected output %q", s)
	}
	rest, ok := strings.CutPrefix(s, dev+":")
	if !ok {
		return nil, fmt.Errorf("blkid: unexpected output %q", s)
	}
	var tags []string
	for {
		rest = strings.TrimLeft(rest, " ")
		if rest == "" {
			return tags, nil
		}
		key, val, ok := strings.Cut(rest, `="`)
		if !ok || key == "" || strings.ContainsAny(key, " \"") {
			return nil, fmt.Errorf("blkid: unexpected output %q", s)
		}
		var v []byte
		i := 0
		for ; i < len(val) && val[i] != '"'; i++ {
			if val[i] == '\\' && i+1 < len(val) {
				i++
			}
			v = append(v, val[i])
		}
		if i == len(val) {
			return nil, fmt.Errorf("blkid: unterminated value in %q", s)
		}
		tags = append(tags, key+"="+string(v))
		rest = val[i+1:]
	}
}
