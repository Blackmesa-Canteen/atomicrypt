package probe

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
)

// geteuid is a variable so tests can fake root.
var geteuid = os.Geteuid

const secureBootVar = "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"

// GatherWith is Gather with an explicit file system rooted at "/" (paths have
// no leading slash). Tests pass fstest.MapFS.
func GatherWith(ctx context.Context, r runner.Runner, fsys fs.FS) (Facts, error) {
	g := &gatherer{ctx: ctx, r: r, fs: fsys}
	f := Facts{
		InContainer: g.exists("run/.containerenv") || g.exists("/.dockerenv"),
		IsRoot:      geteuid() == 0,
	}

	if out, ok := g.out(runner.Systemctl, "--version"); ok {
		f.SystemdVersion = parseSystemdVersion(out)
	}
	if out, ok := g.out(runner.Cryptsetup, "--version"); ok {
		f.CryptsetupVersion = parseCryptsetupVersion(out)
	}
	f.TPMPresent = g.hasTPM2()
	f.SecureBoot = g.secureBoot()
	f.Lockout = g.lockout()
	f.MemTotalBytes = parseMemTotal(g.readString("proc/meminfo"))

	osr := g.osRelease()
	ostree := g.exists("run/ostree-booted")
	f.Platform, f.UBlue = detectPlatform(osr, ostree, g.exists("usr/share/ublue-os"))

	cmdline := g.readString("proc/cmdline")
	if out, ok := g.out(runner.Localectl, "status"); ok {
		f.DesktopKeymap = parseLocalectlX11Layout(out)
		f.DesktopVariant = parseLocalectlField(out, "X11 Variant")
	}
	if km := cmdlineValue(cmdline, "rd.vconsole.keymap", "vconsole.keymap"); km != "" {
		f.BootKeymap, f.BootKeymapSource = km, KeymapFromCmdline
	} else if km := parseKeymapConf(g.readString("etc/vconsole.conf")); km != "" {
		f.BootKeymap, f.BootKeymapSource = km, KeymapFromVconsole
	}

	f.Devices = g.devices(cmdline)
	if ostree {
		f.Deployments = g.ostreeDeployments(cmdline)
	} else {
		f.Deployments = g.plainDeployment()
	}
	if err := ctx.Err(); err != nil {
		return Facts{}, err
	}
	return f, nil
}

// ReadVolumeJSON returns the raw `cryptsetup luksDump --dump-json-metadata`
// output for device.
func ReadVolumeJSON(ctx context.Context, r runner.Runner, device string) ([]byte, error) {
	if device == "" || strings.HasPrefix(device, "-") {
		return nil, fmt.Errorf("probe: invalid device %q", device)
	}
	res, err := r.Run(ctx, runner.Cmd{
		Path:  runner.Cryptsetup,
		Args:  []string{"luksDump", "--dump-json-metadata", device},
		Stdin: runner.StdinNull,
	})
	if err != nil {
		return nil, fmt.Errorf("probe: cryptsetup luksDump %s: %w", device, err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("probe: cryptsetup luksDump %s: exit %d: %s",
			device, res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	return res.Stdout, nil
}

type gatherer struct {
	ctx context.Context
	r   runner.Runner
	fs  fs.FS
}

// run executes a read-only command; ok is false when it could not start.
func (g *gatherer) run(p string, args ...string) (runner.Result, bool) {
	res, err := g.r.Run(g.ctx, runner.Cmd{Path: p, Args: args, Stdin: runner.StdinNull})
	return res, err == nil
}

// out returns stdout of a command that started and exited 0.
func (g *gatherer) out(p string, args ...string) (string, bool) {
	res, ok := g.run(p, args...)
	if !ok || res.ExitCode != 0 {
		return "", false
	}
	return string(res.Stdout), true
}

func (g *gatherer) exists(name string) bool {
	_, err := fs.Stat(g.fs, strings.TrimPrefix(name, "/"))
	return err == nil
}

func (g *gatherer) readString(name string) string {
	b, err := fs.ReadFile(g.fs, strings.TrimPrefix(name, "/"))
	if err != nil {
		return ""
	}
	return string(b)
}

// ---- simple facts ----

func parseSystemdVersion(out string) int {
	line, _, _ := strings.Cut(out, "\n")
	f := strings.Fields(line)
	if len(f) >= 2 && f[0] == "systemd" {
		if n, err := strconv.Atoi(f[1]); err == nil {
			return n
		}
	}
	return 0
}

func parseCryptsetupVersion(out string) string {
	line, _, _ := strings.Cut(out, "\n")
	f := strings.Fields(line)
	if len(f) >= 2 && f[0] == "cryptsetup" {
		return f[1]
	}
	return ""
}

// parseMemTotal returns the MemTotal line of /proc/meminfo in bytes, 0 when
// it is missing or malformed.
func parseMemTotal(meminfo string) uint64 {
	for _, line := range strings.Split(meminfo, "\n") {
		rest, ok := strings.CutPrefix(line, "MemTotal:")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) != 2 || f[1] != "kB" {
			return 0
		}
		n, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil || n > (1<<64-1)/1024 {
			return 0
		}
		return n * 1024
	}
	return 0
}

func (g *gatherer) hasTPM2() Tristate {
	res, ok := g.run(runner.SystemdAnalyze, "has-tpm2")
	switch {
	case !ok:
		return Unknown
	case res.ExitCode == 0:
		return Yes
	case strings.HasPrefix(strings.TrimSpace(string(res.Stdout)), "no"):
		return No
	}
	return Unknown // "partial" or an unexpected failure
}

func (g *gatherer) secureBoot() Tristate {
	b, err := fs.ReadFile(g.fs, secureBootVar)
	if err != nil || len(b) < 5 { // 4 attribute bytes + 1 data byte
		return Unknown
	}
	switch b[len(b)-1] {
	case 1:
		return Yes
	case 0:
		return No
	}
	return Unknown
}

// ---- TPM dictionary-attack state ----

func (g *gatherer) lockout() *Lockout {
	vals := map[string]int64{}
	for _, cap := range []string{"properties-variable", "properties-fixed"} {
		out, ok := g.out(runner.Tpm2Getcap, cap)
		if !ok {
			continue
		}
		parseGetcap(out, vals)
		if has(vals, "TPM2_PT_LOCKOUT_COUNTER", "lockoutCounter") && has(vals, "TPM2_PT_MAX_AUTH_FAIL", "maxAuthFail") {
			break
		}
	}
	if !has(vals, "TPM2_PT_LOCKOUT_COUNTER", "lockoutCounter") || !has(vals, "TPM2_PT_MAX_AUTH_FAIL", "maxAuthFail") {
		return nil
	}
	return &Lockout{
		Counter:     int(first(vals, "TPM2_PT_LOCKOUT_COUNTER", "lockoutCounter")),
		MaxAuthFail: int(first(vals, "TPM2_PT_MAX_AUTH_FAIL", "maxAuthFail")),
		InLockout:   vals["inLockout"] != 0,
	}
}

func has(m map[string]int64, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func first(m map[string]int64, keys ...string) int64 {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			return v
		}
	}
	return 0
}

// parseGetcap reads tpm2_getcap YAML-ish output into vals. It accepts both
// "KEY: 0x3" and "KEY:\n  raw: 0x3\n  value: 3" layouts, and flag lines like
// "inLockout: 0".
func parseGetcap(out string, vals map[string]int64) {
	section := ""
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		if val == "" {
			section = key
			continue
		}
		n, err := strconv.ParseInt(val, 0, 64)
		if err != nil {
			continue
		}
		if key == "value" && section != "" {
			vals[section] = n
		} else if key != "raw" {
			vals[key] = n
		}
	}
}

// ---- platform ----

func (g *gatherer) osRelease() map[string]string {
	s := g.readString("etc/os-release")
	if s == "" {
		s = g.readString("usr/lib/os-release")
	}
	m := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		m[k] = unquote(v)
	}
	return m
}

func unquote(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		v = v[1 : len(v)-1]
	}
	return v
}

func detectPlatform(osr map[string]string, ostree, ublueDir bool) (string, bool) {
	fedora := osr["ID"] == "fedora"
	for _, id := range strings.Fields(osr["ID_LIKE"]) {
		fedora = fedora || id == "fedora"
	}
	platform := "generic"
	switch {
	case fedora && ostree:
		platform = "fedora-atomic"
	case fedora:
		platform = "fedora"
	}
	ublue := ublueDir
	for _, k := range []string{"ID", "ID_LIKE", "VARIANT", "VARIANT_ID", "IMAGE_ID"} {
		v := strings.ToLower(osr[k])
		for _, name := range []string{"aurora", "bluefin", "bazzite"} {
			ublue = ublue || strings.Contains(v, name)
		}
	}
	return platform, ublue
}

// ---- keymaps ----

func parseLocalectlX11Layout(out string) string { return parseLocalectlField(out, "X11 Layout") }

// parseLocalectlField returns the value of a "Key: value" line of
// `localectl status`; "n/a" and absence give "".
func parseLocalectlField(out, field string) string {
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(k) == field {
			v = strings.TrimSpace(v)
			if v == "n/a" {
				return ""
			}
			return v
		}
	}
	return ""
}

// cmdlineValue returns the value of the first key (in the given priority
// order) found on the kernel command line; the last occurrence of a key wins.
func cmdlineValue(cmdline string, keys ...string) string {
	for _, key := range keys {
		val := ""
		for _, w := range strings.Fields(cmdline) {
			if v, ok := strings.CutPrefix(w, key+"="); ok {
				val = v
			}
		}
		if val != "" {
			return val
		}
	}
	return ""
}

func cmdlineValues(cmdline, key string) []string {
	var vals []string
	for _, w := range strings.Fields(cmdline) {
		if v, ok := strings.CutPrefix(w, key+"="); ok {
			vals = append(vals, v)
		}
	}
	return vals
}

func parseKeymapConf(s string) string {
	val := ""
	for _, line := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && k == "KEYMAP" {
			val = unquote(v)
		}
	}
	return val
}

// ---- block devices ----

type lsblkNode struct {
	Name     string      `json:"name"`
	Path     string      `json:"path"`
	FSType   *string     `json:"fstype"`
	UUID     *string     `json:"uuid"`
	Type     string      `json:"type"`
	Children []lsblkNode `json:"children"`
}

func (g *gatherer) devices(cmdline string) []LUKSDevice {
	out, ok := g.out(runner.Lsblk, "-J", "-o", "NAME,PATH,FSTYPE,UUID,TYPE,MOUNTPOINTS")
	if !ok {
		return nil
	}
	var doc struct {
		Blockdevices []lsblkNode `json:"blockdevices"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil
	}
	rootUUIDs := rootLUKSUUIDs(cmdline)
	var devs []LUKSDevice
	var walk func(n lsblkNode)
	walk = func(n lsblkNode) {
		if n.FSType != nil && *n.FSType == "crypto_LUKS" {
			d := LUKSDevice{Path: n.Path}
			if n.UUID != nil {
				d.UUID = *n.UUID
				d.IsRoot = rootUUIDs[strings.ToLower(d.UUID)]
			}
			for _, c := range n.Children {
				if c.Type == "crypt" {
					d.Active, d.Mapper = true, c.Name
					break
				}
			}
			d.Version = g.luksVersion(n.Path)
			devs = append(devs, d)
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	for _, n := range doc.Blockdevices {
		walk(n)
	}
	return devs
}

// rootLUKSUUIDs collects UUIDs named by rd.luks.uuid= and rd.luks.name=.
func rootLUKSUUIDs(cmdline string) map[string]bool {
	m := map[string]bool{}
	add := func(u string) {
		u = strings.TrimPrefix(strings.ToLower(u), "luks-")
		if u != "" {
			m[u] = true
		}
	}
	for _, v := range cmdlineValues(cmdline, "rd.luks.uuid") {
		add(v)
	}
	for _, v := range cmdlineValues(cmdline, "rd.luks.name") {
		u, _, _ := strings.Cut(v, "=")
		add(u)
	}
	return m
}

func (g *gatherer) luksVersion(dev string) int {
	if !strings.HasPrefix(dev, "/dev/") {
		return 0
	}
	res, ok := g.run(runner.Cryptsetup, "isLuks", "--type", "luks2", dev)
	switch {
	case !ok:
		return 0
	case res.ExitCode == 0:
		return 2
	}
	return 1
}

// ---- deployments ----

type rpmOstreeDeployment struct {
	ID       string `json:"id"`
	OSName   string `json:"osname"`
	Checksum string `json:"checksum"`
	BootCsum string `json:"bootcsum"`
	Booted   bool   `json:"booted"`
	Staged   bool   `json:"staged"`
	Pinned   bool   `json:"pinned"`
}

func (g *gatherer) ostreeDeployments(cmdline string) []Deployment {
	out, ok := g.out(runner.RpmOstree, "status", "--json")
	if !ok {
		return nil
	}
	var doc struct {
		Deployments []rpmOstreeDeployment `json:"deployments"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil
	}
	bootedIdx := -1
	for i, d := range doc.Deployments {
		if d.Booted {
			bootedIdx = i
			break
		}
	}
	rollbackSet := false
	var deps []Deployment
	for i, rd := range doc.Deployments {
		d := Deployment{ID: rd.Checksum, Booted: rd.Booted, Staged: rd.Staged, Pinned: rd.Pinned}
		if d.ID == "" {
			d.ID = rd.ID
		}
		if bootedIdx >= 0 && i > bootedIdx && !rollbackSet && !rd.Booted && !rd.Staged {
			d.Rollback, rollbackSet = true, true
		}
		if csum := g.bootCsum(rd, cmdline); csum != "" && rd.OSName != "" {
			imgs, _ := fs.Glob(g.fs, "boot/ostree/"+rd.OSName+"-"+csum+"/initramfs-*.img")
			if len(imgs) > 0 {
				g.fillFromImage(&d, imgs[len(imgs)-1])
			}
		}
		deps = append(deps, d)
	}
	return deps
}

// bootCsum finds the ostree boot checksum of a deployment: from the JSON, from
// the ostree/boot.*/<os>/<bootcsum>/<serial> symlinks, or (booted only) from
// the ostree= kernel argument.
func (g *gatherer) bootCsum(rd rpmOstreeDeployment, cmdline string) string {
	if rd.BootCsum != "" {
		return rd.BootCsum
	}
	if rd.OSName != "" && rd.Checksum != "" {
		links, _ := fs.Glob(g.fs, "ostree/boot.*/"+rd.OSName+"/*/*")
		for _, l := range links {
			target, err := fs.ReadLink(g.fs, l)
			if err == nil && strings.HasPrefix(path.Base(target), rd.Checksum+".") {
				return path.Base(path.Dir(l))
			}
		}
	}
	if rd.Booted {
		// ostree=/ostree/boot.N/<os>/<bootcsum>/<serial>
		parts := strings.Split(strings.Trim(cmdlineValue(cmdline, "ostree"), "/"), "/")
		if len(parts) >= 5 && parts[0] == "ostree" {
			return parts[3]
		}
	}
	return ""
}

var (
	systemdLibRE = regexp.MustCompile(`libsystemd-(?:shared|core)-(\d+)`)
	// vconsoleRE finds etc/vconsole.conf as the file name at the end of an
	// lsinitrd listing line.
	vconsoleRE = regexp.MustCompile(`(?m)(?:^|\s)etc/vconsole\.conf\s*$`)
)

// fillFromImage inspects the initramfs image (path relative to the root, no
// leading slash) with lsinitrd. Failures leave the fields unknown.
func (g *gatherer) fillFromImage(d *Deployment, rel string) {
	img := "/" + rel
	out, ok := g.out(runner.Lsinitrd, img)
	if !ok {
		return // nothing is known about this initramfs
	}
	d.TPM2Support = No
	if strings.Contains(out, "libcryptsetup-token-systemd-tpm2.so") && strings.Contains(out, "libtss2-esys") {
		d.TPM2Support = Yes
	}
	if m := systemdLibRE.FindStringSubmatch(out); m != nil {
		d.SystemdVersion, _ = strconv.Atoi(m[1])
	}
	if !vconsoleRE.MatchString(out) {
		// No vconsole.conf in the image: the kernel default map ("us").
		d.KeymapKnown = true
		return
	}
	if conf, ok := g.out(runner.Lsinitrd, "-f", "etc/vconsole.conf", img); ok {
		d.Keymap = parseKeymapConf(conf)
		d.KeymapKnown = true
	}
}

// plainDeployment describes the single initramfs of a non-ostree system.
func (g *gatherer) plainDeployment() []Deployment {
	rel := strings.TrimSpace(g.readString("proc/sys/kernel/osrelease"))
	if rel == "" || strings.ContainsRune(rel, '/') {
		return nil
	}
	d := Deployment{ID: rel, Booted: true}
	if img := "boot/initramfs-" + rel + ".img"; g.exists(img) {
		g.fillFromImage(&d, img)
	}
	return []Deployment{d}
}
