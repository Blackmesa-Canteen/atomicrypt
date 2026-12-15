package probe

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
)

// fakeRunner answers commands from a map keyed by "path arg arg...". Unknown
// commands fail to start, like a missing binary.
type fakeRunner struct {
	answers map[string]runner.Result
	calls   []runner.Cmd
}

func (f *fakeRunner) Run(_ context.Context, c runner.Cmd) (runner.Result, error) {
	f.calls = append(f.calls, c)
	key := strings.Join(append([]string{c.Path}, c.Args...), " ")
	if r, ok := f.answers[key]; ok {
		return r, nil
	}
	return runner.Result{}, errors.New("fake: no such program: " + key)
}

func td(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var exitRE = regexp.MustCompile(`(?m)\nexit=(\d+)\s*$`)

// capture builds a Result from a captured file; a trailing "exit=N" line sets the exit code.
func capture(t *testing.T, name string) runner.Result {
	s := td(t, name)
	res := runner.Result{}
	if m := exitRE.FindStringSubmatch(s); m != nil {
		res.ExitCode, _ = strconv.Atoi(m[1])
		s = s[:len(s)-len(m[0])] + "\n"
	}
	res.Stdout = []byte(s)
	return res
}

func out(s string) runner.Result { return runner.Result{Stdout: []byte(s)} }

const (
	bootedSum   = "4a4c311cd8608f0de1226e222d42ee432a95f13ada1df588ab240c365c0eb46f"
	stagedSum   = "ed26bde0f158f4ef656ff1028c38f39f7867d89bf8e87c28c0770e6d80170345"
	rollbackSum = "ba394807908f15cbd873e1df8b068b1d2fbd2bca152f08ea47366f9b0abe642d"
	bootedBoot  = "e188a39d3baf4b8e4f1827a7c49910d4ec76039979c5ddccc84fdb7305332cb1"
	rollBoot    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	rootUUID    = "11110000-0000-0000-0000-000000000002"
)

func lsinitrdListing(systemd string, tpm, vconsole bool) string {
	s := "Image: x: 30M\n========\n-rw-r--r--   1 root     root      4022 Dec  6 12:00 usr/lib/systemd/libsystemd-shared-" + systemd + ".so\n"
	if tpm {
		s += "usr/lib64/cryptsetup/libcryptsetup-token-systemd-tpm2.so\nusr/lib64/libtss2-esys.so.0\n"
	}
	if vconsole {
		s += "-rw-r--r--   1 root     root        17 Dec  6 12:00 etc/vconsole.conf\n"
	}
	// Look-alike names must not count as the file.
	s += "usr/share/doc/etc/vconsole.conf.example\n"
	return s
}

func auroraSetup(t *testing.T) (*fakeRunner, fstest.MapFS) {
	t.Helper()
	img := func(csum string) string {
		return "/boot/ostree/default-" + csum + "/initramfs-7.3.4-300.fc45.x86_64.img"
	}
	fr := &fakeRunner{answers: map[string]runner.Result{
		runner.Systemctl + " --version":                                capture(t, "aurora/systemctl-version.txt"),
		runner.Cryptsetup + " --version":                               capture(t, "aurora/cryptsetup-version.txt"),
		runner.SystemdAnalyze + " has-tpm2":                            capture(t, "aurora/has-tpm2.txt"),
		runner.Localectl + " status":                                   capture(t, "aurora/localectl.txt"),
		runner.Lsblk + " -J -o NAME,PATH,FSTYPE,UUID,TYPE,MOUNTPOINTS": capture(t, "aurora/lsblk.json"),
		runner.Cryptsetup + " isLuks --type luks2 /dev/nvme0n1p3":      {ExitCode: 0},
		runner.RpmOstree + " status --json":                            capture(t, "aurora/rpm-ostree-status.json"),
		runner.Tpm2Getcap + " properties-variable":                     capture(t, "swtpm/getcap-properties-variable.txt"),
		runner.Lsinitrd + " " + img(bootedBoot):                        out(lsinitrdListing("262", true, true)),
		runner.Lsinitrd + " -f etc/vconsole.conf " + img(bootedBoot):   out("KEYMAP=\"us\"\n"),
		runner.Lsinitrd + " " + img(rollBoot):                          out(lsinitrdListing("259", false, false)),
		runner.Lsinitrd + " -f etc/vconsole.conf " + img(rollBoot):     {ExitCode: 1},
	}}
	link := func(boot, sum string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte("../../../deploy/default/deploy/" + sum + ".0"), Mode: fs.ModeSymlink}
	}
	fsys := fstest.MapFS{
		"run/ostree-booted": {},
		"etc/os-release":    {Data: []byte(td(t, "aurora/os-release"))},
		"proc/cmdline":      {Data: []byte(td(t, "aurora/cmdline"))},
		"proc/meminfo":      {Data: []byte("MemTotal:        3995384 kB\nMemFree:          812344 kB\n")},
		"sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c":   {Data: []byte{7, 0, 0, 0, 1}},
		"ostree/boot.0/default/" + bootedBoot + "/0":                                 link(bootedBoot, bootedSum),
		"ostree/boot.0/default/" + rollBoot + "/0":                                   link(rollBoot, rollbackSum),
		"boot/ostree/default-" + bootedBoot + "/initramfs-7.3.4-300.fc45.x86_64.img": {},
		"boot/ostree/default-" + rollBoot + "/initramfs-7.3.4-300.fc45.x86_64.img":   {},
	}
	return fr, fsys
}

func TestGatherAurora(t *testing.T) {
	geteuid = func() int { return 0 }
	t.Cleanup(func() { geteuid = os.Geteuid })
	fr, fsys := auroraSetup(t)

	f, err := GatherWith(context.Background(), fr, fsys)
	if err != nil {
		t.Fatal(err)
	}
	if f.InContainer || !f.IsRoot {
		t.Errorf("container/root: %+v", f)
	}
	if f.SystemdVersion != 262 || f.CryptsetupVersion != "2.8.9" {
		t.Errorf("versions: %d %q", f.SystemdVersion, f.CryptsetupVersion)
	}
	if f.TPMPresent != Yes || f.SecureBoot != Yes {
		t.Errorf("tpm/secureboot: %v %v", f.TPMPresent, f.SecureBoot)
	}
	if f.Lockout == nil || f.Lockout.Counter != 0 || f.Lockout.MaxAuthFail != 3 || f.Lockout.InLockout || f.Lockout.Remaining() != 3 {
		t.Errorf("lockout: %+v", f.Lockout)
	}
	if f.Platform != "fedora-atomic" || !f.UBlue {
		t.Errorf("platform: %q ublue=%v", f.Platform, f.UBlue)
	}
	if f.MemTotalBytes != 3995384*1024 {
		t.Errorf("MemTotalBytes %d", f.MemTotalBytes)
	}
	if f.DesktopKeymap != "us" || f.BootKeymap != "us" || f.BootKeymapSource != KeymapFromCmdline {
		t.Errorf("keymaps: %q %q", f.DesktopKeymap, f.BootKeymap)
	}

	if len(f.Devices) != 1 {
		t.Fatalf("devices: %+v", f.Devices)
	}
	d := f.Devices[0]
	if d.Path != "/dev/nvme0n1p3" || d.UUID != rootUUID || d.Version != 2 || !d.Active ||
		d.Mapper != "luks-"+rootUUID || !d.IsRoot {
		t.Errorf("device: %+v", d)
	}

	if len(f.Deployments) != 3 {
		t.Fatalf("deployments: %+v", f.Deployments)
	}
	staged, booted, rb := f.Deployments[0], f.Deployments[1], f.Deployments[2]
	if !staged.Staged || staged.ID != stagedSum || staged.TPM2Support != Unknown || staged.Rollback {
		t.Errorf("staged: %+v", staged)
	}
	if staged.KeymapKnown || staged.Keymap != "" {
		t.Errorf("staged initramfs was not inspected, keymap must be unknown: %+v", staged)
	}
	if !booted.Booted || booted.ID != bootedSum || booted.Rollback || booted.TPM2Support != Yes ||
		booted.SystemdVersion != 262 || booted.Keymap != "us" || !booted.KeymapKnown {
		t.Errorf("booted: %+v", booted)
	}
	if !rb.Rollback || rb.ID != rollbackSum || rb.TPM2Support != No || rb.SystemdVersion != 259 || rb.Keymap != "" || !rb.KeymapKnown {
		t.Errorf("rollback: %+v", rb)
	}

	for _, c := range fr.calls {
		if c.Stdin != runner.StdinNull || c.Secret != nil || !filepath.IsAbs(c.Path) {
			t.Errorf("unsafe call: %+v", c)
		}
	}
}

func TestGatherDegradesToUnknown(t *testing.T) {
	geteuid = func() int { return 1000 }
	t.Cleanup(func() { geteuid = os.Geteuid })
	f, err := GatherWith(context.Background(), &fakeRunner{}, fstest.MapFS{})
	if err != nil {
		t.Fatal(err)
	}
	if f.IsRoot || f.TPMPresent != Unknown || f.SecureBoot != Unknown || f.Lockout != nil ||
		f.Platform != "generic" || f.UBlue || f.SystemdVersion != 0 || len(f.Devices) != 0 || len(f.Deployments) != 0 || f.MemTotalBytes != 0 {
		t.Errorf("not unknown: %+v", f)
	}
}

func TestGatherContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := GatherWith(ctx, &fakeRunner{}, fstest.MapFS{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestHasTPM2(t *testing.T) {
	key := runner.SystemdAnalyze + " has-tpm2"
	cases := []struct {
		res  runner.Result
		want Tristate
	}{
		{runner.Result{ExitCode: 0, Stdout: []byte("yes\n")}, Yes},
		{runner.Result{ExitCode: 1, Stdout: []byte("no\n-firmware\n")}, No},
		{runner.Result{ExitCode: 1, Stdout: []byte("partial\n")}, Unknown},
	}
	for _, c := range cases {
		g := &gatherer{ctx: context.Background(), r: &fakeRunner{answers: map[string]runner.Result{key: c.res}}}
		if got := g.hasTPM2(); got != c.want {
			t.Errorf("%q: %v, want %v", c.res.Stdout, got, c.want)
		}
	}
}

func TestSecureBoot(t *testing.T) {
	for _, c := range []struct {
		data []byte
		want Tristate
	}{{[]byte{6, 0, 0, 0, 0}, No}, {[]byte{6, 0, 0, 0, 1}, Yes}, {[]byte{1}, Unknown}, {nil, Unknown}} {
		g := &gatherer{fs: fstest.MapFS{secureBootVar: {Data: c.data}}}
		if got := g.secureBoot(); got != c.want {
			t.Errorf("%v: %v want %v", c.data, got, c.want)
		}
	}
}

func TestLockoutFormats(t *testing.T) {
	yamlOut := "TPM2_PT_PERMANENT:\n  inLockout: 1\nTPM2_PT_LOCKOUT_COUNTER:\n  raw: 0x2\n  value: 2\nTPM2_PT_MAX_AUTH_FAIL:\n  raw: 0x20\n  value: 32\n"
	g := &gatherer{ctx: context.Background(), r: &fakeRunner{answers: map[string]runner.Result{
		runner.Tpm2Getcap + " properties-variable": out(yamlOut),
	}}}
	l := g.lockout()
	if l == nil || l.Counter != 2 || l.MaxAuthFail != 32 || !l.InLockout || l.Remaining() != 30 {
		t.Fatalf("yaml layout: %+v", l)
	}

	// TPM2_PT_MAX_AUTH_FAIL only in properties-fixed, the counter only in
	// properties-variable.
	g = &gatherer{ctx: context.Background(), r: &fakeRunner{answers: map[string]runner.Result{
		runner.Tpm2Getcap + " properties-variable": out("lockoutCounter: 1\n"),
		runner.Tpm2Getcap + " properties-fixed":    out("TPM2_PT_MAX_AUTH_FAIL: 0x20\n"),
	}}}
	if l := g.lockout(); l == nil || l.Counter != 1 || l.MaxAuthFail != 32 {
		t.Fatalf("split layout: %+v", l)
	}

	g = &gatherer{ctx: context.Background(), r: &fakeRunner{answers: map[string]runner.Result{
		runner.Tpm2Getcap + " properties-variable": out("garbage\n"),
	}}}
	if g.lockout() != nil {
		t.Fatal("garbage should give nil")
	}
}

func TestPlatform(t *testing.T) {
	cases := []struct {
		osr      map[string]string
		ostree   bool
		dir      bool
		platform string
		ublue    bool
	}{
		{map[string]string{"ID": "fedora"}, true, false, "fedora-atomic", false},
		{map[string]string{"ID": "fedora"}, false, false, "fedora", false},
		{map[string]string{"ID": "ubuntu", "ID_LIKE": "debian"}, false, false, "generic", false},
		{map[string]string{"ID": "ubuntu"}, true, false, "generic", false},
		{map[string]string{"ID": "bazzite", "ID_LIKE": "fedora"}, true, false, "fedora-atomic", true},
		{map[string]string{"ID": "fedora", "VARIANT": "Bluefin"}, true, false, "fedora-atomic", true},
		{map[string]string{"ID": "fedora"}, true, true, "fedora-atomic", true},
	}
	for i, c := range cases {
		p, u := detectPlatform(c.osr, c.ostree, c.dir)
		if p != c.platform || u != c.ublue {
			t.Errorf("case %d: %q %v", i, p, u)
		}
	}
}

func TestKeymapSources(t *testing.T) {
	run := func(files fstest.MapFS) (string, string) {
		f, _ := GatherWith(context.Background(), &fakeRunner{}, files)
		return f.BootKeymap, f.BootKeymapSource
	}
	if got, src := run(fstest.MapFS{"proc/cmdline": {Data: []byte("quiet vconsole.keymap=de rd.vconsole.keymap=fr\n")}}); got != "fr" || src != KeymapFromCmdline {
		t.Errorf("rd. wins: %q %q", got, src)
	}
	if got, src := run(fstest.MapFS{"proc/cmdline": {Data: []byte("quiet\n")}, "etc/vconsole.conf": {Data: []byte("# c\nKEYMAP=\"de-nodeadkeys\"\nFONT=x\n")}}); got != "de-nodeadkeys" || src != KeymapFromVconsole {
		t.Errorf("vconsole.conf: %q %q", got, src)
	}
	if got, src := run(fstest.MapFS{}); got != "" || src != "" {
		t.Errorf("none: %q %q", got, src)
	}
	if got := parseLocalectlX11Layout("   X11 Layout: n/a\n"); got != "" {
		t.Errorf("n/a: %q", got)
	}
	// localectl output is the same in the C.UTF-8 locale the runner uses.
	lc := "System Locale: LANG=C.UTF-8\n    VC Keymap: de-nodeadkeys\n   X11 Layout: de,us\n  X11 Variant: nodeadkeys,\n"
	if parseLocalectlX11Layout(lc) != "de,us" || parseLocalectlField(lc, "X11 Variant") != "nodeadkeys," {
		t.Errorf("localectl fields")
	}
}

func TestRootLUKSMatching(t *testing.T) {
	m := rootLUKSUUIDs("rd.luks.uuid=luks-ABC rd.luks.name=def=cryptroot rd.luks.uuid=ghi")
	for _, u := range []string{"abc", "def", "ghi"} {
		if !m[u] {
			t.Errorf("missing %s: %v", u, m)
		}
	}
}

func TestLuksVersionAndInactive(t *testing.T) {
	lsblk := `{"blockdevices":[{"name":"sda1","path":"/dev/sda1","fstype":"crypto_LUKS","uuid":"U1","type":"part","children":[]}]}`
	fr := &fakeRunner{answers: map[string]runner.Result{
		runner.Lsblk + " -J -o NAME,PATH,FSTYPE,UUID,TYPE,MOUNTPOINTS": out(lsblk),
		runner.Cryptsetup + " isLuks --type luks2 /dev/sda1":           {ExitCode: 1},
	}}
	f, _ := GatherWith(context.Background(), fr, fstest.MapFS{})
	if len(f.Devices) != 1 || f.Devices[0].Version != 1 || f.Devices[0].Active || f.Devices[0].IsRoot {
		t.Fatalf("%+v", f.Devices)
	}
}

func TestNonOstreeDeployment(t *testing.T) {
	img := "boot/initramfs-6.1.0.img"
	fr := &fakeRunner{answers: map[string]runner.Result{
		runner.Lsinitrd + " /" + img:                      out(lsinitrdListing("255", true, true)),
		runner.Lsinitrd + " -f etc/vconsole.conf /" + img: out("KEYMAP=de\n"),
	}}
	fsys := fstest.MapFS{
		"etc/os-release":            {Data: []byte("ID=fedora\n")},
		"proc/sys/kernel/osrelease": {Data: []byte("6.1.0\n")},
		img:                         {},
		"boot/initramfs-other.img":  {},
	}
	f, err := GatherWith(context.Background(), fr, fsys)
	if err != nil {
		t.Fatal(err)
	}
	if f.Platform != "fedora" || len(f.Deployments) != 1 {
		t.Fatalf("%+v", f)
	}
	d := f.Deployments[0]
	if d.ID != "6.1.0" || !d.Booted || d.TPM2Support != Yes || d.SystemdVersion != 255 || d.Keymap != "de" || !d.KeymapKnown {
		t.Errorf("%+v", d)
	}
}

func TestInitramfsKeymapKnown(t *testing.T) {
	img := "boot/initramfs-6.1.0.img"
	for _, tc := range []struct {
		name    string
		answers map[string]runner.Result
		keymap  string
		known   bool
	}{
		{"no vconsole.conf means us", map[string]runner.Result{
			runner.Lsinitrd + " /" + img: out(lsinitrdListing("262", true, false)),
		}, "", true},
		{"vconsole.conf without KEYMAP", map[string]runner.Result{
			runner.Lsinitrd + " /" + img:                      out(lsinitrdListing("262", true, true)),
			runner.Lsinitrd + " -f etc/vconsole.conf /" + img: out("FONT=eurlatgr\n"),
		}, "", true},
		{"vconsole.conf unreadable", map[string]runner.Result{
			runner.Lsinitrd + " /" + img:                      out(lsinitrdListing("262", true, true)),
			runner.Lsinitrd + " -f etc/vconsole.conf /" + img: {ExitCode: 1},
		}, "", false},
		{"listing fails", map[string]runner.Result{
			runner.Lsinitrd + " /" + img: {ExitCode: 1},
		}, "", false},
		{"lsinitrd missing", map[string]runner.Result{}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fsys := fstest.MapFS{"proc/sys/kernel/osrelease": {Data: []byte("6.1.0\n")}, img: {}}
			f, err := GatherWith(context.Background(), &fakeRunner{answers: tc.answers}, fsys)
			if err != nil || len(f.Deployments) != 1 {
				t.Fatalf("%+v %v", f, err)
			}
			if d := f.Deployments[0]; d.Keymap != tc.keymap || d.KeymapKnown != tc.known {
				t.Errorf("%+v", d)
			}
		})
	}
}

func TestOstreeBootCsumFromCmdlineAndJSON(t *testing.T) {
	g := &gatherer{fs: fstest.MapFS{}}
	rd := rpmOstreeDeployment{OSName: "default", Checksum: "c", Booted: true}
	if got := g.bootCsum(rd, "ostree=/ostree/boot.1/default/BC/0 x"); got != "BC" {
		t.Errorf("cmdline: %q", got)
	}
	rd.BootCsum = "JSON"
	if got := g.bootCsum(rd, ""); got != "JSON" {
		t.Errorf("json: %q", got)
	}
	if got := g.bootCsum(rpmOstreeDeployment{OSName: "default", Checksum: "c"}, "ostree=/ostree/boot.1/default/BC/0"); got != "" {
		t.Errorf("non-booted must not use cmdline: %q", got)
	}
}

func TestReadVolumeJSON(t *testing.T) {
	key := runner.Cryptsetup + " luksDump --dump-json-metadata /dev/x"
	fr := &fakeRunner{answers: map[string]runner.Result{key: out(`{"keyslots":{}}`)}}
	b, err := ReadVolumeJSON(context.Background(), fr, "/dev/x")
	if err != nil || string(b) != `{"keyslots":{}}` {
		t.Fatalf("%q %v", b, err)
	}
	fr.answers[key] = runner.Result{ExitCode: 1, Stderr: []byte("Device /dev/x is not a valid LUKS device.\n")}
	if _, err := ReadVolumeJSON(context.Background(), fr, "/dev/x"); err == nil || !strings.Contains(err.Error(), "not a valid LUKS device") {
		t.Fatalf("err = %v", err)
	}
	if _, err := ReadVolumeJSON(context.Background(), fr, "--help"); err == nil {
		t.Fatal("option-looking device accepted")
	}
	if _, err := ReadVolumeJSON(context.Background(), &fakeRunner{}, "/dev/y"); err == nil {
		t.Fatal("start failure must be an error")
	}
}

func TestParseMemTotal(t *testing.T) {
	for in, want := range map[string]uint64{
		"MemTotal:       16290112 kB\nMemFree: 1 kB\n": 16290112 * 1024,
		"MemFree: 1 kB\nMemTotal: 4194304 kB":          4 << 30,
		"":                                             0,
		"MemTotal: 12 MB\n":                            0,
		"MemTotal: lots kB\n":                          0,
		"MemTotal:\n":                                  0,
		"MemTotal: 18446744073709551615 kB\n":          0,
		"SwapTotal: 8 kB\n":                            0,
	} {
		if got := parseMemTotal(in); got != want {
			t.Errorf("%q: %d, want %d", in, got, want)
		}
	}
}
