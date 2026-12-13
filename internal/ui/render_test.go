package ui

import (
	"bytes"
	"context"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/status"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/sysconf"
)

const fixtureUUID = "11111111-2222-3333-4444-555555555555"

func ddRequest(d sysconf.Decision) plan.DataDiskAutoUnlock {
	return plan.DataDiskAutoUnlock{
		Disk:         probe.LUKSDevice{Path: "/dev/test", UUID: fixtureUUID, Version: 2},
		Crypttab:     d,
		CrypttabPath: "/etc/crypttab",
		KeysDir:      "/etc/cryptsetup-keys.d",
		Date:         "2026-12-13",
	}
}

// ddCaseB: an existing plain line without nofail (warned about).
func ddCaseB() sysconf.Decision {
	l := sysconf.ParseCrypttab([]byte("# data disk\nvault UUID=" + fixtureUUID + " none luks\n"))[1]
	return sysconf.Decision{Case: sysconf.CaseB, Name: "vault", Match: &l, NoNofail: true}
}

var update = flag.Bool("update", false, "rewrite golden files")

func fixture(t *testing.T, name string) *luks.Volume {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "luks", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	v, err := luks.Parse("/dev/test", "11111111-2222-3333-4444-555555555555", b)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name+".golden")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if string(want) != got {
		t.Fatalf("%s differs from golden:\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

var testFacts = probe.Facts{
	Platform: "fedora", SystemdVersion: 258, TPMPresent: probe.Yes, SecureBoot: probe.Yes,
	DesktopKeymap: "us", BootKeymap: "us", BootKeymapSource: probe.KeymapFromCmdline,
	Deployments: []probe.Deployment{{ID: "kernel-1", Booted: true, SystemdVersion: 258, TPM2Support: probe.Yes}},
}

func render(t *testing.T, req plan.Request, fixtureName string) string {
	t.Helper()
	p, err := plan.Build(req, fixture(t, fixtureName), testFacts)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	New(nil, &buf, false).RenderPlan(p)
	return buf.String()
}

func TestRenderPlanGolden(t *testing.T) {
	cases := []struct {
		name    string
		req     plan.Request
		fixture string
	}{
		{"passphrase-typed", plan.PassphraseChange{}, "password-only.json"},
		{"passphrase-generated", plan.PassphraseChange{Generate: true}, "password-only.json"},
		{"recovery-replace", plan.RecoveryAdd{Replace: true}, "password-recovery.json"},
		{"tpm-change-pin", plan.TPMEnroll{ChangePIN: true}, "password-tpm2-pin.json"},
		{"datadisk-case-a", ddRequest(sysconf.Decision{Case: sysconf.CaseA, Name: "luks-" + fixtureUUID}), "password-only.json"},
		{"datadisk-case-b", ddRequest(ddCaseB()), "password-recovery.json"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := render(t, c.req, c.fixture)
			golden(t, "plan-"+c.name, got)
			for _, must := range []string{"Key slots before:", "Key slots after (expected):", "Steps:", "$ /usr/"} {
				if !strings.Contains(got, must) {
					t.Errorf("missing %q", must)
				}
			}
			if strings.Contains(got, "\x1b[") {
				t.Error("plain rendering contains escape sequences")
			}
		})
	}
	// The point of no return is marked in words, not only by style.
	if !strings.Contains(render(t, plan.PassphraseChange{}, "password-only.json"), "POINT OF NO RETURN") {
		t.Error("point of no return not marked")
	}
}

func lineUI(t *testing.T, input string) (*UI, *bytes.Buffer) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString(input); err != nil {
		t.Fatal(err)
	}
	w.Close()
	t.Cleanup(func() { r.Close() })
	var out bytes.Buffer
	return New(r, &out, false), &out
}

func TestShowSecretWords(t *testing.T) {
	sec := []byte("shrug fence street keg truce subdued rupture seventh greeter")
	u, out := lineUI(t, string(sec)+"\n")
	if err := u.ShowSecret(context.Background(), "x", sec); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if !strings.Contains(s, string(sec)) || !strings.Contains(s, "single spaces") {
		t.Fatalf("words not shown as-is with their rule:\n%s", s)
	}
}

func TestShowSecretLineMode(t *testing.T) {
	sec := []byte("kfthrxvbpdnesgcujtkxbhvrnfpd")
	u, out := lineUI(t, "wrong\n"+string(sec)+"\n")
	u.SecretStyle = StyleLetters
	if err := u.ShowSecret(context.Background(), "new disk passphrase", sec); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{"kfth rxvb pdne sgcu jtkx bhvr nfpd", "scrollback", "screen reader", "letters only", "does not match"} {
		if !strings.Contains(s, want) {
			t.Errorf("output lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "\x1b[?1049") {
		t.Error("line mode must not use the alternate screen")
	}
}

func TestShowSecretGivesUpAfterThreeTries(t *testing.T) {
	u, _ := lineUI(t, "a\nb\nc\nd\n")
	if err := u.ShowSecret(context.Background(), "x", []byte("abcd")); err == nil {
		t.Fatal("want error after 3 wrong tries")
	}
}

func TestShowSecretRichLeavesAltScreen(t *testing.T) {
	u, out := lineUI(t, "x\ny\nz\n")
	u.Rich = true
	u.SecretStyle = StyleLetters
	if err := u.ShowSecret(context.Background(), "x", []byte("abcd")); err == nil {
		t.Fatal("want error")
	}
	s := out.String()
	on, off := strings.Index(s, altScreenOn), strings.LastIndex(s, altScreenOff)
	if on < 0 || off < on {
		t.Fatalf("alternate screen not entered and left: %q", s)
	}
	if strings.Contains(s[off:], "abcd") {
		t.Error("secret visible after leaving the alternate screen")
	}
}

func TestConfirmLineMode(t *testing.T) {
	for in, want := range map[string]bool{"yes\n": true, "y\n": false, "": false, "no\n": false} {
		u, _ := lineUI(t, in)
		got, err := u.ConfirmPlan(context.Background())
		if err != nil || got != want {
			t.Errorf("%q: got %v, %v", in, got, err)
		}
	}
}

func TestBannerIsUnmistakable(t *testing.T) {
	var buf bytes.Buffer
	New(nil, &buf, false).Banner("your CURRENT disk passphrase")
	if !strings.Contains(buf.String(), "NEXT PROMPT") || !strings.Contains(buf.String(), "your CURRENT disk passphrase") {
		t.Fatal(buf.String())
	}
}

// statusReport is a two-volume report with findings and an intent record.
func statusReport(t *testing.T) status.Report {
	t.Helper()
	sys := fixture(t, "password-tpm2-pin.json")
	data := fixture(t, "password-only.json")
	vols := []status.Volume{
		{Device: "/dev/sys", Root: true, Vol: sys, Dev: &probe.LUKSDevice{Path: "/dev/sys", Version: 2, IsRoot: true, Mapper: "luks-sys"}},
		{Device: "/dev/data", Vol: data, Dev: &probe.LUKSDevice{Path: "/dev/data", Version: 2}},
		{Device: "/dev/bad", Err: "luksDump failed", Dev: &probe.LUKSDevice{Path: "/dev/bad", Version: 2}},
	}
	return status.NewReport(testFacts, vols, nil)
}

func TestRenderStatusGolden(t *testing.T) {
	var buf bytes.Buffer
	New(nil, &buf, false).RenderStatus(statusReport(t))
	golden(t, "status", buf.String())
}
