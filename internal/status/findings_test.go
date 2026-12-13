package status

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/execute"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
)

func vol(t *testing.T, name string, root bool) Volume {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "luks", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	v, err := luks.Parse("/dev/x", "uuid", b)
	if err != nil {
		t.Fatal(err)
	}
	return Volume{Device: "/dev/x", Root: root, Vol: v}
}

func codes(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Code)
	}
	slices.Sort(out)
	return out
}

func want(t *testing.T, got []Finding, expect ...string) {
	t.Helper()
	slices.Sort(expect)
	if !slices.Equal(codes(got), expect) {
		t.Fatalf("findings %v, want %v", codes(got), expect)
	}
}

func TestPasswordOnly(t *testing.T) {
	got := Findings(probe.Facts{}, []Volume{vol(t, "password-only.json", false)}, nil)
	want(t, got, NoRecovery, SingleHuman)
}

func TestHealthyHasNoFindings(t *testing.T) {
	// password + recovery + TPM2 with PIN on allowlisted PCRs.
	got := Findings(probe.Facts{SecureBoot: probe.Yes}, []Volume{vol(t, "password-tpm2-pin-recovery.json", true)}, nil)
	for _, c := range codes(got) {
		if c == NoRecovery || c == SingleHuman || c == TPM2NoPIN {
			t.Fatalf("unexpected %s in %v", c, codes(got))
		}
	}
}

func TestTPM2WithoutPIN(t *testing.T) {
	got := Findings(probe.Facts{}, []Volume{vol(t, "password-tpm2-nopin.json", false)}, nil)
	if !slices.Contains(codes(got), TPM2NoPIN) {
		t.Fatalf("got %v", codes(got))
	}
}

func TestPCRFindings(t *testing.T) {
	v := vol(t, "password-tpm2-pin.json", false)
	v.Vol.Tokens[0].TPM2.PCRs = []int{4, 7}
	got := Findings(probe.Facts{SecureBoot: probe.No}, []Volume{v}, nil)
	c := codes(got)
	if !slices.Contains(c, PCR7NoSecureBoot) || !slices.Contains(c, PCROutside) {
		t.Fatalf("got %v", c)
	}
	for _, f := range got {
		if f.Code == PCROutside && !slices.Equal(f.Params[1:], []string{"4"}) {
			t.Fatalf("params %v", f.Params)
		}
	}
	// Secure Boot unknown: no PCR 7 finding.
	if slices.Contains(codes(Findings(probe.Facts{}, []Volume{v}, nil)), PCR7NoSecureBoot) {
		t.Fatal("PCR 7 finding without Secure Boot being off")
	}
}

func TestKeymapAndLockout(t *testing.T) {
	f := probe.Facts{DesktopKeymap: "de", BootKeymap: "us", BootKeymapSource: probe.KeymapFromCmdline, Lockout: &probe.Lockout{Counter: 2, MaxAuthFail: 32}}
	want(t, Findings(f, nil, nil), KeymapDiffers, LockoutCounter)
	f = probe.Facts{DesktopKeymap: "US", BootKeymap: "us", BootKeymapSource: probe.KeymapFromCmdline, Lockout: &probe.Lockout{}}
	want(t, Findings(f, nil, nil))
}

func TestDeploymentFindings(t *testing.T) {
	tpm := vol(t, "password-tpm2-pin.json", true)
	f := probe.Facts{Deployments: []probe.Deployment{
		{ID: "a", Booted: true, TPM2Support: probe.Yes, SystemdVersion: 258},
		{ID: "b", Staged: true, TPM2Support: probe.No},
		{ID: "c", Rollback: true, TPM2Support: probe.No}, // rollback: not booted or staged
	}}
	got := Findings(f, []Volume{tpm}, nil)
	n := 0
	for _, x := range got {
		if x.Code == DeploymentNoTPM2 {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("want one deployment finding, got %v", codes(got))
	}
	// Not the root volume: no deployment finding.
	tpm.Root = false
	if slices.Contains(codes(Findings(f, []Volume{tpm}, nil)), DeploymentNoTPM2) {
		t.Fatal("deployment finding on a non-root volume")
	}
}

func TestArgon2idWithOldSystemd(t *testing.T) {
	v := vol(t, "synthetic-argon2id-pin.json", false)
	f := probe.Facts{Deployments: []probe.Deployment{{ID: "old", Rollback: true, SystemdVersion: 256}, {ID: "unknown"}}}
	got := Findings(f, []Volume{v}, nil)
	if !slices.Contains(codes(got), Argon2idOldSD) {
		t.Fatalf("got %v", codes(got))
	}
	f.Deployments = []probe.Deployment{{ID: "new", SystemdVersion: 262}}
	if slices.Contains(codes(Findings(f, []Volume{v}, nil)), Argon2idOldSD) {
		t.Fatal("finding with systemd 262")
	}
}

func TestUnsupportedPolicyTokens(t *testing.T) {
	for _, n := range []string{"synthetic-pcrlock.json", "synthetic-signed-policy.json"} {
		got := Findings(probe.Facts{}, []Volume{vol(t, n, false)}, nil)
		if !slices.Contains(codes(got), UnsupportedToken) {
			t.Errorf("%s: got %v", n, codes(got))
		}
	}
}

func TestIntentRecord(t *testing.T) {
	got := Findings(probe.Facts{}, nil, &execute.Intent{Op: "passphrase-change", Device: "/dev/x", StepID: "verify"})
	want(t, got, IntentPresent)
	if got[0].Severity != Crit {
		t.Fatal("intent record must be critical")
	}
}

func TestUnreadableVolumeSkipped(t *testing.T) {
	want(t, Findings(probe.Facts{}, []Volume{{Device: "/dev/x", Err: "boom"}}, nil))
}
