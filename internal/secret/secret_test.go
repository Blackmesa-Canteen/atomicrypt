package secret

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFormat(t *testing.T) {
	re := regexp.MustCompile(`^[` + Alphabet + `]{4}(-[` + Alphabet + `]{4}){6}$`)
	for i := 0; i < 200; i++ {
		p, err := GeneratePassphrase()
		if err != nil {
			t.Fatal(err)
		}
		if len(p) != 34 || !re.Match(p) {
			t.Fatalf("bad passphrase %q", p)
		}
	}
}

func TestDistribution(t *testing.T) {
	const n = 20000 // passphrases; 28 symbols each
	counts := map[byte]int{}
	total := 0
	for i := 0; i < n; i++ {
		p, _ := GeneratePassphrase()
		for _, c := range p {
			if c != '-' {
				counts[c]++
				total++
			}
		}
	}
	if len(counts) != len(Alphabet) {
		t.Fatalf("only %d symbols seen", len(counts))
	}
	exp := float64(total) / float64(len(Alphabet))
	chi := 0.0
	for i := 0; i < len(Alphabet); i++ {
		d := float64(counts[Alphabet[i]]) - exp
		chi += d * d / exp
	}
	// 16 degrees of freedom: p=0.999999 is about 45; use a loose bound.
	if chi > 60 {
		t.Fatalf("chi-square %.1f too high", chi)
	}
}

func TestNoRepeats(t *testing.T) {
	prev, _ := GeneratePassphrase()
	for i := 0; i < 100; i++ {
		p, _ := GeneratePassphrase()
		if bytes.Equal(prev, p) {
			t.Fatal("consecutive passphrases equal")
		}
		prev = p
	}
}

func TestZero(t *testing.T) {
	b := []byte("secret")
	Zero(b)
	if !bytes.Equal(b, make([]byte, 6)) {
		t.Fatal(b)
	}
	Zero(nil)
}

const hardenEnv = "ATOMICRYPT_TEST_HARDEN"

func TestHardenHelper(t *testing.T) {
	if os.Getenv(hardenEnv) != "1" {
		t.Skip("helper for TestHarden")
	}
	warns, err := Harden()
	if err != nil {
		fmt.Println("ERR", err)
		os.Exit(1)
	}
	d, _ := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	var rl unix.Rlimit
	_ = unix.Getrlimit(unix.RLIMIT_CORE, &rl)
	um := unix.Umask(0o077)
	fmt.Printf("RESULT dumpable=%d core=%d/%d umask=%03o warnings=%d\n", d, rl.Cur, rl.Max, um, len(warns))
	for _, w := range warns {
		fmt.Println("WARN", w)
	}
}

func TestHarden(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHardenHelper$", "-test.v")
	cmd.Env = append(os.Environ(), hardenEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "RESULT dumpable=0 core=0/0 umask=077") {
		t.Fatalf("unexpected output:\n%s", out)
	}
	if strings.Contains(string(out), "WARN") {
		t.Logf("mlockall warning (non-fatal): %s", out)
	}
}
