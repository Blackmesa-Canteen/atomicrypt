package secret

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestGenerateLetters(t *testing.T) {
	re := regexp.MustCompile(`^[` + Alphabet + `]{28}$`)
	for i := 0; i < 200; i++ {
		p, err := GenerateLetters()
		if err != nil {
			t.Fatal(err)
		}
		if len(p) != Length || Length != 28 || !re.Match(p) {
			t.Fatalf("bad passphrase %q", p)
		}
	}
	if p, err := GeneratePassphrase(); err != nil || len(p) != Length {
		t.Fatalf("alias: %q %v", p, err)
	}
}

func TestFormat(t *testing.T) {
	in := []byte("kfthrxvbpdnesgcujtkxbhvrnfpd")
	if got := string(Format(in)); got != "kfth rxvb pdne sgcu jtkx bhvr nfpd" {
		t.Fatalf("Format = %q", got)
	}
	if string(in) != "kfthrxvbpdnesgcujtkxbhvrnfpd" {
		t.Fatal("Format modified its input")
	}
	if got := string(Format([]byte("brunch verse"))); got != "brunch verse" {
		t.Fatalf("words secret reformatted: %q", got)
	}
	if got := Format(nil); len(got) != 0 {
		t.Fatalf("Format(nil) = %q", got)
	}
}

func TestGenerateWords(t *testing.T) {
	inList := map[string]bool{}
	for _, w := range words {
		inList[w] = true
	}
	for i := 0; i < 200; i++ {
		p, err := GenerateWords()
		if err != nil {
			t.Fatal(err)
		}
		ws := strings.Split(string(p), " ")
		if len(ws) != WordCount || WordCount != 9 {
			t.Fatalf("bad passphrase %q", p)
		}
		for _, w := range ws {
			if !inList[w] {
				t.Fatalf("word %q not in the list (%q)", w, p)
			}
		}
	}
}

func TestWordList(t *testing.T) {
	if len(words) != 408 {
		t.Fatalf("%d words", len(words))
	}
	re := regexp.MustCompile(`^[` + Alphabet + `]+$`)
	seen := map[string]bool{}
	for _, w := range words {
		if !re.MatchString(w) || seen[w] {
			t.Fatalf("bad or duplicate word %q", w)
		}
		seen[w] = true
	}
	// WordCount words from this list must give at least 78 bits.
	if bits := float64(WordCount) * math.Log2(float64(len(words))); bits < 78 {
		t.Fatalf("only %.1f bits", bits)
	}
}

func TestWordListCorrupt(t *testing.T) {
	good := strings.Join(words, "\n") + "\n"
	for name, in := range map[string]string{
		"short":     strings.Join(words[:407], "\n") + "\n",
		"duplicate": strings.Join(append(slices.Clone(words[:407]), words[0]), "\n") + "\n",
		"bad char":  strings.Replace(good, words[5], words[5]+"a", 1),
		"uppercase": strings.Replace(good, words[5], strings.ToUpper(words[5]), 1),
		"empty":     strings.Replace(good, "\n"+words[5]+"\n", "\n\n", 1),
		"crlf":      strings.ReplaceAll(good, "\n", "\r\n"),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseWordList(in)
			if err == nil {
				t.Fatal("corrupt list accepted")
			}
			// Errors never echo words (a word list entry is secret material
			// once drawn).
			for _, w := range words {
				if strings.Contains(err.Error(), w) {
					t.Fatalf("error %q contains a word", err)
				}
			}
			defer func() {
				if recover() == nil {
					t.Error("mustParseWordList did not panic")
				}
			}()
			mustParseWordList(in)
		})
	}
	if _, err := parseWordList(good); err != nil {
		t.Fatal(err)
	}
}

func TestErrorsCarryNoSecret(t *testing.T) {
	err := errRandom(errors.New("entropy exhausted"))
	if !strings.Contains(err.Error(), "random source") || regexp.MustCompile(`[`+Alphabet+`]{4} `).MatchString(err.Error()) {
		t.Fatalf("unexpected error text %q", err)
	}
}

// chiSquare checks that counts over n symbols look uniform.
func chiSquare(t *testing.T, counts map[string]int, n int, bound float64) {
	t.Helper()
	if len(counts) != n {
		t.Fatalf("only %d of %d symbols seen", len(counts), n)
	}
	total := 0
	for _, c := range counts {
		total += c
	}
	exp := float64(total) / float64(n)
	chi := 0.0
	for _, c := range counts {
		d := float64(c) - exp
		chi += d * d / exp
	}
	if chi > bound {
		t.Fatalf("chi-square %.1f too high (bound %.0f)", chi, bound)
	}
}

func TestDistribution(t *testing.T) {
	counts := map[string]int{}
	for i := 0; i < 20000; i++ { // 28 symbols each
		p, _ := GenerateLetters()
		for _, c := range p {
			counts[string(c)]++
		}
	}
	// 16 degrees of freedom: a uniform source exceeds 60 with p ≈ 5e-7.
	chiSquare(t, counts, len(Alphabet), 60)
}

func TestWordDistribution(t *testing.T) {
	counts := map[string]int{}
	for i := 0; i < 20000; i++ { // 9 words each, ~441 per word
		p, _ := GenerateWords()
		for _, w := range strings.Split(string(p), " ") {
			counts[w]++
		}
	}
	// 407 degrees of freedom: mean 407, sd ~28.5; bound is ~7 sd above.
	chiSquare(t, counts, len(words), 610)
}

func TestNoRepeats(t *testing.T) {
	for _, gen := range []func() ([]byte, error){GenerateLetters, GenerateWords} {
		prev, _ := gen()
		for i := 0; i < 100; i++ {
			p, _ := gen()
			if bytes.Equal(prev, p) {
				t.Fatal("consecutive passphrases equal")
			}
			prev = p
		}
	}
}

func TestSamplerIndexUniformBounds(t *testing.T) {
	var s sampler
	defer s.zero()
	for _, n := range []int{1, 17, 256, 257, 408, 65536} {
		for i := 0; i < 2000; i++ {
			v, err := s.index(n)
			if err != nil || v < 0 || v >= n {
				t.Fatalf("index(%d) = %d, %v", n, v, err)
			}
		}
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

// TestHarden runs Harden in a child test process because it changes
// process-wide state (umask, core limit, mlockall).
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

func TestGenerateKeyfile(t *testing.T) {
	a, err := GenerateKeyfile()
	if err != nil || len(a) != KeyfileSize {
		t.Fatalf("%d bytes, %v", len(a), err)
	}
	b, _ := GenerateKeyfile()
	if bytes.Equal(a, b) {
		t.Fatal("two key files are equal")
	}
	Zero(a)
	if !bytes.Equal(a, make([]byte, KeyfileSize)) {
		t.Fatal("not zeroed")
	}
}
