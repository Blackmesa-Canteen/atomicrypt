// Package secret generates and handles the only secrets atomicrypt holds in
// memory (design §3 I8): generated passphrases and data-disk key files.
// Typed secrets never reach this process.
//
// Two formats exist; both use only the layout-stable Alphabet, so a secret
// shown on the desktop types the same at a boot prompt whose keymap is any
// QWERTY, QWERTZ or AZERTY layout:
//
//   - words (GenerateWords, the default): WordCount words drawn uniformly and
//     independently from the embedded 408-word list, joined by single spaces,
//     e.g. "brunch verse tusk ..." — 9 × log2(408) ≈ 78 bits. The spaces are
//     part of the secret (the space bar is layout-stable too).
//   - letters (GenerateLetters): Length letters from Alphabet, e.g.
//     "kfthrxvbpdnesgcujtkxbhvrnfpd" — 28 × log2(17) ≈ 114 bits. There is no
//     separator in the secret; Format groups it for display only.
package secret

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"errors"
	"fmt"
	"strings"
)

// Alphabet is layout-stable across QWERTY, QWERTZ and AZERTY: lowercase
// letters excluding look-alikes (i l o) and keys that move between those
// layouts (a q w y z m). Digits are excluded because AZERTY needs Shift, and
// punctuation (including '-') because it moves between those layouts.
const Alphabet = "bcdefghjknprstuvx"

// Letter format: Groups × GroupLen = Length letters (≈114 bits). Groups and
// GroupLen describe only how Format splits the secret for display.
const (
	Groups   = 7
	GroupLen = 4
	Length   = Groups * GroupLen
)

// WordCount is the number of words in a GenerateWords passphrase (≈78 bits
// with the 408-word list).
const WordCount = 9

// wordListSize is the exact number of unique words the embedded list must have.
const wordListSize = 408

//go:embed wordlist.txt
var wordListFile string

// words is the parsed, validated word list.
var words = mustParseWordList(wordListFile)

// mustParseWordList parses the embedded list and panics if it is corrupt:
// a damaged list would silently weaken or break every generated secret.
func mustParseWordList(s string) []string {
	w, err := parseWordList(s)
	if err != nil {
		panic("secret: embedded word list is corrupt: " + err.Error())
	}
	return w
}

func parseWordList(s string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(s, "\n"), "\n") {
		if line == "" {
			return nil, errors.New("empty line")
		}
		for i := 0; i < len(line); i++ {
			if strings.IndexByte(Alphabet, line[i]) < 0 {
				return nil, fmt.Errorf("word %d has a character outside the alphabet", len(out)+1)
			}
		}
		if seen[line] {
			return nil, fmt.Errorf("word %d is a duplicate", len(out)+1)
		}
		seen[line] = true
		out = append(out, line)
	}
	if len(out) != wordListSize {
		return nil, fmt.Errorf("%d words, want %d", len(out), wordListSize)
	}
	return out, nil
}

// errRandom wraps a crypto/rand failure. It never includes secret material.
func errRandom(err error) error { return fmt.Errorf("secret: random source: %w", err) }

// sampler draws uniform indices from crypto/rand by rejection sampling.
type sampler struct {
	buf  [64]byte
	have int // unread bytes remaining at the end of buf
}

func (s *sampler) next() (byte, error) {
	if s.have == 0 {
		if _, err := rand.Read(s.buf[:]); err != nil {
			return 0, err
		}
		s.have = len(s.buf)
	}
	s.have--
	return s.buf[s.have], nil
}

// index returns a uniform value in [0, n) for 1 <= n <= 65536.
func (s *sampler) index(n int) (int, error) {
	if n <= 256 {
		limit := 256 - 256%n // largest multiple of n that fits in a byte
		for {
			b, err := s.next()
			if err != nil {
				return 0, err
			}
			if int(b) < limit {
				return int(b) % n, nil
			}
		}
	}
	limit := 65536 - 65536%n // e.g. 65280 = 160 × 408
	for {
		hi, err := s.next()
		if err != nil {
			return 0, err
		}
		lo, err := s.next()
		if err != nil {
			return 0, err
		}
		if v := int(hi)<<8 | int(lo); v < limit {
			return v % n, nil
		}
	}
}

func (s *sampler) zero() { Zero(s.buf[:]); s.have = 0 }

// GenerateLetters returns Length letters from Alphabet, drawn from
// crypto/rand with uniform distribution (rejection sampling, no modulo
// bias), without separators. The caller must Zero it after use. It is built
// directly in a []byte, never a string, which could not be zeroed.
func GenerateLetters() ([]byte, error) {
	var s sampler
	defer s.zero()
	out := make([]byte, 0, Length)
	for len(out) < Length {
		i, err := s.index(len(Alphabet))
		if err != nil {
			Zero(out[:cap(out)])
			return nil, errRandom(err)
		}
		out = append(out, Alphabet[i])
	}
	return out, nil
}

// GeneratePassphrase is GenerateLetters, kept for existing callers.
func GeneratePassphrase() ([]byte, error) { return GenerateLetters() }

// maxWordLen is the longest word in the list (for preallocation).
var maxWordLen = func() int {
	n := 0
	for _, w := range words {
		n = max(n, len(w))
	}
	return n
}()

// GenerateWords returns WordCount words drawn uniformly and independently
// (repeats allowed) from the embedded list, joined by single spaces; the
// spaces are part of the secret. The caller must Zero it after use. It is
// built directly in a []byte, never a string, which could not be zeroed.
func GenerateWords() ([]byte, error) {
	var s sampler
	defer s.zero()
	// Preallocate so append never reallocates and leaves a copy behind.
	out := make([]byte, 0, WordCount*(maxWordLen+1))
	for k := 0; k < WordCount; k++ {
		i, err := s.index(len(words))
		if err != nil {
			Zero(out[:cap(out)])
			return nil, errRandom(err)
		}
		if k > 0 {
			out = append(out, ' ')
		}
		out = append(out, words[i]...)
	}
	return out, nil
}

// Format returns a letters secret grouped by single spaces for DISPLAY only,
// e.g. "kfth rxvb pdne sgcu jtkx bhvr nfpd". The result is a new slice that
// holds the secret too: the caller must Zero it after use. Input that already
// contains spaces (a words secret) is copied unchanged.
func Format(b []byte) []byte {
	if bytes.IndexByte(b, ' ') >= 0 {
		return bytes.Clone(b)
	}
	out := make([]byte, 0, len(b)+len(b)/GroupLen)
	for i, c := range b {
		if i > 0 && i%GroupLen == 0 {
			out = append(out, ' ')
		}
		out = append(out, c)
	}
	return out
}

// Zero overwrites b.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// KeyfileSize is the length of a data-disk key file (design §5.5): 512 bits,
// far beyond what any attack on a LUKS2 keyslot could use.
const KeyfileSize = 64

// GenerateKeyfile returns KeyfileSize bytes from crypto/rand for a data-disk
// key file. The caller must Zero it after writing.
func GenerateKeyfile() ([]byte, error) {
	out := make([]byte, KeyfileSize)
	if _, err := rand.Read(out); err != nil {
		Zero(out)
		return nil, errRandom(err)
	}
	return out, nil
}
