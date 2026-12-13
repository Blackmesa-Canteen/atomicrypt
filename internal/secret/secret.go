// Package secret generates and handles the only secrets atomicrypt holds in
// memory (design §3 I8): generated passphrases. Typed secrets never reach
// this process.
package secret

import (
	"crypto/rand"
	"fmt"
)

// Alphabet is layout-stable across QWERTY, QWERTZ and AZERTY: lowercase
// letters excluding look-alikes (i l o) and keys that move between those
// layouts (a q w y z m). Digits are excluded because AZERTY needs Shift.
const Alphabet = "bcdefghjknprstuvx"

// Groups and GroupLen define the format: 7 groups of 4 separated by '-',
// e.g. "kfth-rxvb-pdne-sgcu-jtkx-bhvr-nfpd" (28 symbols ≈ 114 bits).
const (
	Groups   = 7
	GroupLen = 4
)

// GeneratePassphrase returns a new passphrase from crypto/rand with uniform
// symbol distribution (rejection sampling, no modulo bias). The caller must
// Zero it after use. It is built directly in a []byte, never a string.
func GeneratePassphrase() ([]byte, error) {
	const n = len(Alphabet)
	// Largest multiple of n that fits in a byte; bytes >= limit are rejected.
	const limit = 256 - 256%n

	out := make([]byte, 0, Groups*GroupLen+Groups-1)
	var buf [64]byte
	defer Zero(buf[:])
	have := 0 // unread bytes remaining at the end of buf
	for g := 0; g < Groups; g++ {
		if g > 0 {
			out = append(out, '-')
		}
		for k := 0; k < GroupLen; {
			if have == 0 {
				if _, err := rand.Read(buf[:]); err != nil {
					Zero(out)
					return nil, fmt.Errorf("secret: random source: %w", err)
				}
				have = len(buf)
			}
			have--
			b := buf[have]
			if int(b) >= limit {
				continue
			}
			out = append(out, Alphabet[int(b)%n])
			k++
		}
	}
	return out, nil
}

// Zero overwrites b.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
