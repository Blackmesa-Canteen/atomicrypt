package luks

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
)

// ErrNotImplemented marks contract stubs that are still being implemented.
var ErrNotImplemented = errors.New("not implemented")

// maxSlots is the number of LUKS2 keyslots (IDs 0..31).
const maxSlots = 32

// rawDump is the subset of the luksDump JSON that Parse reads.
type rawDump struct {
	Keyslots map[string]json.RawMessage `json:"keyslots"`
	Tokens   map[string]json.RawMessage `json:"tokens"`
	Digests  map[string]json.RawMessage `json:"digests"`
}

// fingerprint hashes a JSON object after removing insignificant whitespace.
func fingerprint(raw json.RawMessage) string {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		buf.Reset()
		buf.Write(raw)
	}
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:])
}

// Parse decodes `cryptsetup luksDump --dump-json-metadata` output.
// device and uuid are recorded verbatim (the JSON does not contain them).
// It rejects malformed input with a descriptive error and never panics.
func Parse(device, uuid string, jsonData []byte) (*Volume, error) {
	var raw rawDump
	dec := json.NewDecoder(bytes.NewReader(jsonData))
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("luks: invalid metadata JSON: %w", err)
	}
	if dec.More() {
		return nil, errors.New("luks: invalid metadata JSON: trailing data")
	}
	if raw.Keyslots == nil {
		return nil, errors.New(`luks: metadata has no "keyslots" object`)
	}

	v := &Volume{Device: device, UUID: uuid}
	known := map[SlotID]bool{}
	slotType := map[SlotID]string{}
	slotFP := map[SlotID]string{}
	for k, msg := range raw.Keyslots {
		id, err := parseID(k, maxSlots)
		if err != nil {
			return nil, fmt.Errorf("luks: keyslot key %q: %w", k, err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(msg, &fields); err != nil || fields == nil {
			return nil, fmt.Errorf("luks: keyslot %d: not a JSON object", id)
		}
		var typ string
		if err := field(fields, &typ, "type"); err != nil {
			return nil, fmt.Errorf("luks: keyslot %d: %w", id, err)
		}
		known[SlotID(id)] = true
		slotType[SlotID(id)] = typ
		slotFP[SlotID(id)] = fingerprint(msg)
	}

	// A keyslot unlocks the volume key only if a digest references it.
	bound := map[SlotID]bool{}
	for k, msg := range raw.Digests {
		if _, err := parseID(k, 0); err != nil {
			return nil, fmt.Errorf("luks: digest key %q: %w", k, err)
		}
		var d struct {
			Keyslots []string `json:"keyslots"`
		}
		if err := json.Unmarshal(msg, &d); err != nil {
			return nil, fmt.Errorf("luks: digest %s: %w", k, err)
		}
		for _, s := range d.Keyslots {
			n, err := parseID(s, maxSlots)
			if err != nil {
				return nil, fmt.Errorf("luks: digest %s keyslots entry %q: %w", k, s, err)
			}
			bound[SlotID(n)] = true
		}
	}

	for k, msg := range raw.Tokens {
		id, err := parseID(k, 0)
		if err != nil {
			return nil, fmt.Errorf("luks: token key %q: %w", k, err)
		}
		t, err := parseToken(id, msg)
		if err != nil {
			return nil, fmt.Errorf("luks: token %d: %w", id, err)
		}
		t.Fingerprint = fingerprint(msg)
		for _, s := range t.Keyslots {
			if !known[s] {
				return nil, fmt.Errorf("luks: token %d references missing keyslot %d", id, s)
			}
		}
		v.Tokens = append(v.Tokens, t)
	}
	sort.Slice(v.Tokens, func(i, j int) bool { return v.Tokens[i].ID < v.Tokens[j].ID })

	// A slot takes the first referencing token in ascending ID order.
	first := map[SlotID]*Token{}
	count := map[SlotID]int{}
	for i := range v.Tokens {
		t := &v.Tokens[i]
		seen := map[SlotID]bool{}
		for _, s := range t.Keyslots {
			if seen[s] {
				continue
			}
			seen[s] = true
			count[s]++
			if first[s] == nil {
				first[s] = t
			}
		}
	}
	for id := range known {
		s := Slot{ID: id, Kind: KindPassword, Token: first[id], Shared: count[id] > 1,
			Type: slotType[id], Unbound: !bound[id], Fingerprint: slotFP[id]}
		switch {
		case s.Type != KeyslotTypeLUKS2 || s.Unbound:
			// Not an unlock method for the volume (reencryption keyslot,
			// unbound key): never human, never touched.
			s.Kind = KindOther
		case s.Token != nil:
			s.Kind = kindOf(s.Token.Type)
		}
		v.Slots = append(v.Slots, s)
	}
	sort.Slice(v.Slots, func(i, j int) bool { return v.Slots[i].ID < v.Slots[j].ID })
	return v, nil
}

// parseID parses a decimal non-negative ID; limit > 0 also bounds it (exclusive).
func parseID(s string, limit int) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || strconv.Itoa(n) != s {
		return 0, errors.New("not a non-negative decimal number")
	}
	if limit > 0 && n >= limit {
		return 0, fmt.Errorf("out of range 0..%d", limit-1)
	}
	return n, nil
}

func kindOf(tokenType string) SlotKind {
	switch tokenType {
	case TokenTPM2:
		return KindTPM2
	case TokenRecovery:
		return KindRecovery
	case TokenFIDO2:
		return KindFIDO2
	case TokenPKCS11:
		return KindPKCS11
	}
	return KindOther
}

func parseToken(id int, msg json.RawMessage) (Token, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(msg, &fields); err != nil || fields == nil {
		return Token{}, errors.New("not a JSON object")
	}
	t := Token{ID: id}
	if err := field(fields, &t.Type, "type"); err != nil {
		return Token{}, err
	}
	if t.Type == "" {
		return Token{}, errors.New(`missing "type"`)
	}
	var slots []string
	if err := field(fields, &slots, "keyslots"); err != nil {
		return Token{}, err
	}
	for _, s := range slots {
		n, err := parseID(s, maxSlots)
		if err != nil {
			return Token{}, fmt.Errorf("keyslots entry %q: %w", s, err)
		}
		t.Keyslots = append(t.Keyslots, SlotID(n))
	}
	sort.Slice(t.Keyslots, func(i, j int) bool { return t.Keyslots[i] < t.Keyslots[j] })

	if t.Type == TokenTPM2 {
		tp, err := parseTPM2(fields)
		if err != nil {
			return Token{}, err
		}
		t.TPM2 = tp
	}
	return t, nil
}

// field decodes the first present key among names into dst. An absent key
// leaves dst untouched; a JSON null counts as absent.
func field(fields map[string]json.RawMessage, dst any, names ...string) error {
	for _, n := range names {
		raw, ok := fields[n]
		if !ok || string(raw) == "null" {
			continue
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("field %q: %w", n, err)
		}
		return nil
	}
	return nil
}

// has reports whether any of names is present and not null.
func has(fields map[string]json.RawMessage, names ...string) bool {
	for _, n := range names {
		if raw, ok := fields[n]; ok && string(raw) != "null" {
			return true
		}
	}
	return false
}

// parseTPM2 reads the systemd-tpm2 token fields in systemd 262's spelling.
// Some keys are also accepted with the other separator (hyphen or
// underscore).
func parseTPM2(f map[string]json.RawMessage) (*TPM2, error) {
	tp := &TPM2{}
	var pcrs []int
	var pubkeyPCRs []int
	var pcrlock bool
	var memcost, iters, lanes int
	for _, x := range []struct {
		dst   any
		names []string
	}{
		{&tp.PIN, []string{"tpm2-pin", "tpm2_pin"}},
		{&pcrs, []string{"tpm2-pcrs"}},
		{&tp.PCRBank, []string{"tpm2-pcr-bank"}},
		{&pcrlock, []string{"tpm2_pcrlock", "tpm2-pcrlock"}},
		{&pubkeyPCRs, []string{"tpm2_pubkey_pcrs", "tpm2-pubkey-pcrs"}},
		{&memcost, []string{"tpm2_argon2id_memcost", "tpm2-argon2id-memcost"}},
		{&iters, []string{"tpm2_argon2id_iterations", "tpm2-argon2id-iterations"}},
		{&lanes, []string{"tpm2_argon2id_lanes", "tpm2-argon2id-lanes"}},
	} {
		if err := field(f, x.dst, x.names...); err != nil {
			return nil, err
		}
	}
	for _, p := range pcrs {
		if p < 0 || p > 23 {
			return nil, fmt.Errorf("field \"tpm2-pcrs\": PCR %d out of range 0..23", p)
		}
	}
	sort.Ints(pcrs)
	tp.PCRs = pcrs
	tp.PCRLock = pcrlock
	tp.SignedPolicy = has(f, "tpm2_pubkey", "tpm2-pubkey") || len(pubkeyPCRs) > 0

	hasSalt := has(f, "tpm2_salt", "tpm2-salt")
	switch {
	case !tp.PIN:
		tp.PinFormat = PinNone
	case memcost > 0 && iters > 0 && lanes > 0 && hasSalt:
		tp.PinFormat = PinArgon2id
	case hasSalt:
		tp.PinFormat = PinPBKDF2
	default:
		tp.PinFormat = PinLegacy
	}
	return tp, nil
}

// Slot returns the slot with the given ID.
func (v *Volume) Slot(id SlotID) (Slot, bool) {
	for _, s := range v.Slots {
		if s.ID == id {
			return s, true
		}
	}
	return Slot{}, false
}

// SlotsOfKind returns all slots of kind k, sorted by ID.
func (v *Volume) SlotsOfKind(k SlotKind) []Slot {
	var out []Slot
	for _, s := range v.Slots {
		if s.Kind == k {
			out = append(out, s)
		}
	}
	return out
}

// FreeSlot returns the lowest unused slot ID in 0..31, or false when full.
func (v *Volume) FreeSlot() (SlotID, bool) {
	used := map[SlotID]bool{}
	for _, s := range v.Slots {
		used[s.ID] = true
	}
	for i := SlotID(0); i < 32; i++ {
		if !used[i] {
			return i, true
		}
	}
	return 0, false
}
