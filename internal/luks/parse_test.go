package luks

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func load(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parse(t *testing.T, name string) *Volume {
	t.Helper()
	v, err := Parse("/dev/x", "uuid", load(t, name))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return v
}

func kinds(v *Volume) []SlotKind {
	var k []SlotKind
	for _, s := range v.Slots {
		k = append(k, s.Kind)
	}
	return k
}

func TestParseRealFixtures(t *testing.T) {
	cases := []struct {
		name  string
		kinds []SlotKind
	}{
		{"password-only", []SlotKind{KindPassword}},
		{"password-recovery", []SlotKind{KindPassword, KindRecovery}},
		{"password-tpm2-pin", []SlotKind{KindPassword, KindTPM2}},
		{"password-tpm2-nopin", []SlotKind{KindPassword, KindTPM2}},
		{"password-tpm2-pin-recovery", []SlotKind{KindPassword, KindTPM2, KindRecovery}},
		{"two-passwords", []SlotKind{KindPassword, KindPassword}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := parse(t, c.name)
			if got := kinds(v); !reflect.DeepEqual(got, c.kinds) {
				t.Fatalf("kinds = %v, want %v", got, c.kinds)
			}
			if v.Device != "/dev/x" || v.UUID != "uuid" {
				t.Fatalf("device/uuid not recorded: %+v", v)
			}
		})
	}
}

func TestParseTPM2Details(t *testing.T) {
	v := parse(t, "password-tpm2-pin-recovery")
	tp := v.Tokens[0].TPM2
	if tp == nil || !tp.PIN || tp.PinFormat != PinPBKDF2 || tp.PCRBank != "sha256" ||
		!reflect.DeepEqual(tp.PCRs, []int{0, 7, 14}) || tp.PCRLock || tp.SignedPolicy {
		t.Fatalf("unexpected TPM2: %+v", tp)
	}
	if v.Slots[1].Token != &v.Tokens[0] || v.Slots[1].Shared {
		t.Fatalf("slot 1 token link wrong: %+v", v.Slots[1])
	}
	if v.Slots[0].Token != nil || v.Slots[0].Human() != true {
		t.Fatalf("slot 0 should be a plain password: %+v", v.Slots[0])
	}

	nopin := parse(t, "password-tpm2-nopin").Tokens[0].TPM2
	if nopin.PIN || nopin.PinFormat != PinNone || !reflect.DeepEqual(nopin.PCRs, []int{7}) {
		t.Fatalf("nopin: %+v", nopin)
	}
}

func TestParseSynthetic(t *testing.T) {
	if tp := parse(t, "synthetic-argon2id-pin").Tokens[0].TPM2; tp.PinFormat != PinArgon2id {
		t.Errorf("argon2id: %+v", tp)
	}
	if tp := parse(t, "synthetic-pcrlock").Tokens[0].TPM2; !tp.PCRLock {
		t.Errorf("pcrlock: %+v", tp)
	}
	if tp := parse(t, "synthetic-signed-policy").Tokens[0].TPM2; !tp.SignedPolicy {
		t.Errorf("signed policy: %+v", tp)
	}
	if v := parse(t, "synthetic-fido2"); v.Slots[1].Kind != KindFIDO2 {
		t.Errorf("fido2: %+v", v.Slots)
	}
	if v := parse(t, "synthetic-unknown-token"); v.Slots[1].Kind != KindOther || v.Tokens[0].TPM2 != nil {
		t.Errorf("unknown: %+v", v.Slots)
	}
	v := parse(t, "synthetic-shared-slot")
	if !v.Slots[1].Shared || v.Slots[1].Kind != KindTPM2 || v.Slots[0].Shared {
		t.Errorf("shared: %+v", v.Slots)
	}
}

func TestPinFormats(t *testing.T) {
	mk := func(extra string) string {
		return `{"keyslots":{"0":{}},"tokens":{"0":{"type":"systemd-tpm2","keyslots":["0"],` + extra + `}}}`
	}
	cases := []struct {
		extra string
		want  PinFormat
	}{
		{`"tpm2-pin":true`, PinLegacy},
		{`"tpm2-pin":true,"tpm2_salt":"x"`, PinPBKDF2},
		{`"tpm2-pin":true,"tpm2_salt":"x","tpm2_argon2id_memcost":1,"tpm2_argon2id_iterations":1,"tpm2_argon2id_lanes":1`, PinArgon2id},
		{`"tpm2-pin":true,"tpm2_salt":"x","tpm2_argon2id_memcost":1,"tpm2_argon2id_iterations":1`, PinPBKDF2},
		{`"tpm2-pin":true,"tpm2_argon2id_memcost":1,"tpm2_argon2id_iterations":1,"tpm2_argon2id_lanes":1`, PinLegacy},
		{`"tpm2-pin":false,"tpm2_salt":"x"`, PinNone},
		{`"tpm2-pcrs":[14,0,7],"tpm2-pcrlock":true,"tpm2-pubkey":"k"`, PinNone},
		{`"tpm2_pubkey_pcrs":[]`, PinNone},
	}
	for _, c := range cases {
		v, err := Parse("d", "u", []byte(mk(c.extra)))
		if err != nil {
			t.Fatalf("%s: %v", c.extra, err)
		}
		if got := v.Tokens[0].TPM2.PinFormat; got != c.want {
			t.Errorf("%s: format %q, want %q", c.extra, got, c.want)
		}
	}
	v, _ := Parse("d", "u", []byte(mk(`"tpm2-pcrs":[14,0,7],"tpm2-pcrlock":true,"tpm2-pubkey":"k"`)))
	tp := v.Tokens[0].TPM2
	if !reflect.DeepEqual(tp.PCRs, []int{0, 7, 14}) || !tp.PCRLock || !tp.SignedPolicy {
		t.Errorf("hyphenated spellings / sorting: %+v", tp)
	}
	v, _ = Parse("d", "u", []byte(mk(`"tpm2_pubkey_pcrs":[]`)))
	if v.Tokens[0].TPM2.SignedPolicy {
		t.Error("empty tpm2_pubkey_pcrs must not mean signed policy")
	}
}

func TestParseSorting(t *testing.T) {
	in := `{"keyslots":{"10":{},"2":{},"3":{}},"tokens":{"9":{"type":"systemd-recovery","keyslots":["10"]},"1":{"type":"x","keyslots":["3","2"]}}}`
	v, err := Parse("d", "u", []byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if v.Slots[0].ID != 2 || v.Slots[1].ID != 3 || v.Slots[2].ID != 10 ||
		v.Tokens[0].ID != 1 || v.Tokens[1].ID != 9 ||
		!reflect.DeepEqual(v.Tokens[0].Keyslots, []SlotID{2, 3}) {
		t.Fatalf("not sorted: %+v", v)
	}
}

func TestParseErrors(t *testing.T) {
	cases := map[string]string{
		"empty":             ``,
		"not json":          `nope`,
		"array":             `[]`,
		"null":              `null`,
		"trailing":          `{"keyslots":{}} {}`,
		"no keyslots":       `{"tokens":{}}`,
		"keyslots array":    `{"keyslots":[]}`,
		"bad slot key":      `{"keyslots":{"a":{}}}`,
		"slot out of range": `{"keyslots":{"32":{}}}`,
		"negative slot":     `{"keyslots":{"-1":{}}}`,
		"leading zero":      `{"keyslots":{"01":{}}}`,
		"bad token key":     `{"keyslots":{},"tokens":{"x":{"type":"a"}}}`,
		"token not object":  `{"keyslots":{},"tokens":{"0":5}}`,
		"token null":        `{"keyslots":{},"tokens":{"0":null}}`,
		"no type":           `{"keyslots":{},"tokens":{"0":{}}}`,
		"type not string":   `{"keyslots":{},"tokens":{"0":{"type":1}}}`,
		"slots not strs":    `{"keyslots":{"0":{}},"tokens":{"0":{"type":"a","keyslots":[0]}}}`,
		"slot missing":      `{"keyslots":{"0":{}},"tokens":{"0":{"type":"a","keyslots":["1"]}}}`,
		"bad pcrs":          `{"keyslots":{},"tokens":{"0":{"type":"systemd-tpm2","tpm2-pcrs":["7"]}}}`,
		"pcr range":         `{"keyslots":{},"tokens":{"0":{"type":"systemd-tpm2","tpm2-pcrs":[24]}}}`,
		"pin not bool":      `{"keyslots":{},"tokens":{"0":{"type":"systemd-tpm2","tpm2-pin":"yes"}}}`,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			v, err := Parse("d", "u", []byte(in))
			if err == nil || v != nil {
				t.Fatalf("want error, got v=%v err=%v", v, err)
			}
			if !strings.HasPrefix(err.Error(), "luks: ") {
				t.Errorf("error not prefixed: %v", err)
			}
		})
	}
}

func TestVolumeHelpers(t *testing.T) {
	v := parse(t, "password-tpm2-pin-recovery")
	if s, ok := v.Slot(2); !ok || s.Kind != KindRecovery {
		t.Errorf("Slot(2) = %+v, %v", s, ok)
	}
	if _, ok := v.Slot(9); ok {
		t.Error("Slot(9) should not exist")
	}
	if n := len(v.SlotsOfKind(KindPassword)); n != 1 {
		t.Errorf("password slots = %d", n)
	}
	if id, ok := v.FreeSlot(); !ok || id != 3 {
		t.Errorf("FreeSlot = %d, %v", id, ok)
	}
}

func FuzzParse(f *testing.F) {
	entries, _ := filepath.Glob(filepath.Join("testdata", "*.json"))
	for _, e := range entries {
		if b, err := os.ReadFile(e); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte(`{"keyslots":{"0":{}},"tokens":{"0":{"type":"systemd-tpm2","keyslots":["0"],"tpm2-pcrs":[1]}}}`))
	f.Add([]byte(`{`))
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := Parse("d", "u", data)
		if err != nil {
			return
		}
		// Invariants on any accepted input.
		for i, s := range v.Slots {
			if s.ID < 0 || s.ID > 31 || (i > 0 && v.Slots[i-1].ID >= s.ID) {
				t.Fatalf("bad slot order/range: %+v", v.Slots)
			}
			if s.Token == nil && s.Kind != KindPassword {
				t.Fatalf("tokenless slot not password: %+v", s)
			}
		}
	})
}
