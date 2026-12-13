package luks

import (
	"os"
	"testing"
)

// TestRealSystemd262Argon2idFixture parses metadata captured from the VM lab
// (Fedora Kinoite 45, systemd 262.2, cryptsetup 2.8.9): a typed passphrase,
// a systemd recovery key and a TPM2+PIN token enrolled with the systemd 262
// Argon2id PIN hardening.
func TestRealSystemd262Argon2idFixture(t *testing.T) {
	b, err := os.ReadFile("testdata/real-systemd262-argon2id-pin-recovery.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := Parse("/dev/vda3", "fe16b60b-33ec-4569-b599-9423cb76297e", b)
	if err != nil {
		t.Fatal(err)
	}
	want := map[SlotID]SlotKind{0: KindPassword, 1: KindRecovery, 3: KindTPM2}
	if len(v.Slots) != len(want) {
		t.Fatalf("got %d slots, want %d", len(v.Slots), len(want))
	}
	for _, s := range v.Slots {
		if want[s.ID] != s.Kind {
			t.Errorf("slot %d: kind %s, want %s", s.ID, s.Kind, want[s.ID])
		}
		if s.Kind == KindTPM2 {
			tp := s.Token.TPM2
			if !tp.PIN || tp.PinFormat != PinArgon2id || len(tp.PCRs) != 1 || tp.PCRs[0] != 7 || tp.PCRLock || tp.SignedPolicy {
				t.Errorf("tpm2 token: %+v", *tp)
			}
		}
	}
	if s, _ := v.Slot(0); !s.Human() {
		t.Error("slot 0 must be human")
	}
	if s, _ := v.Slot(3); s.Human() {
		t.Error("TPM2 slot must not be human")
	}
}
