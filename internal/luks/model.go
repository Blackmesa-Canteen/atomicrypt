// Package luks models LUKS2 header metadata as reported by
// `cryptsetup luksDump --dump-json-metadata`. It is read-only and has no side
// effects: parsing never touches a device.
package luks

// SlotID is a LUKS2 keyslot number (0..31).
type SlotID int

// Token types written by systemd. Unknown types are kept verbatim.
const (
	TokenTPM2     = "systemd-tpm2" //nolint:gosec // G101: systemd token type name, not a credential
	TokenRecovery = "systemd-recovery"
	TokenFIDO2    = "systemd-fido2"
	TokenPKCS11   = "systemd-pkcs11" //nolint:gosec // G101: systemd token type name, not a credential
)

// PinFormat describes how a systemd-tpm2 token derives the TPM auth value
// from the user's PIN.
type PinFormat string

const (
	PinNone     PinFormat = ""         // token has no PIN
	PinPBKDF2   PinFormat = "pbkdf2"   // tpm2-pin + tpm2_salt (systemd >= 253)
	PinArgon2id PinFormat = "argon2id" // tpm2-pin + tpm2_salt + tpm2_argon2id_{memcost,iterations,lanes} (systemd >= 262)
	PinLegacy   PinFormat = "legacy"   // tpm2-pin without salt (pre-253)
)

// TPM2 holds the systemd-tpm2 token fields atomicrypt reasons about.
type TPM2 struct {
	PIN          bool
	PinFormat    PinFormat
	PCRs         []int  // sorted ascending; empty means no PCR binding
	PCRBank      string // e.g. "sha256"; empty if absent
	PCRLock      bool   // tpm2_pcrlock (systemd-pcrlock policy) — unsupported
	SignedPolicy bool   // tpm2_pubkey / tpm2_pubkey_pcrs present — unsupported
}

// Token is one LUKS2 token object.
type Token struct {
	ID       int
	Type     string
	Keyslots []SlotID
	TPM2     *TPM2 // non-nil only for Type == TokenTPM2

	// Fingerprint is the hex SHA-256 of the token's JSON object (compacted,
	// key order as reported). It changes whenever the token is replaced or
	// edited, even if its ID, type and keyslots stay the same.
	Fingerprint string
}

// SlotKind is the coarse classification used by the planner.
type SlotKind string

const (
	KindPassword SlotKind = "password" // no token: typed passphrase or keyfile
	KindRecovery SlotKind = "recovery"
	KindTPM2     SlotKind = "tpm2"
	KindFIDO2    SlotKind = "fido2"
	KindPKCS11   SlotKind = "pkcs11"
	KindOther    SlotKind = "other" // token of an unknown type, or a keyslot that is not a plain luks2 keyslot bound to the volume key (never human)
)

// KeyslotTypeLUKS2 is the type of an ordinary LUKS2 keyslot. Other types
// (e.g. "reencrypt") are never unlock methods atomicrypt manages.
const KeyslotTypeLUKS2 = "luks2"

// Slot is one LUKS2 keyslot. A slot referenced by several tokens takes the
// first token in ascending token-ID order; Shared reports that case.
type Slot struct {
	ID     SlotID
	Kind   SlotKind
	Token  *Token // nil when no token references the slot
	Shared bool   // referenced by more than one token (unusual; the planner refuses to touch it, I6)

	// Type is the keyslot's "type" field ("luks2" for ordinary keyslots).
	Type string
	// Unbound means no digest references the keyslot, so it cannot unlock
	// the volume key (e.g. a keyslot added with cryptsetup --unbound).
	Unbound bool
	// Fingerprint is the hex SHA-256 of the keyslot's JSON object (compacted,
	// key order as reported). It changes whenever the keyslot is replaced,
	// even if the ID stays the same.
	Fingerprint string

	// FileBacked marks a slot whose secret is stored in a key file named in
	// /etc/crypttab (e.g. GNOME Disks' /etc/luks-keys/<name>). Such a slot
	// may still be the user's passphrase. Parse never sets it; only
	// plan.Build does, on the planned state after a data-disk enrollment.
	FileBacked bool
}

// Human reports whether a person can type this slot's secret at a boot
// prompt: passphrases and recovery keys. FileBacked password slots are still
// human (GNOME Disks stores the user's own passphrase in a file).
func (s Slot) Human() bool { return s.Kind == KindPassword || s.Kind == KindRecovery }

// Volume is a parsed LUKS2 header.
type Volume struct {
	Device string // block device path as given to cryptsetup
	UUID   string
	Slots  []Slot  // sorted by ID
	Tokens []Token // sorted by ID
}
