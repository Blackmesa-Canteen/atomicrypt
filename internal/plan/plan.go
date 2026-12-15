// Package plan turns a user request plus the current state into an ordered,
// verifiable Plan — or a Refusal. It is PURE: no I/O, no clock, no
// randomness. All safety invariants of design §3 are enforced here on
// simulated state, so they can be property-tested exhaustively.
package plan

import (
	"errors"
	"fmt"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/sysconf"
)

// Request is a request Build accepts: PassphraseChange, RecoveryAdd,
// TPMEnroll, DataDiskAutoUnlock or DataDiskCreate.
type Request interface{ isRequest() }

// PassphraseChange replaces one human passphrase slot (design §5.2).
type PassphraseChange struct {
	Slot     *luks.SlotID // nil: the only passphrase slot (else refuse)
	Generate bool         // generated passphrase instead of typed

	// KeymapConfirmed: the user confirmed they tested typing the generated
	// passphrase at the boot prompt although the boot keymap differs from the
	// desktop layout or could not be determined (I5).
	KeymapConfirmed bool
}

// RecoveryAdd enrolls a systemd recovery key (design §5.3).
type RecoveryAdd struct {
	Replace bool // wipe existing recovery slot(s) after the new one is proven
}

// TPMEnroll enrolls (or re-enrolls) TPM2+PIN, replacing existing TPM2 slots
// (design §5.4). ChangePIN keeps the existing PCR set and requires one.
type TPMEnroll struct {
	PCRs      []int  // nil: keep existing / platform default
	PinMode   string // "", "yes" or "direct" ("" = choose automatically)
	ChangePIN bool
	Expert    bool // allow PCRs outside the allowlist (never PCR 7 without SB)
}

// DataDiskAutoUnlock adds a key-file slot to a non-system LUKS2 disk so it
// unlocks at boot without typing (design §5.5). The CLI gathers every fact
// (all I/O); the planner only decides.
type DataDiskAutoUnlock struct {
	Disk probe.LUKSDevice // the target as probe (or the CLI) identified it
	// DuplicateUUID: another LUKS device has the same UUID, so a crypttab
	// UUID= line could unlock either.
	DuplicateUUID bool

	Crypttab     sysconf.Decision // classification of the current crypttab
	CrypttabPath string           // "/etc/crypttab"

	KeysDir        string // "/etc/cryptsetup-keys.d"
	KeysDirExists  bool
	KeysDirProblem string // non-empty: the directory exists but is unsafe
	KeyfileExists  bool   // something already exists at the key file path

	Date string // YYYY-MM-DD for the comment above an appended crypttab line
}

func (PassphraseChange) isRequest()   {}
func (RecoveryAdd) isRequest()        {}
func (TPMEnroll) isRequest()          {}
func (DataDiskAutoUnlock) isRequest() {}
func (DataDiskCreate) isRequest()     {}

// Action names a step type.
type Action string

const (
	ActProveHuman     Action = "prove-human"     // type an existing human secret
	ActGenerateSecret Action = "generate-secret" // generate + show + confirm typed back
	ActAddPassphrase  Action = "add-passphrase"  // luksAddKey
	ActVerifySlot     Action = "verify-slot"     // --test-passphrase --key-slot
	ActKillSlot       Action = "kill-slot"       // luksKillSlot -q
	ActEnrollTPM2     Action = "enroll-tpm2"     // systemd-cryptenroll --tpm2-device
	ActVerifyTPM2     Action = "verify-tpm2"     // --test-passphrase --token-only
	ActEnrollRecovery Action = "enroll-recovery" // systemd-cryptenroll --recovery-key
	ActWipeSlots      Action = "wipe-slots"      // systemd-cryptenroll --wipe-slot
	ActAddKeyfile     Action = "add-keyfile"     // luksAddKey ... DEV KEYFILE (v0.2)
	ActVerifyKeyfile  Action = "verify-keyfile"  // --test-passphrase --key-file KEYFILE --key-slot (v0.2)
	ActFormat         Action = "format"          // luksFormat on a blank device (v0.3); never rolled back
)

// Placeholders that may appear in Step.Cmd.Args. The executor substitutes them
// with values observed at run time:
//
//	"{new-slot:<stepID>}"  the keyslot ID added by step <stepID>
//	"{new-token:<stepID>}" the token ID added by step <stepID>
//
// Example: Args: []string{"--wipe-slot={new-slot:enroll}", dev}
const (
	PHNewSlot  = "new-slot"
	PHNewToken = "new-token"
)

// KeyRemoved is the kind of the resolved-value key "removed:<stepID>" that
// the executor records after a step with Expect.MayRemove: the slots that
// step actually removed, comma-separated ("" = none). It never appears in
// argv; Step.ExceptRemovedBy consumes it.
const KeyRemoved = "removed"

// Expect is the exact change a step must cause to the keyslot table.
// Anything else (including changes by other tools) aborts the run (I6).
type Expect struct {
	Added   []luks.SlotKind // multiset of kinds of newly appearing slots
	Removed []luks.SlotID   // slots that must disappear
	// RemovedNew names earlier steps whose added slot must disappear.
	RemovedNew []string

	// MayRemove are pre-existing slots the step is ALLOWED, not required, to
	// remove; at most one of them may disappear. systemd-cryptenroll, asked
	// to enroll TPM2 with a PIN, replaces an existing TPM2 slot whose PCR
	// policy hash equals the new one's (same PCRs, same current PCR values,
	// PIN) by itself: it unseals the new object with the new PIN, adds the
	// new slot and wipes the first matching old one. Whether the hashes
	// match is only known at run time (PCR values change with firmware
	// updates). Once a MayRemove slot did disappear the step has passed the
	// point of no return: its rollback would remove the only TPM2 slot.
	MayRemove []luks.SlotID

	// AddedIDs, when non-empty, are the exact IDs the added slots must get
	// (same order as Added), e.g. luksAddKey --new-key-slot N.
	AddedIDs []luks.SlotID
}

// Step is one unit of execution.
type Step struct {
	ID          string // unique within the plan, e.g. "add", "verify", "kill-old"
	Action      Action
	Description string // one line, shown in the plan
	Prompt      string // what the external program will ask for, shown as a banner before it runs ("" = no prompt)
	Cmd         runner.Cmd
	Attempts    int  // how many times the step may be retried on failure (>=1)
	UsesSecret  bool // Cmd.Secret is filled by the executor from the generate-secret step
	Expect      Expect

	// Rollback undoes this step if a LATER step fails before the point of no
	// return. nil means nothing to undo (e.g. verify steps).
	Rollback *Step

	// PointOfNoReturn: once this step succeeds, earlier rollbacks are no
	// longer run on failure; the run ends with an intent record (exit 4).
	PointOfNoReturn bool

	// ProvesHuman: success proves the human floor (I4) for slot ProvenSlot
	// (or for the slot added by step ProvenNewSlot).
	ProvesHuman   bool
	ProvenSlot    *luks.SlotID
	ProvenNewSlot string

	// ExceptRemovedBy names an earlier step with Expect.MayRemove. At run
	// time the slots that step actually removed are dropped from this step's
	// Expect.Removed and from its --wipe-slot list; when none remain the
	// step is skipped. Only wipe-slots steps may set it.
	ExceptRemovedBy string
}

// Plan is an ordered list of steps plus everything the user must be told.
type Plan struct {
	Op     string // "passphrase-change", "recovery-add", "tpm-enroll", "tpm-change-pin", "datadisk-auto-unlock", "datadisk-create"
	Device string
	UUID   string // "" for a datadisk-create plan: the header does not exist yet
	Steps  []Step
	Before luks.Volume

	// BlankBefore: the device has no LUKS header before the first step;
	// Before is empty (no UUID, no slots, no tokens). Only a datadisk-create
	// plan may set it, and Check then requires its first command to be the
	// format step (design §5.6). The executor accepts "no LUKS header" from
	// the volume reader only for such a plan.
	BlankBefore bool
	After       luks.Volume // simulated end state; slots/tokens whose ID is only known at run time get placeholder IDs >= PlaceholderBase
	Proves      []string    // what the plan proves, in user language
	NotProv     []string    // what it does NOT prove (e.g. next-boot PCR match)
	Warns       []string

	// DataDisk describes the file changes of a datadisk-auto-unlock plan,
	// which the CLI makes around the executor's steps (nil for other ops).
	DataDisk *DataDisk

	// Create describes the target of a datadisk-create plan (nil for
	// other ops).
	Create *Create
}

// DataDisk is what a datadisk-auto-unlock plan does outside the LUKS header
// (design §5.5): the key file is written before the first step and deleted
// again if the steps fail or are rolled back; in case A, Append is added to
// the crypttab after the last step succeeded. /etc/fstab is never edited.
type DataDisk struct {
	Name          string      // crypttab / mapper name
	Slot          luks.SlotID // the new key-file slot
	Keyfile       string      // key file path
	KeysDir       string      // its directory
	CreateKeysDir bool        // the directory is created (KeysDirMode)
	Crypttab      string      // crypttab path
	Case          sysconf.Case
	Append        string // case A: the lines appended; "" = crypttab unchanged
	MatchLine     int    // case B: the number of the existing line
}

// Refusal is returned when a request violates a safety invariant or a
// precondition. It is a normal outcome, not a bug (exit code 2).
type Refusal struct {
	Invariant string // e.g. "I4", "I5", "I9", "precondition"
	Reason    string
	Hint      string // suggested command or fix, may be empty
}

func (r *Refusal) Error() string { return fmt.Sprintf("refused (%s): %s", r.Invariant, r.Reason) }

// IsRefusal reports whether err is a *Refusal.
func IsRefusal(err error) bool {
	var r *Refusal
	return errors.As(err, &r)
}

// PCRAllowlist is the set of PCRs that are stable across deployments on
// Fedora (design §3 I5).
var PCRAllowlist = []int{0, 1, 2, 3, 5, 7, 14}
