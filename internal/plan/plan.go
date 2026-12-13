// Package plan turns a user request plus the current state into an ordered,
// verifiable Plan — or a Refusal. It is PURE: no I/O, no clock, no
// randomness. All safety invariants of design §3 are enforced here on
// simulated state, so they can be property-tested exhaustively.
package plan

import (
	"errors"
	"fmt"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
)

// Request is one of the request types below.
type Request interface{ isRequest() }

// PassphraseChange replaces one human passphrase slot (design §5.2).
type PassphraseChange struct {
	Slot     *luks.SlotID // nil: the only passphrase slot (else refuse)
	Generate bool         // generated passphrase instead of typed

	// KeymapConfirmed: the user confirmed they tested typing the generated
	// passphrase at the boot prompt although the boot keymap differs from the
	// desktop layout (I5).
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

func (PassphraseChange) isRequest() {}
func (RecoveryAdd) isRequest()      {}
func (TPMEnroll) isRequest()        {}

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

// Expect is the exact change a step must cause to the keyslot table.
// Anything else (including changes by other tools) aborts the run (I6).
type Expect struct {
	Added   []luks.SlotKind // multiset of kinds of newly appearing slots
	Removed []luks.SlotID   // slots that must disappear
	// Removed may also reference slots added by earlier steps:
	RemovedNew []string // step IDs whose added slot must disappear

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
}

// Plan is an ordered list of steps plus everything the user must be told.
type Plan struct {
	Op      string // "passphrase-change", "recovery-add", "tpm-enroll", "tpm-change-pin"
	Device  string
	UUID    string
	Steps   []Step
	Before  luks.Volume
	After   luks.Volume // simulated end state; slots/tokens whose ID is only known at run time get placeholder IDs >= PlaceholderBase
	Proves  []string    // what the plan proves, in user language
	NotProv []string    // what it does NOT prove (e.g. next-boot PCR match)
	Warns   []string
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
