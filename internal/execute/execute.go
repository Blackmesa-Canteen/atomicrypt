// Package execute runs a plan.Plan step by step with the safety checks of
// design §3: intent journal before every mutation (I7), expected-state check
// before and after every step (I6), rollback before the point of no return,
// and an audit log that never contains secrets.
package execute

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
)

// UI is how the executor talks to the user. Implementations live in
// internal/ui (huh prompts / plain lines) and in tests (scripted fakes).
type UI interface {
	// Banner announces the next external prompt, e.g.
	// "cryptsetup will ask for: your CURRENT disk passphrase (not the TPM PIN)".
	Banner(msg string)
	Info(msg string)
	Warn(msg string)
	// ShowSecret displays a generated secret on a screen that is cleared
	// afterwards, then asks the user to type it back. It returns nil only if
	// the user typed it correctly (at most 3 tries) — before any disk change.
	ShowSecret(ctx context.Context, label string, secret []byte) error
}

// VolumeReader re-reads the LUKS header (fresh snapshot) of device. A
// reader may return ErrNoHeader when the device has no LUKS header; only a
// plan with BlankBefore (datadisk create) accepts that answer.
type VolumeReader func(ctx context.Context, device string) (*luks.Volume, error)

// ErrNoHeader is the VolumeReader's answer for a device without a LUKS
// header (cryptsetup isLuks: not LUKS).
var ErrNoHeader = errors.New("no LUKS header")

// SecretGenerator produces the generated passphrase for ActGenerateSecret.
type SecretGenerator func() ([]byte, error)

// Executor runs plans. All fields are required except Audit (nil = discard),
// Generate (only needed for plans with a generate-secret step), Recheck
// (only needed for plans with a format step) and Now (nil = time.Now).
type Executor struct {
	Runner   runner.Runner
	Read     VolumeReader
	Journal  Journal
	Audit    io.Writer
	UI       UI
	Generate SecretGenerator
	Now      func() time.Time

	// Recheck runs immediately before a format step, after the header
	// pre-check and before the intent record is written: it gathers the
	// blank/in-use/system-disk facts again and returns an error (a
	// *plan.Refusal) unless they are unchanged (design §5.6). Nothing has
	// been written when it refuses.
	Recheck func(ctx context.Context) error
}

// Outcome classifies how a run ended (maps to exit codes, design §6).
type Outcome int

const (
	Done        Outcome = iota // exit 0
	Failed                     // exit 1: failed and fully rolled back (or nothing changed)
	Aborted                    // exit 3: user aborted before any change, or rolled back after abort
	Interrupted                // exit 4: stopped past the point of no return or in an unexpected state; intent record kept
)

// Result reports what happened.
type Result struct {
	Outcome Outcome
	Final   *luks.Volume // last snapshot taken
	Err     error
}

// Intent is the durable record written before every mutation (I7).
// It never contains secrets.
type Intent struct {
	Version   int               `json:"version"`
	Op        string            `json:"op"`
	Device    string            `json:"device"`
	UUID      string            `json:"uuid"`
	StepIndex int               `json:"step_index"`
	StepID    string            `json:"step_id"`
	Resolved  map[string]string `json:"resolved"`   // placeholder -> value
	FinishCmd string            `json:"finish_cmd"` // human-readable command to complete
	RevertCmd string            `json:"revert_cmd"` // human-readable command to revert
	StartedAt string            `json:"started_at"` // RFC 3339
}

// Journal persists intents durably (write temp, fsync, rename, fsync dir).
type Journal interface {
	Write(Intent) error
	Read() (*Intent, error) // nil, nil when there is none
	Clear() error
}
