// Package status derives findings (design §5.1) from probed facts and parsed
// LUKS headers. It is pure: no I/O.
package status

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/execute"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
)

// Severity orders findings; the text form never relies on colour.
type Severity string

// Severities, from least to most serious.
const (
	Info Severity = "info"
	Warn Severity = "warning"
	Crit Severity = "critical"
)

// Finding codes. The ui package maps them to user-facing text.
const (
	NoRecovery       = "no-recovery-key"
	NoHuman          = "no-human-method"
	SingleHuman      = "single-human-method"
	TPM2NoPIN        = "tpm2-without-pin"
	PCR7NoSecureBoot = "pcr7-secure-boot-off"
	PCROutside       = "pcr-outside-allowlist"
	KeymapDiffers    = "keymap-differs"
	DeploymentNoTPM2 = "deployment-without-tpm2"
	Argon2idOldSD    = "argon2id-old-systemd"
	LockoutCounter   = "tpm-lockout-counter"
	IntentPresent    = "intent-record-present"
	UnsupportedToken = "unsupported-policy-token"
)

// Argon2idMinSystemd is the first systemd release that can unlock Argon2id
// PIN tokens.
const Argon2idMinSystemd = 262

// Volume is one LUKS2 volume as seen by status.
type Volume struct {
	Device string
	Root   bool              // unlocks the root file system
	Vol    *luks.Volume      // nil when the header could not be read
	Err    string            // why Vol is nil
	Dev    *probe.LUKSDevice // probed block device, if known
}

// Finding is one observation. Params carry the data the message needs.
type Finding struct {
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Device   string   `json:"device,omitempty"`
	Params   []string `json:"params,omitempty"`
}

// Findings returns all findings in a stable order.
func Findings(f probe.Facts, vols []Volume, intent *execute.Intent) []Finding {
	var out []Finding
	add := func(code string, sev Severity, dev string, params ...string) {
		out = append(out, Finding{Code: code, Severity: sev, Device: dev, Params: params})
	}

	if intent != nil {
		add(IntentPresent, Crit, intent.Device, intent.Op, intent.StepID)
	}
	for _, sv := range vols {
		v := sv.Vol
		if v == nil {
			continue
		}
		dev := sv.Device
		humans := 0
		for _, s := range v.Slots {
			if s.Human() {
				humans++
			}
		}
		if len(v.SlotsOfKind(luks.KindRecovery)) == 0 {
			add(NoRecovery, Warn, dev)
		}
		switch humans {
		case 0:
			add(NoHuman, Crit, dev)
		case 1:
			add(SingleHuman, Warn, dev)
		}
		for _, t := range v.Tokens {
			tp := t.TPM2
			if t.Type != luks.TokenTPM2 || tp == nil {
				continue
			}
			id := strconv.Itoa(t.ID)
			if !tp.PIN {
				add(TPM2NoPIN, Warn, dev, id)
			}
			if tp.PCRLock || tp.SignedPolicy {
				add(UnsupportedToken, Warn, dev, id)
			}
			if f.SecureBoot == probe.No && slices.Contains(tp.PCRs, 7) {
				add(PCR7NoSecureBoot, Warn, dev, id)
			}
			var bad []string
			for _, p := range tp.PCRs {
				if !slices.Contains(plan.PCRAllowlist, p) {
					bad = append(bad, strconv.Itoa(p))
				}
			}
			if len(bad) > 0 {
				add(PCROutside, Warn, dev, append([]string{id}, bad...)...)
			}
			if tp.PinFormat == luks.PinArgon2id {
				var old []string
				for _, d := range f.Deployments {
					if d.SystemdVersion > 0 && d.SystemdVersion < Argon2idMinSystemd {
						old = append(old, DeploymentLabel(d))
					}
				}
				if len(old) > 0 {
					add(Argon2idOldSD, Warn, dev, append([]string{id}, old...)...)
				}
			}
		}
		if sv.Root && len(v.SlotsOfKind(luks.KindTPM2)) > 0 {
			for _, d := range f.Deployments {
				if (d.Booted || d.Staged) && d.TPM2Support == probe.No {
					add(DeploymentNoTPM2, Crit, dev, DeploymentLabel(d))
				}
			}
		}
	}

	for _, m := range plan.KeymapMismatches(f) {
		add(KeymapDiffers, Warn, "", m.Desktop, m.Boot, m.Where)
	}
	if l := f.Lockout; l != nil && l.Counter > 0 {
		add(LockoutCounter, Warn, "", strconv.Itoa(l.Counter), strconv.Itoa(l.MaxAuthFail))
	}
	return out
}

// DeploymentLabel names a deployment for humans, e.g. "abc123 (booted)".
func DeploymentLabel(d probe.Deployment) string {
	var tags []string
	if d.Booted {
		tags = append(tags, "booted")
	}
	if d.Staged {
		tags = append(tags, "staged")
	}
	if d.Rollback {
		tags = append(tags, "rollback")
	}
	if d.Pinned {
		tags = append(tags, "pinned")
	}
	id := d.ID
	if len(id) > 20 {
		id = id[:12]
	}
	if id == "" {
		id = "(unnamed)"
	}
	if len(tags) == 0 {
		return id
	}
	return fmt.Sprintf("%s (%s)", id, strings.Join(tags, ", "))
}

// Report is everything `status` shows.
type Report struct {
	Facts    probe.Facts
	Volumes  []Volume
	Intent   *execute.Intent
	Findings []Finding
}

// NewReport computes the findings for the given inputs.
func NewReport(f probe.Facts, vols []Volume, intent *execute.Intent) Report {
	return Report{Facts: f, Volumes: vols, Intent: intent, Findings: Findings(f, vols, intent)}
}
