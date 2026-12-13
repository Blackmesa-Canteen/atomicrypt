package plan

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
)

const (
	testDev  = "/dev/vda3"
	testUUID = "0b7c1d6e-1111-2222-3333-444455556666"
)

// sspec describes one slot of a hand-built volume.
type sspec struct {
	ID         luks.SlotID
	Kind       luks.SlotKind
	TPM        *luks.TPM2 // for KindTPM2; nil = PIN, PCRs 0+7+14
	Shared     bool       // add a second token referencing the slot
	FileBacked bool
}

func pw(id luks.SlotID) sspec  { return sspec{ID: id, Kind: luks.KindPassword} }
func rec(id luks.SlotID) sspec { return sspec{ID: id, Kind: luks.KindRecovery} }
func tpm(id luks.SlotID, pcrs ...int) sspec {
	return sspec{ID: id, Kind: luks.KindTPM2, TPM: &luks.TPM2{PIN: true, PinFormat: luks.PinArgon2id, PCRs: pcrs}}
}
func fido(id luks.SlotID) sspec { return sspec{ID: id, Kind: luks.KindFIDO2} }

func tokenType(k luks.SlotKind) string {
	switch k {
	case luks.KindRecovery:
		return luks.TokenRecovery
	case luks.KindTPM2:
		return luks.TokenTPM2
	case luks.KindFIDO2:
		return luks.TokenFIDO2
	case luks.KindPKCS11:
		return luks.TokenPKCS11
	case luks.KindOther:
		return "vendor-x"
	}
	return ""
}

// mkVol builds a volume the way luks.Parse would: token IDs ascend with slot
// order, a slot takes the kind of its first token.
func mkVol(specs ...sspec) *luks.Volume {
	slices.SortFunc(specs, func(a, b sspec) int { return int(a.ID) - int(b.ID) })
	v := &luks.Volume{Device: testDev, UUID: testUUID}
	tid := 0
	for _, s := range specs {
		if s.Kind == luks.KindPassword {
			continue
		}
		t := luks.Token{ID: tid, Type: tokenType(s.Kind), Keyslots: []luks.SlotID{s.ID}}
		if s.Kind == luks.KindTPM2 {
			t.TPM2 = s.TPM
			if t.TPM2 == nil {
				t.TPM2 = &luks.TPM2{PIN: true, PinFormat: luks.PinArgon2id, PCRs: []int{0, 7, 14}}
			}
		}
		v.Tokens = append(v.Tokens, t)
		tid++
	}
	for _, s := range specs {
		if s.Shared {
			v.Tokens = append(v.Tokens, luks.Token{ID: tid, Type: luks.TokenRecovery, Keyslots: []luks.SlotID{s.ID}})
			tid++
		}
	}
	for _, s := range specs {
		sl := luks.Slot{ID: s.ID, Kind: s.Kind, Shared: s.Shared, FileBacked: s.FileBacked}
		for i := range v.Tokens {
			if slices.Contains(v.Tokens[i].Keyslots, s.ID) {
				sl.Token = &v.Tokens[i]
				break
			}
		}
		v.Slots = append(v.Slots, sl)
	}
	return v
}

// goodFacts is a healthy Aurora-like system: everything allows TPM2+PIN.
func goodFacts() probe.Facts {
	return probe.Facts{
		IsRoot:           true,
		SystemdVersion:   262,
		TPMPresent:       probe.Yes,
		SecureBoot:       probe.Yes,
		Lockout:          &probe.Lockout{Counter: 0, MaxAuthFail: 32},
		Platform:         "fedora-atomic",
		UBlue:            true,
		DesktopKeymap:    "us",
		BootKeymap:       "us",
		BootKeymapSource: probe.KeymapFromCmdline,
		Deployments: []probe.Deployment{
			{ID: "booted", Booted: true, SystemdVersion: 262, TPM2Support: probe.Yes},
			{ID: "staged", Staged: true, SystemdVersion: 262, TPM2Support: probe.Yes},
		},
		Devices: []probe.LUKSDevice{{Path: testDev, UUID: testUUID, Version: 2, IsRoot: true}},
	}
}

func refusal(t *testing.T, err error) *Refusal {
	t.Helper()
	var r *Refusal
	if !errors.As(err, &r) {
		t.Fatalf("want *Refusal, got %v", err)
	}
	return r
}

func stepByID(p *Plan, id string) *Step {
	for i := range p.Steps {
		if p.Steps[i].ID == id {
			return &p.Steps[i]
		}
	}
	return nil
}

func stepIDs(p *Plan) []string {
	var out []string
	for _, s := range p.Steps {
		out = append(out, s.ID)
	}
	return out
}

func argv(s *Step) string {
	return s.Cmd.Path + " " + strings.Join(s.Cmd.Args, " ")
}

func hasWarn(p *Plan, sub string) bool {
	return slices.ContainsFunc(p.Warns, func(w string) bool { return strings.Contains(w, sub) })
}

func sid(i int) *luks.SlotID { s := luks.SlotID(i); return &s }
