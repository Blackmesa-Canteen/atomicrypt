package execute

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
)

const (
	testDev  = "/dev/vda3"
	testUUID = "0b7c1d6e-1111-2222-3333-444455556666"
)

// ---------------------------------------------------------------- volumes

type sspec struct {
	ID    luks.SlotID
	Kind  luks.SlotKind
	PCRs  []int
	NoPIN bool // TPM2 slot without a PIN
}

func pw(id luks.SlotID) sspec               { return sspec{ID: id, Kind: luks.KindPassword} }
func rec(id luks.SlotID) sspec              { return sspec{ID: id, Kind: luks.KindRecovery} }
func tpm(id luks.SlotID, pcrs ...int) sspec { return sspec{ID: id, Kind: luks.KindTPM2, PCRs: pcrs} }
func fido(id luks.SlotID) sspec             { return sspec{ID: id, Kind: luks.KindFIDO2} }
func tpmNoPIN(id luks.SlotID, pcrs ...int) sspec {
	return sspec{ID: id, Kind: luks.KindTPM2, PCRs: pcrs, NoPIN: true}
}

func typeOf(k luks.SlotKind) string {
	return map[luks.SlotKind]string{luks.KindRecovery: luks.TokenRecovery, luks.KindTPM2: luks.TokenTPM2,
		luks.KindFIDO2: luks.TokenFIDO2, luks.KindPKCS11: luks.TokenPKCS11, luks.KindOther: "vendor-x"}[k]
}

func kindOf(typ string) luks.SlotKind {
	switch typ {
	case luks.TokenRecovery:
		return luks.KindRecovery
	case luks.TokenTPM2:
		return luks.KindTPM2
	case luks.TokenFIDO2:
		return luks.KindFIDO2
	case luks.TokenPKCS11:
		return luks.KindPKCS11
	}
	return luks.KindOther
}

// ---------------------------------------------------------------- fake disk

// fakeDisk is an in-memory LUKS2 header that interprets cryptsetup and
// systemd-cryptenroll argv the way the real tools would, with fault hooks.
type fakeDisk struct {
	t      *testing.T
	dev    string
	uuid   string
	slots  map[luks.SlotID]bool
	tokens map[int]luks.Token
	fp     map[luks.SlotID]string // slot fingerprints ("" when unset)
	tfp    map[int]string         // token fingerprints
	// keyfiles: slot -> key file path for slots added by luksAddKey with a
	// positional key file; `open --key-file F --key-slot N` succeeds only
	// for the matching pair.
	keyfiles map[luks.SlotID]string
	// enrolled: tokens added by systemd-cryptenroll --tpm2-device in this
	// run. `open --token-only --token-id T` succeeds only for those, so a
	// verify step can never be satisfied by a pre-existing token.
	enrolled map[int]bool

	calls   []runner.Cmd // Secret copied
	secrets [][]byte
	events  *[]string

	fail        map[int]bool            // exit 1 without effect
	applyFail   map[int]bool            // apply effect, then exit 1
	runErr      map[int]error           // return an error without effect
	before      map[int]func(*fakeDisk) // foreign change before the call
	after       map[int]func(*fakeDisk) // extra change after the effect
	hook        func(idx int, c runner.Cmd)
	verifyFails int // failing verify attempts left (wrong passphrase/PIN)
	// pcrDrift: the PCR values changed since the existing TPM2 slots were
	// enrolled, so their policy hashes differ from a new enrollment's and
	// systemd-cryptenroll replaces none of them.
	pcrDrift bool
	// blank: the device has no LUKS header (read returns ErrNoHeader)
	// until luksFormat creates one with password slot 0.
	blank bool
}

func newDisk(t *testing.T, specs ...sspec) *fakeDisk {
	d := &fakeDisk{t: t, dev: testDev, uuid: testUUID, slots: map[luks.SlotID]bool{}, tokens: map[int]luks.Token{},
		fp: map[luks.SlotID]string{}, tfp: map[int]string{}, enrolled: map[int]bool{}, keyfiles: map[luks.SlotID]string{},
		fail: map[int]bool{}, applyFail: map[int]bool{}, runErr: map[int]error{},
		before: map[int]func(*fakeDisk){}, after: map[int]func(*fakeDisk){}, events: new([]string)}
	tid := 0
	for _, s := range specs {
		d.slots[s.ID] = true
		if s.Kind == luks.KindPassword {
			continue
		}
		tok := luks.Token{ID: tid, Type: typeOf(s.Kind), Keyslots: []luks.SlotID{s.ID}}
		if s.Kind == luks.KindTPM2 {
			tok.TPM2 = &luks.TPM2{PIN: !s.NoPIN, PinFormat: luks.PinArgon2id, PCRs: s.PCRs}
			if s.NoPIN {
				tok.TPM2.PinFormat = luks.PinNone
			}
		}
		d.tokens[tid] = tok
		tid++
	}
	return d
}

func (d *fakeDisk) volume() *luks.Volume {
	v := &luks.Volume{Device: d.dev, UUID: d.uuid}
	tids := make([]int, 0, len(d.tokens))
	for id := range d.tokens {
		tids = append(tids, id)
	}
	slices.Sort(tids)
	for _, id := range tids {
		t := d.tokens[id]
		t.Fingerprint = d.tfp[id]
		t.Keyslots = slices.Clone(t.Keyslots)
		if t.TPM2 != nil {
			c := *t.TPM2
			c.PCRs = slices.Clone(c.PCRs)
			t.TPM2 = &c
		}
		v.Tokens = append(v.Tokens, t)
	}
	sids := make([]luks.SlotID, 0, len(d.slots))
	for id := range d.slots {
		sids = append(sids, id)
	}
	slices.Sort(sids)
	for _, id := range sids {
		s := luks.Slot{ID: id, Kind: luks.KindPassword, Type: luks.KeyslotTypeLUKS2, Fingerprint: d.fp[id]}
		n := 0
		for i := range v.Tokens {
			if slices.Contains(v.Tokens[i].Keyslots, id) {
				if n == 0 {
					s.Token = &v.Tokens[i]
					s.Kind = kindOf(v.Tokens[i].Type)
				}
				n++
			}
		}
		s.Shared = n > 1
		v.Slots = append(v.Slots, s)
	}
	return v
}

func (d *fakeDisk) read(ctx context.Context, dev string) (*luks.Volume, error) {
	if dev != d.dev {
		return nil, fmt.Errorf("no such device %s", dev)
	}
	if d.blank {
		return nil, ErrNoHeader
	}
	return d.volume(), nil
}

func (d *fakeDisk) freeSlot() luks.SlotID {
	for i := luks.SlotID(0); ; i++ {
		if !d.slots[i] {
			return i
		}
	}
}

func (d *fakeDisk) freeToken() int {
	for i := 0; ; i++ {
		if _, ok := d.tokens[i]; !ok {
			return i
		}
	}
}

func (d *fakeDisk) human(id luks.SlotID) bool {
	if !d.slots[id] {
		return false
	}
	for _, t := range d.tokens {
		if slices.Contains(t.Keyslots, id) {
			return t.Type == luks.TokenRecovery
		}
	}
	return true
}

func (d *fakeDisk) removeSlot(id luks.SlotID) {
	delete(d.slots, id)
	delete(d.keyfiles, id)
	delete(d.fp, id)
	for tid, t := range d.tokens {
		t.Keyslots = slices.DeleteFunc(t.Keyslots, func(k luks.SlotID) bool { return k == id })
		if len(t.Keyslots) == 0 {
			delete(d.tokens, tid)
			delete(d.tfp, tid)
			delete(d.enrolled, tid)
		} else {
			d.tokens[tid] = t
		}
	}
}

// addSlot adds a slot of kind at the lowest free ID; tid is its new token
// (-1 for a password slot).
func (d *fakeDisk) addSlot(kind luks.SlotKind, tpm2 *luks.TPM2) (id luks.SlotID, tid int) {
	id = d.freeSlot()
	d.slots[id] = true
	d.fp[id] = fmt.Sprintf("slot-%d-gen-%d", id, len(d.calls))
	tid = -1
	if kind != luks.KindPassword {
		tid = d.freeToken()
		d.tokens[tid] = luks.Token{ID: tid, Type: typeOf(kind), Keyslots: []luks.SlotID{id}, TPM2: tpm2}
		d.tfp[tid] = fmt.Sprintf("token-%d-gen-%d", tid, len(d.calls))
	}
	return id, tid
}

func (d *fakeDisk) Run(ctx context.Context, c runner.Cmd) (runner.Result, error) {
	idx := len(d.calls)
	cc := c
	cc.Args = slices.Clone(c.Args)
	cc.Secret = bytes.Clone(c.Secret)
	d.calls = append(d.calls, cc)
	if c.Secret != nil {
		d.secrets = append(d.secrets, bytes.Clone(c.Secret))
	}
	*d.events = append(*d.events, "run")
	if d.hook != nil {
		d.hook(idx, c)
	}
	if f := d.before[idx]; f != nil {
		f(d)
	}
	if err := d.runErr[idx]; err != nil {
		return runner.Result{ExitCode: -1}, err
	}
	if d.fail[idx] {
		return runner.Result{ExitCode: 1}, nil
	}
	code := d.apply(c)
	if f := d.after[idx]; f != nil {
		f(d)
	}
	if d.applyFail[idx] && code == 0 {
		code = 1
	}
	return runner.Result{ExitCode: code}, nil
}

func atoiSlot(s string) luks.SlotID { n, _ := strconv.Atoi(s); return luks.SlotID(n) }

func flag(args []string, f string) (string, bool) {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == f {
			return args[i+1], true
		}
	}
	return "", false
}

// apply interprets argv; it returns the tool's exit code.
func (d *fakeDisk) apply(c runner.Cmd) int {
	a := c.Args
	if !slices.Contains(a, d.dev) {
		return 4
	}
	for _, x := range a {
		if strings.Contains(x, "{") {
			d.t.Errorf("unresolved placeholder reached the runner: %q", a)
			return 1
		}
	}
	switch c.Path {
	case runner.Cryptsetup:
		switch a[0] {
		case "luksFormat":
			typed := slices.Contains(a, "--verify-passphrase") && c.Stdin == runner.StdinTTY && c.Secret == nil
			generated := slices.Contains(a, "/dev/fd/3") && len(c.Secret) > 0
			if !typed && !generated {
				return 1
			}
			d.blank = false
			d.uuid = "f0f0f0f0-1111-2222-3333-444455556666"
			d.slots, d.tokens, d.keyfiles = map[luks.SlotID]bool{0: true}, map[int]luks.Token{}, map[luks.SlotID]string{}
			d.fp = map[luks.SlotID]string{0: fmt.Sprintf("slot-0-gen-%d", len(d.calls))}
			return 0
		case "luksAddKey":
			if slices.Contains(a, "--key-file") {
				d.t.Errorf("luksAddKey authorized by a key file: %q", a)
				return 1
			}
			if _, ok := flag(a, "--key-slot"); !ok {
				// Key file enrollment: any typed human secret authorizes;
				// the new key is the positional file.
				nv, _ := flag(a, "--new-key-slot")
				nw := atoiSlot(nv)
				human := false
				for id := range d.slots {
					human = human || (d.human(id) && d.keyfiles[id] == "")
				}
				if !human || d.slots[nw] || c.Stdin != runner.StdinTTY {
					return 1
				}
				d.slots[nw] = true
				d.fp[nw] = fmt.Sprintf("slot-%d-gen-%d", nw, len(d.calls))
				d.keyfiles[nw] = a[len(a)-1]
				return 0
			}
			ov, _ := flag(a, "--key-slot")
			nv, _ := flag(a, "--new-key-slot")
			old, nw := atoiSlot(ov), atoiSlot(nv)
			if !d.human(old) || d.slots[nw] {
				return 1
			}
			if slices.Contains(a, "/dev/fd/3") {
				if len(c.Secret) == 0 {
					return 1
				}
			} else if c.Stdin != runner.StdinTTY || slices.Contains(a, "--verify-passphrase") {
				// Typed: cryptsetup asks on the TTY (new passphrase twice);
				// --verify-passphrase would also ask for the old one twice.
				return 1
			}
			d.slots[nw] = true
			d.fp[nw] = fmt.Sprintf("slot-%d-gen-%d", nw, len(d.calls))
			return 0
		case "open":
			if !slices.Contains(a, "--test-passphrase") {
				d.t.Errorf("open without --test-passphrase: %q", a)
				return 1
			}
			if tv, ok := flag(a, "--token-id"); ok {
				id, _ := strconv.Atoi(tv)
				if t, ok := d.tokens[id]; !ok || t.Type != luks.TokenTPM2 || !d.enrolled[id] {
					return 1
				}
			} else if kf, ok := flag(a, "--key-file"); ok {
				ks, _ := flag(a, "--key-slot")
				if d.keyfiles[atoiSlot(ks)] != kf {
					return 2
				}
			} else {
				ks, _ := flag(a, "--key-slot")
				if !d.human(atoiSlot(ks)) || d.keyfiles[atoiSlot(ks)] != "" {
					return 2
				}
			}
			if d.verifyFails > 0 {
				d.verifyFails--
				return 2
			}
			return 0
		case "luksKillSlot":
			id := atoiSlot(a[3])
			if !d.slots[id] {
				return 1
			}
			d.removeSlot(id)
			return 0
		}
	case runner.SystemdCryptenroll:
		switch {
		case slices.Contains(a, "--recovery-key"):
			d.addSlot(luks.KindRecovery, nil)
			return 0
		case slices.Contains(a, "--tpm2-device=auto"):
			var pcrs []int
			pin := false
			for _, x := range a {
				if v, ok := strings.CutPrefix(x, "--tpm2-pcrs="); ok {
					for _, p := range strings.Split(v, "+") {
						n, _ := strconv.Atoi(p)
						pcrs = append(pcrs, n)
					}
				}
				pin = pin || x == "--tpm2-with-pin=yes" || x == "--tpm2-with-pin=direct"
			}
			slices.Sort(pcrs)
			// systemd v262 cryptenroll-tpm2.c: search_policy_hash() looks for
			// an existing token with the same policy hash (PCR selection,
			// current PCR values, PIN flag) before the new one is added; with
			// a PIN it re-enrolls anyway and wipes the first match afterwards.
			wipe := luks.SlotID(-1)
			if pin && !d.pcrDrift {
				tids := make([]int, 0, len(d.tokens))
				for id := range d.tokens {
					tids = append(tids, id)
				}
				slices.Sort(tids)
				for _, id := range tids {
					t := d.tokens[id]
					if t.Type == luks.TokenTPM2 && t.TPM2 != nil && t.TPM2.PIN && slices.Equal(normPCRs(t.TPM2.PCRs), pcrs) && len(t.Keyslots) > 0 {
						wipe = t.Keyslots[0]
						break
					}
				}
			}
			_, tid := d.addSlot(luks.KindTPM2, &luks.TPM2{PIN: pin, PinFormat: luks.PinArgon2id, PCRs: pcrs})
			d.enrolled[tid] = true
			if wipe >= 0 {
				d.removeSlot(wipe)
			}
			return 0
		default:
			for _, x := range a {
				if v, ok := strings.CutPrefix(x, "--wipe-slot="); ok {
					for _, s := range strings.Split(v, ",") {
						if !d.slots[atoiSlot(s)] {
							return 1
						}
					}
					for _, s := range strings.Split(v, ",") {
						d.removeSlot(atoiSlot(s))
					}
					return 0
				}
			}
		}
	}
	d.t.Errorf("fake disk does not understand %s %q", c.Path, a)
	return 1
}

func normPCRs(in []int) []int {
	out := slices.Clone(in)
	slices.Sort(out)
	return out
}

func (d *fakeDisk) argv(i int) string {
	return d.calls[i].Path + " " + strings.Join(d.calls[i].Args, " ")
}

// ---------------------------------------------------------------- UI, journal

type fakeUI struct {
	events  *[]string
	banners []string
	warns   []string
	infos   []string
	shown   [][]byte
	showErr error
}

func (u *fakeUI) Banner(m string) {
	u.banners = append(u.banners, m)
	*u.events = append(*u.events, "banner")
}
func (u *fakeUI) Info(m string) { u.infos = append(u.infos, m) }
func (u *fakeUI) Warn(m string) { u.warns = append(u.warns, m) }
func (u *fakeUI) ShowSecret(ctx context.Context, label string, s []byte) error {
	u.shown = append(u.shown, bytes.Clone(s))
	*u.events = append(*u.events, "show")
	return u.showErr
}

type fakeJournal struct {
	events  *[]string
	writes  []Intent
	cur     *Intent
	clears  int
	failAt  map[int]error // write index -> error
	nWrites int
}

func (j *fakeJournal) Write(in Intent) error {
	n := j.nWrites
	j.nWrites++
	if err := j.failAt[n]; err != nil {
		return err
	}
	j.writes = append(j.writes, in)
	c := in
	j.cur = &c
	*j.events = append(*j.events, "journal:"+in.StepID)
	return nil
}
func (j *fakeJournal) Read() (*Intent, error) { return j.cur, nil }
func (j *fakeJournal) Clear() error {
	j.clears++
	j.cur = nil
	*j.events = append(*j.events, "clear")
	return nil
}

// ---------------------------------------------------------------- env

type env struct {
	disk  *fakeDisk
	ui    *fakeUI
	j     *fakeJournal
	audit *bytes.Buffer
	gen   [][]byte // every secret handed out, for zeroing checks
	ex    *Executor
}

const genSecret = "kfth-rxvb-pdne-sgcu-jtkx-bhvr-nfpd"

func newEnv(t *testing.T, d *fakeDisk) *env {
	e := &env{disk: d, audit: &bytes.Buffer{}}
	e.ui = &fakeUI{events: d.events}
	e.j = &fakeJournal{events: d.events, failAt: map[int]error{}}
	e.ex = &Executor{
		Runner:  d,
		Read:    d.read,
		Journal: e.j,
		Audit:   e.audit,
		UI:      e.ui,
		Generate: func() ([]byte, error) {
			s := []byte(genSecret)
			e.gen = append(e.gen, s)
			return s, nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC) },
	}
	return e
}

func facts() probe.Facts {
	return probe.Facts{
		SystemdVersion: 262, TPMPresent: probe.Yes, SecureBoot: probe.Yes, UBlue: true,
		Lockout:       &probe.Lockout{MaxAuthFail: 32},
		DesktopKeymap: "us", BootKeymap: "us", BootKeymapSource: probe.KeymapFromCmdline,
		Deployments: []probe.Deployment{{ID: "a", Booted: true, SystemdVersion: 262, TPM2Support: probe.Yes}},
		Devices:     []probe.LUKSDevice{{Path: testDev, UUID: testUUID, Version: 2, IsRoot: true}},
	}
}

func build(t *testing.T, req plan.Request, d *fakeDisk) *plan.Plan {
	t.Helper()
	p, err := plan.Build(req, d.volume(), facts())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

var errBoom = errors.New("boom")
