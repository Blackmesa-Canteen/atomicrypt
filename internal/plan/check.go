package plan

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
)

// Check verifies the safety invariants (design §3 I3, I4, I6, I7, I9) of p by
// simulating its steps on p.Before. Both Build and the executor call it.
func Check(p *Plan) error {
	_, err := Simulate(p)
	return err
}

// Simulate runs p's steps on a copy of p.Before, enforcing every invariant
// Check enforces, and returns the simulated end state. Slots and tokens whose
// ID is only known at run time get IDs >= PlaceholderBase.
func Simulate(p *Plan) (luks.Volume, error) {
	if p == nil {
		return luks.Volume{}, errors.New("nil plan")
	}
	if p.Device == "" || p.Device != p.Before.Device {
		return luks.Volume{}, fmt.Errorf("plan device %q does not match volume device %q", p.Device, p.Before.Device)
	}
	if err := checkBlank(p); err != nil {
		return luks.Volume{}, err
	}
	s := newSim(&p.Before)
	for i := range p.Steps {
		if err := s.step(p, &p.Steps[i]); err != nil {
			return luks.Volume{}, fmt.Errorf("step %d (%s): %w", i, p.Steps[i].ID, err)
		}
	}
	if ids := sortedKeys(s.unverified); len(ids) > 0 {
		return luks.Volume{}, fmt.Errorf("I3: slot added by step %q is never verified", ids[0])
	}
	if ids := sortedKeys(s.maybeGone); len(ids) > 0 {
		return luks.Volume{}, fmt.Errorf("slot %d may or may not be removed by step %q: the end state would depend on systemd; a later step must wipe it", ids[0], s.maybeGone[ids[0]])
	}
	return s.volume(&p.Before), nil
}

// tokenPlaceholderBase keeps simulated token IDs apart from simulated slot
// IDs, so a slot argument that names a token (or vice versa) never matches
// by accident.
const tokenPlaceholderBase = 2 * PlaceholderBase

type sim struct {
	slots      map[luks.SlotID]luks.Slot
	tokens     map[int]luks.Token
	original   map[luks.SlotID]bool
	values     map[string]string // placeholder key -> simulated value
	newSlot    map[string]luks.SlotID
	addedKind  map[string]luks.SlotKind // step ID -> kind of the slot it added
	proven     map[luks.SlotID]bool
	anyProven  bool
	unverified map[string]bool
	stepIDs    map[string]bool
	// maybeGone: pre-existing slots an earlier step may have removed
	// (Expect.MayRemove) -> that step's ID. They stay in slots, so every
	// invariant is checked both with and without them.
	maybeGone   map[luks.SlotID]string
	mayRemovers map[string]bool // steps with Expect.MayRemove
	// keyfileOf: add-keyfile step ID -> its key file path. keyfileSlot: the
	// slots those steps added. A key-file slot is a password slot to
	// cryptsetup but never a human method (I4).
	keyfileOf   map[string]string
	keyfileSlot map[luks.SlotID]bool
	generated   bool
	formatted   bool
	pnr         bool
	tpmTries    int
	nextSlot    luks.SlotID
	nextToken   int
}

func newSim(v *luks.Volume) *sim {
	s := &sim{
		slots:       map[luks.SlotID]luks.Slot{},
		tokens:      map[int]luks.Token{},
		original:    map[luks.SlotID]bool{},
		values:      map[string]string{},
		newSlot:     map[string]luks.SlotID{},
		addedKind:   map[string]luks.SlotKind{},
		proven:      map[luks.SlotID]bool{},
		unverified:  map[string]bool{},
		stepIDs:     map[string]bool{},
		maybeGone:   map[luks.SlotID]string{},
		mayRemovers: map[string]bool{},
		keyfileOf:   map[string]string{},
		keyfileSlot: map[luks.SlotID]bool{},
		nextSlot:    PlaceholderBase,
		nextToken:   tokenPlaceholderBase,
	}
	for _, sl := range v.Slots {
		sl.Token = nil // re-linked in volume()
		s.slots[sl.ID] = sl
		s.original[sl.ID] = true
	}
	for _, t := range v.Tokens {
		t.Keyslots = slices.Clone(t.Keyslots)
		s.tokens[t.ID] = t
	}
	return s
}

func (s *sim) humans() int {
	n := 0
	for _, sl := range s.slots {
		if sl.Human() && !s.keyfileSlot[sl.ID] {
			n++
		}
	}
	return n
}

func kindTokenType(k luks.SlotKind) string {
	switch k {
	case luks.KindRecovery:
		return luks.TokenRecovery
	case luks.KindTPM2:
		return luks.TokenTPM2
	}
	return ""
}

func wantTool(a Action) string {
	switch a {
	case ActEnrollRecovery, ActEnrollTPM2, ActWipeSlots:
		return "systemd-cryptenroll"
	}
	return "cryptsetup"
}

func (s *sim) step(p *Plan, st *Step) error {
	if st.ID == "" || s.stepIDs[st.ID] {
		return fmt.Errorf("step ID must be unique and non-empty")
	}
	s.stepIDs[st.ID] = true
	if st.Attempts < 1 {
		return errors.New("attempts must be >= 1")
	}
	if len(st.Cmd.Secret) != 0 {
		return errors.New("a plan must never carry secret bytes")
	}
	e := st.Expect
	removes := len(e.Removed)+len(e.RemovedNew) > 0
	mays := len(e.MayRemove) > 0
	if mays && st.Action != ActEnrollTPM2 {
		return fmt.Errorf("%s cannot remove a slot by itself; only enroll-tpm2 has Expect.MayRemove", st.Action)
	}
	if st.ExceptRemovedBy != "" && st.Action != ActWipeSlots {
		return fmt.Errorf("%s cannot leave out slots removed by an earlier step; only wipe-slots has ExceptRemovedBy", st.Action)
	}

	if st.Action == ActGenerateSecret {
		if s.generated {
			return errors.New("more than one generate-secret step")
		}
		s.generated = true
		if st.Cmd.Path != "" || len(e.Added) > 0 || removes || mays || st.Rollback != nil || st.PointOfNoReturn || st.ProvesHuman || st.UsesSecret {
			return errors.New("generate-secret must not run a command or change slots")
		}
		return nil
	}

	if err := s.checkCmd(p, st); err != nil {
		return err
	}
	args, err := ResolveArgs(st.Cmd.Args, s.values)
	if err != nil {
		return err
	}

	switch st.Action {
	case ActProveHuman, ActVerifySlot, ActVerifyTPM2:
		if len(e.Added) > 0 || removes || mays || st.Rollback != nil || st.PointOfNoReturn {
			return errors.New("prove/verify steps must not change slots")
		}
		if !hasArg(args, "--test-passphrase") || !hasArg(args, "--tries=1") {
			return errors.New("prove/verify argv needs --test-passphrase --tries=1")
		}
		if st.Action == ActVerifyTPM2 {
			if st.ProvesHuman {
				return errors.New("I4: a TPM2 PIN never proves the human floor")
			}
			if !hasArg(args, "--token-only") {
				return errors.New("verify-tpm2 argv needs --token-only")
			}
			// Only a TPM2 token enrolled in this run may be verified: a PIN
			// accepted by some older token proves nothing about the new one.
			tok, _ := flagValue(st.Cmd.Args, "--token-id")
			ids := placeholderSteps([]string{tok}, PHNewToken)
			if len(ids) != 1 || tok != Placeholder(PHNewToken, ids[0]) || s.addedKind[ids[0]] != luks.KindTPM2 {
				return fmt.Errorf("verify-tpm2 --token-id %q is not the token of a TPM2 enrollment in this plan", tok)
			}
			s.tpmTries += st.Attempts
			if s.tpmTries > 2 {
				return errors.New("I9: more than two TPM PIN attempts per run")
			}
			for _, id := range placeholderSteps(st.Cmd.Args, PHNewToken) {
				delete(s.unverified, id)
			}
		} else {
			if !hasArg(args, "--disable-external-tokens") {
				return errors.New("slot verification needs --disable-external-tokens")
			}
			ks, ok := flagValue(args, "--key-slot")
			if !ok {
				return errors.New("slot verification needs --key-slot")
			}
			for id, sl := range s.newSlot {
				if slotArg(sl) == ks {
					if _, kf := s.keyfileOf[id]; kf {
						return fmt.Errorf("slot %s holds a key file; it is verified with verify-keyfile, not by typing", ks)
					}
					delete(s.unverified, id)
				}
			}
		}
	case ActVerifyKeyfile:
		if err := s.verifyKeyfile(st, args); err != nil {
			return err
		}
	case ActAddKeyfile:
		if err := s.checkAddKeyfile(p, st, args); err != nil {
			return err
		}
	case ActFormat:
		if err := s.checkFormat(p, st, args); err != nil {
			return err
		}
	case ActAddPassphrase, ActEnrollRecovery, ActEnrollTPM2:
		want := map[Action]luks.SlotKind{ActAddPassphrase: luks.KindPassword,
			ActEnrollRecovery: luks.KindRecovery, ActEnrollTPM2: luks.KindTPM2}[st.Action]
		if len(e.Added) != 1 || e.Added[0] != want || removes {
			return fmt.Errorf("%s must add exactly one %s slot and remove nothing", st.Action, want)
		}
		if st.Rollback == nil {
			return errors.New("I7: adding step has no rollback")
		}
		if st.PointOfNoReturn {
			return errors.New("an adding step cannot be the point of no return")
		}
		if st.Action != ActAddPassphrase && len(e.AddedIDs) > 0 {
			return fmt.Errorf("%s cannot choose its new slot ID; Expect.AddedIDs must be empty", st.Action)
		}
		if st.Action == ActAddPassphrase {
			if len(e.AddedIDs) != 1 {
				return errors.New("add-passphrase must name its new slot")
			}
			if nk, _ := flagValue(args, "--new-key-slot"); nk != slotArg(e.AddedIDs[0]) {
				return errors.New("add-passphrase --new-key-slot does not match Expect.AddedIDs")
			}
		}
		if st.UsesSecret && st.Action != ActAddPassphrase {
			return errors.New("only add-passphrase may use the generated secret")
		}
		if err := noFileAuth(args); err != nil {
			return err
		}
	case ActKillSlot, ActWipeSlots:
		if len(e.Added) > 0 || !removes || st.Rollback != nil || st.ProvesHuman {
			return errors.New("removal steps must only remove slots")
		}
	default:
		return fmt.Errorf("unknown action %q", st.Action)
	}

	// Proof (I4).
	if st.ProvesHuman {
		if err := s.prove(st, args, false); err != nil {
			return err
		}
	}

	// Removal (I3, I4, I6, I7).
	if removes {
		ids, err := s.resolveRemoval(e)
		if err != nil {
			return err
		}
		if err := s.checkTargets(st.Action, args, ids); err != nil {
			return err
		}
		if err := s.checkExcept(st, ids); err != nil {
			return err
		}
		if err := s.remove(st, ids); err != nil {
			return err
		}
	} else if st.ExceptRemovedBy != "" {
		return errors.New("ExceptRemovedBy on a step that removes nothing")
	}

	// Possible removal by the tool itself (I3, I4, I6), checked before the
	// addition: systemd-cryptenroll unlocks the new slot with the new PIN
	// before it wipes the old one, so only slots of EARLIER steps must be
	// verified by then.
	if mays {
		if err := s.mayRemove(st, args); err != nil {
			return err
		}
	}

	// Addition (I6 fence).
	if len(e.Added) > 0 {
		if err := s.add(st); err != nil {
			return err
		}
		if st.Action == ActAddKeyfile {
			s.keyfileOf[st.ID] = args[len(args)-1] // shape checked by checkAddKeyfile
			s.keyfileSlot[s.newSlot[st.ID]] = true
		}
		if st.ProvesHuman && st.ProvenNewSlot == st.ID {
			if err := s.prove(st, args, true); err != nil {
				return err
			}
		}
		if st.Action != ActFormat { // format has no rollback (checkFormat)
			if err := s.checkRollback(p, st); err != nil {
				return fmt.Errorf("rollback: %w", err)
			}
		}
	}
	if st.PointOfNoReturn {
		s.pnr = true
	}
	return nil
}

func (s *sim) checkCmd(p *Plan, st *Step) error {
	if st.Cmd.Path == "" || !filepath.IsAbs(st.Cmd.Path) {
		return errors.New("command path must be absolute")
	}
	if want := wantTool(st.Action); filepath.Base(st.Cmd.Path) != want {
		return fmt.Errorf("%s must run %s, not %s", st.Action, want, st.Cmd.Path)
	}
	if !hasArg(st.Cmd.Args, p.Device) {
		return errors.New("argv does not name the plan's device")
	}
	for _, a := range st.Cmd.Args {
		if strings.HasPrefix(a, "--unlock-") {
			return fmt.Errorf("I4: %s would authorize with a non-human method", a)
		}
	}
	// A slot placeholder may only stand for a slot and a token placeholder
	// only for a token: their run-time values are unrelated numbers.
	for i, a := range st.Cmd.Args {
		tokenArg := i > 0 && st.Cmd.Args[i-1] == "--token-id"
		if strings.Contains(a, "{"+PHNewToken+":") && !tokenArg {
			return fmt.Errorf("I6: token placeholder %q used where a slot is expected", a)
		}
		if strings.Contains(a, "{"+PHNewSlot+":") && tokenArg {
			return fmt.Errorf("I6: slot placeholder %q used as --token-id", a)
		}
	}
	fd3 := hasArg(st.Cmd.Args, "/dev/fd/3")
	if st.UsesSecret != fd3 {
		return errors.New("UsesSecret and /dev/fd/3 in argv must go together")
	}
	if st.UsesSecret && !s.generated {
		return errors.New("uses the generated secret before it is generated")
	}
	return nil
}

// checkBlank enforces the fence around plans that start without a LUKS
// header (design §5.6): only a datadisk-create plan may, its Before is
// empty, and the first command it runs is the format step.
func checkBlank(p *Plan) error {
	if !p.BlankBefore {
		if p.Op == OpCreate {
			return fmt.Errorf("a %s plan must start from a blank device", OpCreate)
		}
		return nil
	}
	if p.Op != OpCreate {
		return fmt.Errorf("only a %s plan may start without a LUKS header, not %q", OpCreate, p.Op)
	}
	b := p.Before
	if b.UUID != "" || p.UUID != "" || len(b.Slots) > 0 || len(b.Tokens) > 0 {
		return errors.New("a device without a LUKS header has no UUID, slots or tokens")
	}
	for _, st := range p.Steps {
		if st.Action == ActGenerateSecret {
			continue
		}
		if st.Action != ActFormat {
			return fmt.Errorf("the first command on a device without a LUKS header must be format, not %s", st.Action)
		}
		return nil
	}
	return errors.New("a plan for a device without a LUKS header needs a format step")
}

// checkFormat checks the format step (design §7.5 "format"): once, on the
// blank device, the exact argv of one of the two variants on the TTY,
// adding exactly password slot 0, the point of no return without a
// rollback (I7: nothing can undo luksFormat; the intent record is written
// first). Its new slot is verified by a later step (I3).
func (s *sim) checkFormat(p *Plan, st *Step, args []string) error {
	e := st.Expect
	switch {
	case !p.BlankBefore:
		return errors.New("format is only allowed on a device without a LUKS header (BlankBefore)")
	case s.formatted || len(s.slots) > 0 || len(s.tokens) > 0:
		return errors.New("format must run exactly once, on the blank device")
	case len(e.Added) != 1 || e.Added[0] != luks.KindPassword || !slices.Equal(e.AddedIDs, []luks.SlotID{0}) ||
		len(e.Removed)+len(e.RemovedNew)+len(e.MayRemove) > 0:
		return errors.New("format must add exactly password slot 0 and remove nothing")
	case st.Rollback != nil:
		return errors.New("I7: format cannot be undone; it must not have a rollback")
	case !st.PointOfNoReturn:
		return errors.New("I7: format must be the point of no return")
	case st.ProvesHuman:
		return errors.New("I4: format proves nothing; the verify step proves the new passphrase")
	case st.Attempts != 1:
		return errors.New("format runs exactly once")
	case st.Cmd.Stdin != runner.StdinTTY:
		return errors.New("format must run on the TTY")
	}
	want := argsFormatTyped(p.Device)
	if st.UsesSecret {
		want = argsFormatGenerated(p.Device)
	}
	if !slices.Equal(args, want) {
		return fmt.Errorf("format argv must be %q, got %q", want, args)
	}
	s.formatted = true
	return nil
}

// noFileAuth refuses argv that would authorize a new key with a file (I4:
// keyfiles never authorize enrollments; the existing secret is typed).
func noFileAuth(args []string) error {
	for _, a := range args {
		for _, f := range []string{"--key-file", "--volume-key-file", "--master-key-file"} {
			if a == f || strings.HasPrefix(a, f+"=") {
				return fmt.Errorf("I4: %s would authorize with a file instead of a typed secret", f)
			}
		}
	}
	return nil
}

// checkAddKeyfile checks an add-keyfile step (design §7.5 "add keyfile"):
// luksAddKey --disable-external-tokens --new-key-slot NEW DEV KEYFILE,
// authorized by a secret typed on the TTY, adding exactly one password slot
// with the planned ID, with a rollback, never the point of no return.
func (s *sim) checkAddKeyfile(p *Plan, st *Step, args []string) error {
	e := st.Expect
	if len(e.Added) != 1 || e.Added[0] != luks.KindPassword || len(e.Removed)+len(e.RemovedNew) > 0 {
		return errors.New("add-keyfile must add exactly one password slot and remove nothing")
	}
	if st.Rollback == nil {
		return errors.New("I7: adding step has no rollback")
	}
	if st.PointOfNoReturn {
		return errors.New("an adding step cannot be the point of no return")
	}
	if st.UsesSecret {
		return errors.New("add-keyfile reads its key from the key file, not the generated secret")
	}
	if st.Cmd.Stdin != runner.StdinTTY {
		return errors.New("add-keyfile must let the user type the authorizing secret on the TTY")
	}
	if err := noFileAuth(args); err != nil {
		return err
	}
	n := len(args)
	if n < 4 || args[0] != "luksAddKey" || !hasArg(args, "--disable-external-tokens") || args[n-2] != p.Device {
		return fmt.Errorf("add-keyfile argv must be luksAddKey --disable-external-tokens --new-key-slot N DEV KEYFILE, got %q", args)
	}
	kf := args[n-1]
	if !filepath.IsAbs(kf) || filepath.Clean(kf) != kf || strings.HasPrefix(kf, "/dev/") || kf == p.Device || kf != st.Cmd.Args[len(st.Cmd.Args)-1] {
		return fmt.Errorf("add-keyfile key file %q must be a clean absolute path outside /dev", kf)
	}
	if len(e.AddedIDs) != 1 {
		return errors.New("add-keyfile must name its new slot")
	}
	if nk, _ := flagValue(args, "--new-key-slot"); nk != slotArg(e.AddedIDs[0]) {
		return errors.New("add-keyfile --new-key-slot does not match Expect.AddedIDs")
	}
	return nil
}

// verifyKeyfile checks a verify-keyfile step: it must open exactly a slot
// that an add-keyfile step of this plan added, with that step's key file,
// without a prompt. A key file never proves the human floor (I4).
func (s *sim) verifyKeyfile(st *Step, args []string) error {
	e := st.Expect
	if len(e.Added) > 0 || len(e.Removed)+len(e.RemovedNew) > 0 || len(e.MayRemove) > 0 || st.Rollback != nil || st.PointOfNoReturn {
		return errors.New("prove/verify steps must not change slots")
	}
	if st.ProvesHuman {
		return errors.New("I4: a key file never proves the human floor")
	}
	if st.UsesSecret || st.Cmd.Stdin != runner.StdinNull {
		return errors.New("verify-keyfile reads only the key file and must not prompt")
	}
	if len(args) == 0 || args[0] != "open" || !hasArg(args, "--test-passphrase") || !hasArg(args, "--tries=1") || !hasArg(args, "--disable-external-tokens") {
		return errors.New("verify-keyfile argv needs open --test-passphrase --disable-external-tokens --tries=1")
	}
	ks, okS := flagValue(args, "--key-slot")
	kf, okF := flagValue(args, "--key-file")
	if !okS || !okF {
		return errors.New("verify-keyfile needs --key-file and --key-slot")
	}
	for id, path := range s.keyfileOf {
		if sl, ok := s.slots[s.newSlot[id]]; ok && slotArg(sl.ID) == ks {
			if kf != path {
				return fmt.Errorf("verify-keyfile uses key file %q, but slot %s was added with %q", kf, ks, path)
			}
			delete(s.unverified, id)
			return nil
		}
	}
	return fmt.Errorf("verify-keyfile --key-slot %s is not a key-file slot added in this plan", ks)
}

// prove records a human proof. afterAdd is true when the proven slot is the
// one this very step added.
func (s *sim) prove(st *Step, args []string, afterAdd bool) error {
	switch st.Action {
	case ActProveHuman, ActVerifySlot, ActAddPassphrase, ActEnrollRecovery, ActEnrollTPM2:
	default:
		return fmt.Errorf("I4: %s cannot prove a human secret", st.Action)
	}
	if st.ProvenSlot != nil && st.ProvenNewSlot != "" {
		return errors.New("ProvenSlot and ProvenNewSlot are exclusive")
	}
	if st.ProvenNewSlot == st.ID && !afterAdd {
		if len(st.Expect.Added) == 0 {
			return errors.New("ProvenNewSlot names the step itself, which adds no slot")
		}
		return nil // handled after the addition
	}
	var id luks.SlotID
	switch {
	case st.ProvenSlot != nil:
		id = *st.ProvenSlot
	case st.ProvenNewSlot != "":
		n, ok := s.newSlot[st.ProvenNewSlot]
		if !ok {
			return fmt.Errorf("ProvenNewSlot %q added no slot", st.ProvenNewSlot)
		}
		id = n
	default:
		// No slot named: systemd-cryptenroll accepted some typed
		// passphrase or recovery key, but we do not know which slot.
		if st.Action != ActEnrollRecovery && st.Action != ActEnrollTPM2 {
			return errors.New("an unspecific human proof is only possible for enroll steps")
		}
		if s.humans() == 0 {
			return errors.New("I4: no human slot exists that could be typed")
		}
		s.anyProven = true
		return nil
	}
	if st.Action == ActEnrollRecovery || st.Action == ActEnrollTPM2 {
		return errors.New("systemd-cryptenroll cannot be restricted to one slot; its proof is unspecific")
	}
	sl, ok := s.slots[id]
	if !ok || !sl.Human() || s.keyfileSlot[id] {
		return fmt.Errorf("I4: proven slot %d is not an existing human slot", id)
	}
	if ks, _ := flagValue(args, "--key-slot"); ks != slotArg(id) {
		return fmt.Errorf("I4: step types --key-slot %s but claims to prove slot %d", ks, id)
	}
	s.proven[id] = true
	s.anyProven = true
	return nil
}

func (s *sim) resolveRemoval(e Expect) ([]luks.SlotID, error) {
	var ids []luks.SlotID
	ids = append(ids, e.Removed...)
	for _, st := range e.RemovedNew {
		id, ok := s.newSlot[st]
		if !ok {
			return nil, fmt.Errorf("RemovedNew %q added no slot", st)
		}
		ids = append(ids, id)
	}
	slices.Sort(ids)
	if len(slices.Compact(slices.Clone(ids))) != len(ids) {
		return nil, errors.New("a slot is removed twice")
	}
	return ids, nil
}

// checkTargets requires argv to remove exactly the slots Expect names, so the
// executor's post-check cannot be the first to notice a wrong target.
func (s *sim) checkTargets(a Action, args []string, ids []luks.SlotID) error {
	targets, err := removalTargets(a, args)
	if err != nil {
		return err
	}
	if a == ActKillSlot && len(ids) != 1 {
		return errors.New("kill-slot removes exactly one slot")
	}
	want := make([]string, len(ids))
	for i, id := range ids {
		want[i] = slotArg(id)
	}
	slices.Sort(want)
	got := slices.Clone(targets)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		return fmt.Errorf("I6: argv removes %v but Expect says %v", got, want)
	}
	return nil
}

// checkExcept requires a step that removes a slot an earlier step may already
// have removed to leave it out at run time (ExceptRemovedBy), so it never
// targets a missing slot, and the filtered argv to still match Expect.
func (s *sim) checkExcept(st *Step, ids []luks.SlotID) error {
	if by := st.ExceptRemovedBy; by != "" && !s.mayRemovers[by] {
		return fmt.Errorf("ExceptRemovedBy %q is not an earlier step with Expect.MayRemove", by)
	}
	var gone []luks.SlotID
	for _, id := range ids {
		by, ok := s.maybeGone[id]
		if !ok {
			continue
		}
		if st.ExceptRemovedBy != by {
			return fmt.Errorf("I6: slot %d may already be removed by step %q; the step must leave it out then (ExceptRemovedBy)", id, by)
		}
		gone = append(gone, id)
	}
	// At run time at most one of them is gone, so check the filtered argv
	// for each one on its own.
	for _, g := range gone {
		args, removed, skip, err := ExceptRemoved(st, []luks.SlotID{g})
		if err != nil {
			return err
		}
		if skip {
			continue
		}
		rargs, err := ResolveArgs(args, s.values)
		if err != nil {
			return err
		}
		e := st.Expect
		e.Removed = removed
		rids, err := s.resolveRemoval(e)
		if err != nil {
			return err
		}
		if err := s.checkTargets(st.Action, rargs, rids); err != nil {
			return err
		}
	}
	return nil
}

// mayRemove records the slots st may remove by itself (Expect.MayRemove).
// They must be pre-existing, unshared TPM2 slots; a human slot never.
func (s *sim) mayRemove(st *Step, args []string) error {
	pin := false
	for _, a := range args {
		pin = pin || a == "--tpm2-with-pin=yes" || a == "--tpm2-with-pin=direct"
	}
	if !pin {
		return errors.New("Expect.MayRemove needs --tpm2-with-pin=yes or direct (without a PIN systemd-cryptenroll does not replace a slot)")
	}
	ids := slices.Clone(st.Expect.MayRemove)
	slices.Sort(ids)
	if len(slices.Compact(slices.Clone(ids))) != len(ids) {
		return errors.New("Expect.MayRemove lists a slot twice")
	}
	for _, id := range ids {
		sl, ok := s.slots[id]
		switch {
		case !ok:
			return fmt.Errorf("may remove slot %d, which does not exist", id)
		case sl.Human():
			return fmt.Errorf("I4: may remove human slot %d; only an old TPM2 slot may be replaced by systemd-cryptenroll", id)
		case sl.Kind != luks.KindTPM2:
			return fmt.Errorf("I6: may remove slot %d (%s); only an old TPM2 slot may be replaced by systemd-cryptenroll", id, sl.Kind)
		case sl.Shared:
			return fmt.Errorf("I6: may remove slot %d, which is shared by several tokens", id)
		case !s.original[id]:
			return fmt.Errorf("may remove slot %d, which was added in this run", id)
		}
		if by, dup := s.maybeGone[id]; dup {
			return fmt.Errorf("slot %d may already be removed by step %q", id, by)
		}
	}
	if len(s.unverified) > 0 {
		return fmt.Errorf("I3: may remove slots before the new slot of step %q is verified", sortedKeys(s.unverified)[0])
	}
	if !s.anyProven {
		return errors.New("I4: may remove a slot before any human secret was proven in this run")
	}
	for _, id := range ids {
		s.maybeGone[id] = st.ID
	}
	s.mayRemovers[st.ID] = true
	return nil
}

// remove checks a removal by a main (non-rollback) step against I3, I4, I6
// and I7, then applies it.
func (s *sim) remove(st *Step, ids []luks.SlotID) error {
	humanRemoved := false
	for _, id := range ids {
		sl, ok := s.slots[id]
		if !ok {
			return fmt.Errorf("removes slot %d, which does not exist", id)
		}
		switch sl.Kind {
		case luks.KindPassword, luks.KindRecovery, luks.KindTPM2:
		default:
			return fmt.Errorf("I6: slot %d (%s) is outside atomicrypt's fence", id, sl.Kind)
		}
		if sl.Shared {
			return fmt.Errorf("I6: slot %d is shared by several tokens", id)
		}
		if sl.Human() {
			humanRemoved = true
		}
		if s.original[id] && !st.PointOfNoReturn {
			return fmt.Errorf("I7: removing pre-existing slot %d must be the point of no return", id)
		}
	}
	if len(s.unverified) > 0 {
		return fmt.Errorf("I3: removes slots before the new slot of step %q is verified", sortedKeys(s.unverified)[0])
	}
	if humanRemoved {
		survivor := false
		for id := range s.proven {
			if _, ok := s.slots[id]; ok && !slices.Contains(ids, id) {
				survivor = true
			}
		}
		if !survivor {
			return errors.New("I4: removes a human slot without a specific proven human slot that survives")
		}
	} else if !s.anyProven {
		return errors.New("I4: removes a slot before any human secret was proven in this run")
	}
	for _, id := range ids {
		delete(s.slots, id)
		delete(s.proven, id)
		delete(s.maybeGone, id)
		for tid, t := range s.tokens {
			t.Keyslots = slices.DeleteFunc(t.Keyslots, func(k luks.SlotID) bool { return k == id })
			if len(t.Keyslots) == 0 {
				delete(s.tokens, tid)
			} else {
				s.tokens[tid] = t
			}
		}
	}
	if s.humans() == 0 {
		return errors.New("I4: would remove the last human slot")
	}
	return nil
}

func (s *sim) add(st *Step) error {
	e := st.Expect
	k := e.Added[0]
	var id luks.SlotID
	if len(e.AddedIDs) > 0 {
		id = e.AddedIDs[0]
		if id < 0 || id > 31 {
			return fmt.Errorf("slot %d out of range", id)
		}
		if _, used := s.slots[id]; used {
			return fmt.Errorf("slot %d is not free", id)
		}
	} else {
		id = s.nextSlot
		s.nextSlot++
	}
	sl := luks.Slot{ID: id, Kind: k}
	if tt := kindTokenType(k); tt != "" {
		tid := s.nextToken
		s.nextToken++
		s.tokens[tid] = luks.Token{ID: tid, Type: tt, Keyslots: []luks.SlotID{id}}
		s.values[PlaceholderKey(PHNewToken, st.ID)] = strconv.Itoa(tid)
	}
	s.slots[id] = sl
	s.newSlot[st.ID] = id
	s.addedKind[st.ID] = k
	s.values[PlaceholderKey(PHNewSlot, st.ID)] = slotArg(id)
	s.unverified[st.ID] = true
	return nil
}

// checkRollback requires st.Rollback to remove exactly the slot st added.
func (s *sim) checkRollback(p *Plan, st *Step) error {
	rb := st.Rollback
	if rb.Action != ActKillSlot && rb.Action != ActWipeSlots {
		return fmt.Errorf("action %s cannot roll back", rb.Action)
	}
	e := rb.Expect
	if len(e.Added) > 0 || len(e.Removed) > 0 || len(e.MayRemove) > 0 || !slices.Equal(e.RemovedNew, []string{st.ID}) {
		return errors.New("must remove exactly the slot its step added")
	}
	if rb.ExceptRemovedBy != "" || rb.Rollback != nil || rb.PointOfNoReturn || rb.ProvesHuman || rb.UsesSecret || rb.Attempts < 1 || len(rb.Cmd.Secret) > 0 {
		return errors.New("malformed rollback step")
	}
	tmp := &sim{generated: s.generated}
	if err := tmp.checkCmd(p, rb); err != nil {
		return err
	}
	args, err := ResolveArgs(rb.Cmd.Args, s.values)
	if err != nil {
		return err
	}
	return s.checkTargets(rb.Action, args, []luks.SlotID{s.newSlot[st.ID]})
}

func (s *sim) volume(before *luks.Volume) luks.Volume {
	v := luks.Volume{Device: before.Device, UUID: before.UUID}
	for _, id := range sortedKeys(s.tokens) {
		v.Tokens = append(v.Tokens, s.tokens[id])
	}
	for _, id := range sortedKeys(s.slots) {
		sl := s.slots[id]
		sl.Token = nil
		for i := range v.Tokens {
			if slices.Contains(v.Tokens[i].Keyslots, id) {
				sl.Token = &v.Tokens[i]
				break
			}
		}
		v.Slots = append(v.Slots, sl)
	}
	return v
}

func sortedKeys[K interface{ ~int | ~string }, V any](m map[K]V) []K {
	out := make([]K, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
