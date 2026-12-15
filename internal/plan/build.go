package plan

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
)

// Build returns the plan for req, or a *Refusal. Other errors mean malformed
// input (e.g. PCR 99) or an internal bug.
func Build(req Request, v *luks.Volume, f probe.Facts) (*Plan, error) {
	if v == nil {
		return nil, errors.New("plan: nil volume")
	}
	if v.Device == "" {
		return nil, errors.New("plan: volume has no device path")
	}
	var (
		p    *Plan
		tpm2 *luks.TPM2
		err  error
	)
	switch r := req.(type) {
	case PassphraseChange:
		p, err = buildPassphrase(r, v, f)
	case *PassphraseChange:
		p, err = buildPassphrase(*r, v, f)
	case RecoveryAdd:
		p, err = buildRecovery(r, v)
	case *RecoveryAdd:
		p, err = buildRecovery(*r, v)
	case TPMEnroll:
		p, tpm2, err = buildTPM(r, v, f)
	case *TPMEnroll:
		p, tpm2, err = buildTPM(*r, v, f)
	case DataDiskAutoUnlock:
		p, err = buildDataDisk(r, v)
	case *DataDiskAutoUnlock:
		p, err = buildDataDisk(*r, v)
	case DataDiskCreate:
		p, err = buildCreate(r, v, f)
	case *DataDiskCreate:
		p, err = buildCreate(*r, v, f)
	default:
		return nil, fmt.Errorf("plan: unsupported request %T", req)
	}
	if err != nil {
		return nil, err
	}
	after, err := Simulate(p)
	if err != nil {
		return nil, fmt.Errorf("plan: internal error, generated plan fails the safety check: %w", err)
	}
	if tpm2 != nil {
		for i := range after.Tokens {
			if t := &after.Tokens[i]; t.ID >= PlaceholderBase && t.Type == luks.TokenTPM2 {
				t.TPM2 = tpm2
			}
		}
	}
	if p.DataDisk != nil {
		// The new data-disk slot's secret is the key file; mark it so it is
		// shown as "password (file-backed)".
		for i := range after.Slots {
			if after.Slots[i].ID == p.DataDisk.Slot {
				after.Slots[i].FileBacked = true
			}
		}
	}
	p.After = after
	return p, nil
}

func refuse(inv, reason, hint string) *Refusal {
	return &Refusal{Invariant: inv, Reason: reason, Hint: hint}
}

func newPlan(op string, v *luks.Volume) *Plan {
	return &Plan{Op: op, Device: v.Device, UUID: v.UUID, Before: cloneVolume(v)}
}

// cloneVolume deep-copies v so the plan does not alias the caller's data.
func cloneVolume(v *luks.Volume) luks.Volume {
	out := luks.Volume{Device: v.Device, UUID: v.UUID}
	for _, t := range v.Tokens {
		t.Keyslots = slices.Clone(t.Keyslots)
		if t.TPM2 != nil {
			c := *t.TPM2
			c.PCRs = slices.Clone(c.PCRs)
			t.TPM2 = &c
		}
		out.Tokens = append(out.Tokens, t)
	}
	for _, s := range v.Slots {
		if orig := s.Token; orig != nil {
			s.Token = nil
			for i := range out.Tokens {
				if out.Tokens[i].ID == orig.ID {
					s.Token = &out.Tokens[i]
					break
				}
			}
			if s.Token == nil { // token not listed in v.Tokens; keep a copy
				c := *orig
				s.Token = &c
			}
		}
		out.Slots = append(out.Slots, s)
	}
	return out
}

func cs(args ...string) runner.Cmd {
	return runner.Cmd{Path: runner.Cryptsetup, Args: args}
}

func ce(args ...string) runner.Cmd {
	return runner.Cmd{Path: runner.SystemdCryptenroll, Args: args}
}

func tty(c runner.Cmd) runner.Cmd { c.Stdin = runner.StdinTTY; return c }

func ptr[T any](v T) *T { return &v }

func humanSlots(v *luks.Volume) []luks.Slot {
	var out []luks.Slot
	for _, s := range v.Slots {
		if s.Human() {
			out = append(out, s)
		}
	}
	return out
}

func slotList(ss []luks.Slot) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = slotArg(s.ID)
	}
	return out
}

// ---------------------------------------------------------------- passphrase

func buildPassphrase(r PassphraseChange, v *luks.Volume, f probe.Facts) (*Plan, error) {
	old, err := pickPasswordSlot(r.Slot, v)
	if err != nil {
		return nil, err
	}
	nw, ok := v.FreeSlot()
	if !ok {
		return nil, refuse("precondition", "no free keyslot for the new passphrase", "")
	}
	p := newPlan("passphrase-change", v)
	dev := v.Device

	// I5: keymap of every bootable initramfs vs. the desktop layout.
	kw, ref := checkKeymap(f, r.Generate, r.KeymapConfirmed)
	if ref != nil {
		return nil, ref
	}
	p.Warns = append(p.Warns, kw...)
	if sl, _ := v.Slot(old); sl.FileBacked {
		p.Warns = append(p.Warns, fmt.Sprintf("slot %d is also stored in a key file referenced by /etc/crypttab; that file will stop working after the change", old))
	}

	var steps []Step
	add := Step{
		ID:          "add",
		Action:      ActAddPassphrase,
		Attempts:    1,
		Expect:      Expect{Added: []luks.SlotKind{luks.KindPassword}, AddedIDs: []luks.SlotID{nw}},
		ProvesHuman: true,
		ProvenSlot:  ptr(old),
		Rollback: &Step{
			ID:          "rollback-add",
			Action:      ActKillSlot,
			Description: fmt.Sprintf("remove the new passphrase slot %d", nw),
			Cmd:         cs(argsKillSlot(dev, slotArg(nw))...),
			Attempts:    1,
			Expect:      Expect{RemovedNew: []string{"add"}},
		},
	}
	if r.Generate {
		steps = append(steps, Step{
			ID:          "generate",
			Action:      ActGenerateSecret,
			Description: "generate a new passphrase, show it once and have you type it back",
			Attempts:    1,
		})
		add.Description = fmt.Sprintf("add the generated passphrase to slot %d, authorized by the current passphrase (slot %d)", nw, old)
		add.Prompt = fmt.Sprintf("your CURRENT disk passphrase (slot %d) only; the new one is passed in automatically", old)
		add.Cmd = tty(cs(argsAddGenerated(dev, old, nw)...))
		add.UsesSecret = true
	} else {
		add.Description = fmt.Sprintf("add a new passphrase to slot %d, authorized by the current passphrase (slot %d)", nw, old)
		add.Prompt = fmt.Sprintf("your CURRENT disk passphrase (slot %d) once, then the NEW passphrase twice (not the TPM PIN)", old)
		add.Cmd = tty(cs(argsAddTyped(dev, old, nw)...))
	}
	verifyPrompt := "your NEW disk passphrase, typed by hand exactly as at boot"
	if r.Generate {
		verifyPrompt = "the NEW generated passphrase, typed exactly as shown (words: single spaces between words; letters: letters only, no spaces)"
	}
	steps = append(steps, add,
		Step{
			ID:            "verify",
			Action:        ActVerifySlot,
			Description:   fmt.Sprintf("verify the new passphrase by typing it (slot %d)", nw),
			Prompt:        verifyPrompt,
			Cmd:           tty(cs(argsVerifySlot(dev, slotArg(nw))...)),
			Attempts:      3,
			ProvesHuman:   true,
			ProvenNewSlot: "add",
		},
		Step{
			ID:              "kill-old",
			Action:          ActKillSlot,
			Description:     fmt.Sprintf("remove the old passphrase slot %d", old),
			Cmd:             cs(argsKillSlot(dev, slotArg(old))...),
			Attempts:        1,
			Expect:          Expect{Removed: []luks.SlotID{old}},
			PointOfNoReturn: true,
		})
	p.Steps = steps
	p.Proves = []string{
		fmt.Sprintf("you know the current passphrase (slot %d)", old),
		fmt.Sprintf("the new passphrase unlocks slot %d when typed by hand", nw),
	}
	p.NotProv = []string{"that the boot prompt uses the same keyboard layout as this session"}
	p.Warns = append(p.Warns, "old LUKS header backups still accept the old passphrase")
	return p, nil
}

func pickPasswordSlot(want *luks.SlotID, v *luks.Volume) (luks.SlotID, error) {
	pw := v.SlotsOfKind(luks.KindPassword)
	if want != nil {
		s, ok := v.Slot(*want)
		if !ok {
			return 0, refuse("precondition", fmt.Sprintf("slot %d does not exist", *want), "")
		}
		if s.Kind != luks.KindPassword {
			return 0, refuse("precondition", fmt.Sprintf("slot %d is a %s slot, not a passphrase slot", s.ID, s.Kind), "")
		}
		if s.Shared {
			return 0, refuse("I6", fmt.Sprintf("slot %d is shared by several tokens", s.ID), "")
		}
		return s.ID, nil
	}
	switch len(pw) {
	case 0:
		return 0, refuse("precondition", "no passphrase slot found (all slots are token-bound)", "")
	case 1:
		if pw[0].Shared {
			return 0, refuse("I6", fmt.Sprintf("slot %d is shared by several tokens", pw[0].ID), "")
		}
		return pw[0].ID, nil
	}
	return 0, refuse("precondition", fmt.Sprintf("several passphrase slots (%s); choose one", strings.Join(slotList(pw), ", ")), "--slot N")
}

// ---------------------------------------------------------------- recovery

// provesEnrollAuth is what a systemd-cryptenroll enrollment proves: it may
// reuse a passphrase cached in the kernel keyring instead of asking.
const provesEnrollAuth = "an existing passphrase or recovery key was accepted (systemd-cryptenroll may reuse one cached in the kernel keyring)"

func buildRecovery(r RecoveryAdd, v *luks.Volume) (*Plan, error) {
	if len(humanSlots(v)) == 0 {
		return nil, refuse("I4", "no passphrase or recovery-key slot exists to authorize the enrollment", "")
	}
	if _, ok := v.FreeSlot(); !ok {
		return nil, refuse("precondition", "no free keyslot for the recovery key", "")
	}
	old := v.SlotsOfKind(luks.KindRecovery)
	p := newPlan("recovery-add", v)
	dev := v.Device
	if r.Replace {
		for _, s := range v.Slots {
			if s.Shared {
				return nil, refuse("I6", fmt.Sprintf("slot %d is shared by several tokens; cannot tell which recovery slots to replace", s.ID), "")
			}
		}
		if len(old) == 0 {
			p.Warns = append(p.Warns, "there is no recovery key to replace; a new one is added")
		}
	} else if len(old) > 0 {
		p.Warns = append(p.Warns, fmt.Sprintf("a recovery key already exists (slot %s); both will work", strings.Join(slotList(old), ", ")))
	}
	newSlot := Placeholder(PHNewSlot, "enroll")
	p.Steps = []Step{
		{
			ID:          "enroll",
			Action:      ActEnrollRecovery,
			Description: "enroll a new recovery key; systemd-cryptenroll shows it once",
			Prompt:      "your CURRENT disk passphrase or recovery key; then WRITE DOWN the new recovery key shown",
			Cmd:         tty(ce(argsRecovery(dev)...)),
			Attempts:    1,
			Expect:      Expect{Added: []luks.SlotKind{luks.KindRecovery}},
			ProvesHuman: true,
			Rollback: &Step{
				ID:          "rollback-enroll",
				Action:      ActWipeSlots,
				Description: "remove the new recovery key",
				Cmd:         ce(argsWipe(dev, []string{newSlot})...),
				Attempts:    1,
				Expect:      Expect{RemovedNew: []string{"enroll"}},
			},
		},
		{
			ID:            "verify",
			Action:        ActVerifySlot,
			Description:   "verify the new recovery key by typing it in full",
			Prompt:        "the NEW recovery key, typed in full from what you wrote down",
			Cmd:           tty(cs(argsVerifySlot(dev, newSlot)...)),
			Attempts:      3,
			ProvesHuman:   true,
			ProvenNewSlot: "enroll",
		},
	}
	if r.Replace && len(old) > 0 {
		ids := make([]luks.SlotID, len(old))
		for i, s := range old {
			ids[i] = s.ID
		}
		p.Steps = append(p.Steps, Step{
			ID:              "wipe-old",
			Action:          ActWipeSlots,
			Description:     fmt.Sprintf("remove the old recovery key slot(s) %s", strings.Join(slotList(old), ", ")),
			Cmd:             ce(argsWipe(dev, slotList(old))...),
			Attempts:        1,
			Expect:          Expect{Removed: ids},
			PointOfNoReturn: true,
		})
	}
	p.Proves = []string{
		provesEnrollAuth,
		"the new recovery key was recorded correctly and unlocks its slot when typed",
	}
	return p, nil
}

// ---------------------------------------------------------------- TPM2

func buildTPM(r TPMEnroll, v *luks.Volume, f probe.Facts) (*Plan, *luks.TPM2, error) {
	op := "tpm-enroll"
	if r.ChangePIN {
		op = "tpm-change-pin"
	}
	if r.PinMode != "" && r.PinMode != "yes" && r.PinMode != "direct" {
		return nil, nil, fmt.Errorf("plan: PIN mode must be \"yes\" or \"direct\", got %q", r.PinMode)
	}
	for _, pcr := range r.PCRs {
		if pcr < 0 || pcr > 23 {
			return nil, nil, fmt.Errorf("plan: PCR %d out of range 0..23", pcr)
		}
	}
	if f.TPMPresent != probe.Yes {
		return nil, nil, refuse("precondition", "no usable TPM2 device was detected", "systemd-analyze has-tpm2")
	}
	switch {
	case f.SystemdVersion == 0:
		return nil, nil, refuse("precondition", "could not determine the systemd version; TPM2+PIN enrollment needs systemd 253 or newer", "systemctl --version")
	case f.SystemdVersion < minSystemdTPM:
		return nil, nil, refuse("precondition", fmt.Sprintf("systemd %d is too old for TPM2+PIN enrollment; it needs systemd 253 or newer", f.SystemdVersion), "")
	}
	if len(humanSlots(v)) == 0 {
		return nil, nil, refuse("I4", "no passphrase or recovery-key slot exists to authorize the enrollment and as a fallback", "")
	}
	if _, ok := v.FreeSlot(); !ok {
		return nil, nil, refuse("precondition", "no free keyslot for the TPM2 enrollment", "")
	}
	for _, s := range v.Slots {
		if s.Shared {
			return nil, nil, refuse("I6", fmt.Sprintf("slot %d is shared by several tokens", s.ID), "")
		}
	}
	oldTPM := v.SlotsOfKind(luks.KindTPM2)
	for _, s := range oldTPM {
		if t := s.Token; t != nil && t.TPM2 != nil && (t.TPM2.PCRLock || t.TPM2.SignedPolicy) {
			return nil, nil, refuse("precondition",
				fmt.Sprintf("TPM2 slot %d uses systemd-pcrlock or a signed PCR policy, which atomicrypt does not manage", s.ID), "")
		}
	}

	p := newPlan(op, v)
	dev := v.Device

	// Root volume: every booted or staged initramfs must be able to use TPM2.
	isRoot, known := false, false
	for _, d := range f.Devices {
		if d.UUID != "" && d.UUID == v.UUID {
			known = true
			isRoot = isRoot || d.IsRoot
		}
	}
	if !known {
		p.Warns = append(p.Warns, "could not tell whether this is the root volume")
	}
	if isRoot {
		checked := 0
		for _, d := range f.Deployments {
			if !d.Booted && !d.Staged {
				continue
			}
			checked++
			switch d.TPM2Support {
			case probe.No:
				return nil, nil, refuse("I5",
					fmt.Sprintf("the initramfs of deployment %s lacks TPM2 support; the TPM could not unlock the disk at boot", d.ID),
					"add the tpm2-tss dracut module to the initramfs (Fedora Atomic: rpm-ostree initramfs --enable --arg=--add --arg=tpm2-tss)")
			case probe.Unknown:
				p.Warns = append(p.Warns, fmt.Sprintf("could not confirm TPM2 support in the initramfs of deployment %s; if it is missing you get the passphrase prompt at boot", d.ID))
			}
		}
		if checked == 0 {
			p.Warns = append(p.Warns, "no booted or staged deployment found; TPM2 support in the initramfs is unconfirmed")
		}
	}

	// I9: dictionary-attack budget.
	switch {
	case f.Lockout == nil:
		p.Warns = append(p.Warns, "could not read the TPM lockout counter; every wrong PIN counts toward the TPM's dictionary-attack lockout")
	case f.Lockout.InLockout:
		return nil, nil, refuse("I9", "the TPM is in dictionary-attack lockout", "wait for the lockout to expire, or clear it in firmware")
	case f.Lockout.Remaining() < 3:
		return nil, nil, refuse("I9", fmt.Sprintf("only %d PIN attempts remain before TPM lockout", f.Lockout.Remaining()), "wait for the lockout counter to decrease")
	}

	pcrs, err := choosePCRs(r, oldTPM, f)
	if err != nil {
		return nil, nil, err
	}
	for _, pcr := range pcrs {
		if !slices.Contains(PCRAllowlist, pcr) && !r.Expert {
			return nil, nil, refuse("I5",
				fmt.Sprintf("PCR %d changes between deployments or boots; the TPM would likely not unlock at next boot", pcr),
				"use PCRs from {0,1,2,3,5,7,14}, or --expert")
		}
	}
	if slices.Contains(pcrs, 7) {
		switch f.SecureBoot {
		case probe.No:
			return nil, nil, refuse("I5", "PCR 7 is meaningless while Secure Boot is off", "enable Secure Boot, or choose PCRs without 7")
		case probe.Unknown:
			p.Warns = append(p.Warns, "could not determine the Secure Boot state; PCR 7 is only meaningful with Secure Boot on")
		}
	}

	pinMode, warn, err := choosePinMode(r.PinMode, f.SystemdVersion, f.Deployments)
	if err != nil {
		return nil, nil, err
	}
	if warn != "" {
		p.Warns = append(p.Warns, warn)
	}

	// systemd-cryptenroll replaces an old TPM2+PIN slot with the same PCR
	// policy by itself (Expect.MayRemove). The PCR bank of the new
	// enrollment is picked by systemd at run time, so the bank is not
	// compared: listing a slot that cannot match costs nothing, missing one
	// that does would stop the run (I6).
	var mayRemove []luks.SlotID
	for _, s := range oldTPM {
		if t := s.Token; t != nil && t.TPM2 != nil && t.TPM2.PIN && slices.Equal(normPCRs(t.TPM2.PCRs), pcrs) {
			mayRemove = append(mayRemove, s.ID)
		}
	}
	argon2Mem := ""
	desc := fmt.Sprintf("enroll TPM2+PIN bound to PCRs %s (PIN mode %s)", PCRString(pcrs), pinMode)
	if pinMode == "yes" && f.SystemdVersion >= minSystemdDirect && f.MemTotalBytes >= argon2CapMinMem {
		argon2Mem = argon2MemCap
		desc = fmt.Sprintf("enroll TPM2+PIN bound to PCRs %s (PIN mode %s, Argon2id PIN hashing capped at 1 GiB of memory)", PCRString(pcrs), pinMode)
	}
	// mayText names the slot(s) systemd may replace; it replaces at most one.
	var mayText string
	rollbackDesc := "remove the new TPM2 slot"
	switch len(mayRemove) {
	case 0:
	case 1:
		mayText = "old TPM2 slot " + slotArg(mayRemove[0])
	default:
		mayText = "one of the old TPM2 slots " + strings.Join(slotList(slotsByID(v, mayRemove)), ", ")
	}
	if mayText != "" {
		desc += fmt.Sprintf("; systemd-cryptenroll may itself replace %s (same PCR policy) after unlocking the new slot with the new PIN", mayText)
		rollbackDesc += " (only if systemd-cryptenroll did not replace an old one)"
	}

	newSlot := Placeholder(PHNewSlot, "enroll")
	p.Steps = []Step{
		{
			ID:          "enroll",
			Action:      ActEnrollTPM2,
			Description: desc,
			Prompt:      "your CURRENT disk passphrase or recovery key (not the TPM PIN), then the NEW TPM PIN twice",
			Cmd:         tty(ce(argsEnrollTPM2(dev, pcrs, pinMode, f.SystemdVersion, argon2Mem)...)),
			Attempts:    1,
			Expect:      Expect{Added: []luks.SlotKind{luks.KindTPM2}, MayRemove: mayRemove},
			ProvesHuman: true,
			Rollback: &Step{
				ID:          "rollback-enroll",
				Action:      ActWipeSlots,
				Description: rollbackDesc,
				Cmd:         ce(argsWipe(dev, []string{newSlot})...),
				Attempts:    1,
				Expect:      Expect{RemovedNew: []string{"enroll"}},
			},
		},
		{
			ID:          "verify",
			Action:      ActVerifyTPM2,
			Description: "verify the new TPM2 slot unlocks with the new PIN (at most 2 tries)",
			Prompt:      "the NEW TPM PIN (wrong PINs count toward TPM lockout)",
			Cmd:         tty(cs(argsVerifyTPM2(dev, Placeholder(PHNewToken, "enroll"))...)),
			Attempts:    2,
		},
	}
	if len(oldTPM) > 0 {
		ids := make([]luks.SlotID, len(oldTPM))
		for i, s := range oldTPM {
			ids[i] = s.ID
		}
		wipe := Step{
			ID:              "wipe-old",
			Action:          ActWipeSlots,
			Description:     fmt.Sprintf("remove the old TPM2 slot(s) %s", strings.Join(slotList(oldTPM), ", ")),
			Cmd:             ce(argsWipe(dev, slotList(oldTPM))...),
			Attempts:        1,
			Expect:          Expect{Removed: ids},
			PointOfNoReturn: true,
		}
		if len(mayRemove) > 0 {
			wipe.ExceptRemovedBy = "enroll"
			wipe.Description += " that systemd-cryptenroll did not already replace (skipped if none is left)"
		}
		p.Steps = append(p.Steps, wipe)
	}
	p.Proves = []string{
		provesEnrollAuth,
		"the new TPM2 slot unlocks with the new PIN in the current boot state",
	}
	p.NotProv = []string{
		"that the PCRs will match at next boot; the first reboot is the real test, and the passphrase prompt is the fallback",
	}
	if mayText != "" {
		p.NotProv = append(p.NotProv, fmt.Sprintf(
			"that %s can be restored if a later step fails: systemd-cryptenroll replaces an old TPM2 slot with the same PCR policy itself, after unlocking the new slot with the new PIN, and that cannot be undone automatically (your passphrase or recovery key is not affected)",
			mayText))
	}
	p.Warns = append(p.Warns, "wrong PIN entries count toward the TPM's dictionary-attack lockout")

	format := luks.PinPBKDF2
	if pinMode == "yes" && f.SystemdVersion >= 262 {
		format = luks.PinArgon2id
	}
	return p, &luks.TPM2{PIN: true, PinFormat: format, PCRs: pcrs}, nil
}

func normPCRs(in []int) []int {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func choosePCRs(r TPMEnroll, oldTPM []luks.Slot, f probe.Facts) ([]int, error) {
	var sets [][]int
	for _, s := range oldTPM {
		var pcrs []int
		if s.Token != nil && s.Token.TPM2 != nil {
			pcrs = normPCRs(s.Token.TPM2.PCRs)
		}
		if !slices.ContainsFunc(sets, func(x []int) bool { return slices.Equal(x, pcrs) }) {
			sets = append(sets, pcrs)
		}
	}
	if r.ChangePIN {
		if r.PCRs != nil {
			return nil, refuse("precondition", "change-pin keeps the existing PCRs; do not pass PCRs", "tpm enroll --pcrs ...")
		}
		if len(oldTPM) == 0 {
			return nil, refuse("precondition", "change-pin needs an existing TPM2 enrollment; there is none", "tpm enroll")
		}
	}
	var pcrs []int
	switch {
	case r.PCRs != nil:
		pcrs = normPCRs(r.PCRs)
	case len(sets) > 1:
		return nil, refuse("precondition", "existing TPM2 slots use different PCR sets", "tpm enroll --pcrs ...")
	case len(sets) == 1:
		pcrs = sets[0]
	case f.UBlue:
		pcrs = []int{0, 7, 14}
	default:
		pcrs = []int{7}
	}
	if len(pcrs) == 0 {
		return nil, refuse("precondition", "no PCR binding; a TPM2 enrollment needs at least one PCR", "tpm enroll --pcrs ...")
	}
	return pcrs, nil
}

// Argon2id PIN hashing (--tpm2-with-pin=yes from systemd 262 on): left to
// itself systemd-cryptenroll sizes the memory cost by the RAM of the
// enrolling machine (up to half of it), and every boot pays that cost in
// the initramfs. With at least argon2CapMinMem bytes of RAM it is capped at
// argon2MemCap; smaller machines keep systemd's own (smaller) choice.
const (
	argon2MemCap    = "1G" // 1 GiB; keep the plan text in buildTPM in sync
	argon2CapMinMem = 4 << 30
)

// slotsByID returns the slots of v with the given IDs, in v's order.
func slotsByID(v *luks.Volume, ids []luks.SlotID) []luks.Slot {
	var out []luks.Slot
	for _, s := range v.Slots {
		if slices.Contains(ids, s.ID) {
			out = append(out, s)
		}
	}
	return out
}

// Minimum systemd versions of the RUNNING systemd-cryptenroll.
const (
	minSystemdTPM     = 253 // salted (PBKDF2) PINs
	minSystemdPCRLock = 255 // --tpm2-pcrlock=
	minSystemdDirect  = 262 // --tpm2-with-pin=direct; "yes" means Argon2id
)

// choosePinMode picks --tpm2-with-pin. The running systemd-cryptenroll
// decides what the value means: below 262 only "yes" exists and enrolls a
// PBKDF2 PIN. From 262 on "yes" means Argon2id, unlockable only by systemd
// >= 262, so the default is "yes" only when every deployment the user may
// boot is known to have it; else "direct" (PBKDF2). An explicit "yes" is
// kept, with a warning.
func choosePinMode(req string, running int, deps []probe.Deployment) (mode, warn string, err error) {
	if running < minSystemdDirect {
		if req == "direct" {
			return "", "", fmt.Errorf("plan: PIN mode \"direct\" needs systemd %d or newer (running %d)", minSystemdDirect, running)
		}
		return "yes", fmt.Sprintf("systemd %d enrolls the PIN with PBKDF2; Argon2id PINs need systemd %d", running, minSystemdDirect), nil
	}
	allNew, seen := true, false
	for _, d := range deps {
		if d.Booted || d.Staged || d.Rollback || d.Pinned {
			seen = true
			if d.SystemdVersion < 262 {
				allNew = false
			}
		}
	}
	ok := allNew && seen
	switch req {
	case "yes":
		if !ok {
			return "yes", "a bootable deployment may have systemd older than 262; it cannot use an Argon2id PIN and will ask for the passphrase instead", nil
		}
		return "yes", "", nil
	case "direct":
		return "direct", "", nil
	}
	if ok {
		return "yes", "", nil
	}
	return "direct", "", nil
}
