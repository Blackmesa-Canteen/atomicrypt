package plan

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
)

// PlaceholderBase is the first ID used for slots and tokens in Plan.After
// whose real ID is only known at run time.
const PlaceholderBase = 100

// Placeholder returns the argv placeholder for kind (PHNewSlot or PHNewToken)
// of step stepID, e.g. "{new-slot:enroll}".
func Placeholder(kind, stepID string) string { return "{" + PlaceholderKey(kind, stepID) + "}" }

// PlaceholderKey returns the key under which the executor records a resolved
// placeholder value, e.g. "new-slot:enroll".
func PlaceholderKey(kind, stepID string) string { return kind + ":" + stepID }

// ResolveArgs returns a copy of args with every placeholder replaced by
// values[key]. An unknown or unresolved placeholder is an error.
func ResolveArgs(args []string, values map[string]string) ([]string, error) {
	out := make([]string, len(args))
	for i, a := range args {
		r, err := resolveArg(a, values)
		if err != nil {
			return nil, err
		}
		out[i] = r
	}
	return out, nil
}

func resolveArg(a string, values map[string]string) (string, error) {
	var b strings.Builder
	for {
		start := strings.IndexByte(a, '{')
		if start < 0 {
			b.WriteString(a)
			return b.String(), nil
		}
		end := strings.IndexByte(a[start:], '}')
		if end < 0 {
			return "", fmt.Errorf("unterminated placeholder in %q", a)
		}
		key := a[start+1 : start+end]
		kind, step, ok := strings.Cut(key, ":")
		if !ok || (kind != PHNewSlot && kind != PHNewToken) || step == "" {
			return "", fmt.Errorf("unknown placeholder {%s}", key)
		}
		v, ok := values[key]
		if !ok {
			return "", fmt.Errorf("placeholder {%s} is not resolved yet", key)
		}
		b.WriteString(a[:start])
		b.WriteString(v)
		a = a[start+end+1:]
	}
}

// placeholderSteps returns the step IDs referenced by placeholders of kind in args.
func placeholderSteps(args []string, kind string) []string {
	var out []string
	prefix := "{" + kind + ":"
	for _, a := range args {
		for {
			i := strings.Index(a, prefix)
			if i < 0 {
				break
			}
			rest := a[i+len(prefix):]
			j := strings.IndexByte(rest, '}')
			if j < 0 {
				break
			}
			out = append(out, rest[:j])
			a = rest[j+1:]
		}
	}
	return out
}

func slotArg(id luks.SlotID) string { return strconv.Itoa(int(id)) }

// PCRString formats a PCR list for --tpm2-pcrs, e.g. "0+7+14".
func PCRString(pcrs []int) string {
	s := make([]string, len(pcrs))
	for i, p := range pcrs {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, "+")
}

// Argv builders, one per row of design §7.5. Golden-tested.

// argsAddTyped: no --verify-passphrase. Interactively (no -q) cryptsetup
// already asks for the new passphrase twice; with the flag it would also ask
// for the current one twice.
func argsAddTyped(dev string, old, nw luks.SlotID) []string {
	return []string{"luksAddKey", "--disable-external-tokens",
		"--key-slot", slotArg(old), "--new-key-slot", slotArg(nw), dev}
}

func argsAddGenerated(dev string, old, nw luks.SlotID) []string {
	return []string{"luksAddKey", "--disable-external-tokens",
		"--key-slot", slotArg(old), "--new-key-slot", slotArg(nw), dev, "/dev/fd/3"}
}

// argsAddKeyfile (v0.2): no --key-slot, so cryptsetup accepts any existing
// passphrase or recovery key typed on the TTY; the new key is the positional
// file (--key-file would mean the EXISTING key, i.e. authorizing with a file).
func argsAddKeyfile(dev string, nw luks.SlotID, keyfile string) []string {
	return []string{"luksAddKey", "--disable-external-tokens", "--new-key-slot", slotArg(nw), dev, keyfile}
}

// argsVerifyKeyfile (v0.2) proves that the file on disk opens exactly the new
// slot; nothing is typed.
func argsVerifyKeyfile(dev, keyfile string, slot luks.SlotID) []string {
	return []string{"open", "--test-passphrase", "--disable-external-tokens", "--tries=1",
		"--key-file", keyfile, "--key-slot", slotArg(slot), dev}
}

// argsFormatTyped (v0.3): -q only skips cryptsetup's own "Type YES"
// confirmation (atomicrypt's typed serial/size confirmation replaces it);
// --verify-passphrase makes it still ask for the new passphrase twice.
func argsFormatTyped(dev string) []string {
	return []string{"luksFormat", "-q", "--type", "luks2", "--verify-passphrase", dev}
}

// argsFormatGenerated (v0.3): the passphrase is the positional key file,
// read from fd 3 without a trailing newline.
func argsFormatGenerated(dev string) []string {
	return []string{"luksFormat", "-q", "--type", "luks2", dev, "/dev/fd/3"}
}

func argsVerifySlot(dev, slot string) []string {
	return []string{"open", "--test-passphrase", "--disable-external-tokens", "--tries=1", "--key-slot", slot, dev}
}

func argsKillSlot(dev, slot string) []string {
	return []string{"luksKillSlot", "-q", dev, slot}
}

// argsEnrollTPM2: "--tpm2-pcrlock=" (empty) disables automatic use of a
// pcrlock policy; the option exists only since systemd 255, and older
// versions have no pcrlock to pick up. argon2Mem, when non-empty, caps the
// Argon2id memory of the PIN hash (--tpm2-argon2id-memory, systemd >= 262).
func argsEnrollTPM2(dev string, pcrs []int, pinMode string, systemd int, argon2Mem string) []string {
	args := []string{"--tpm2-device=auto", "--tpm2-pcrs=" + PCRString(pcrs)}
	if systemd >= minSystemdPCRLock {
		args = append(args, "--tpm2-pcrlock=")
	}
	args = append(args, "--tpm2-public-key=", "--tpm2-with-pin="+pinMode)
	if argon2Mem != "" {
		args = append(args, "--tpm2-argon2id-memory="+argon2Mem)
	}
	return append(args, dev)
}

func argsVerifyTPM2(dev, token string) []string {
	return []string{"open", "--test-passphrase", "--tries=1", "--token-only", "--token-id", token, dev}
}

func argsWipe(dev string, slots []string) []string {
	return []string{"--wipe-slot=" + strings.Join(slots, ","), dev}
}

func argsRecovery(dev string) []string {
	return []string{"--recovery-key", dev}
}

// FormatSlotList renders slot IDs as "1,3" ("" for none), the format of the
// resolved value under KeyRemoved.
func FormatSlotList(ids []luks.SlotID) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = slotArg(id)
	}
	return strings.Join(s, ",")
}

// ParseSlotList parses the output of FormatSlotList.
func ParseSlotList(v string) ([]luks.SlotID, error) {
	if v == "" {
		return nil, nil
	}
	var out []luks.SlotID
	for _, x := range strings.Split(v, ",") {
		n, err := strconv.Atoi(x)
		if err != nil || n < 0 || n > 31 {
			return nil, fmt.Errorf("bad slot ID %q in %q", x, v)
		}
		out = append(out, luks.SlotID(n))
	}
	return out, nil
}

// ExceptRemoved returns st's argv and expected removals with the slots in
// gone left out (Step.ExceptRemovedBy). skip is true when nothing is left to
// remove. A step without ExceptRemovedBy, or an empty gone, is returned as is.
func ExceptRemoved(st *Step, gone []luks.SlotID) (args []string, removed []luks.SlotID, skip bool, err error) {
	if st.ExceptRemovedBy == "" || len(gone) == 0 {
		return st.Cmd.Args, st.Expect.Removed, false, nil
	}
	if st.Action != ActWipeSlots {
		return nil, nil, false, fmt.Errorf("%s cannot leave out slots removed by step %q", st.Action, st.ExceptRemovedBy)
	}
	keep := func(x string) bool {
		return !slices.ContainsFunc(gone, func(g luks.SlotID) bool { return slotArg(g) == x })
	}
	n := 0
	for _, a := range st.Cmd.Args {
		v, ok := strings.CutPrefix(a, "--wipe-slot=")
		if !ok {
			args = append(args, a)
			continue
		}
		n++
		var left []string
		for _, x := range strings.Split(v, ",") {
			if keep(x) {
				left = append(left, x)
			}
		}
		if len(left) == 0 {
			skip = true
			continue
		}
		args = append(args, "--wipe-slot="+strings.Join(left, ","))
	}
	if n != 1 {
		return nil, nil, false, fmt.Errorf("wipe-slots argv must contain exactly one --wipe-slot=, got %q", st.Cmd.Args)
	}
	for _, id := range st.Expect.Removed {
		if !slices.Contains(gone, id) {
			removed = append(removed, id)
		}
	}
	if skip != (len(removed) == 0 && len(st.Expect.RemovedNew) == 0) {
		return nil, nil, false, fmt.Errorf("step %q: --wipe-slot list and Expect disagree after leaving out %v", st.ID, gone)
	}
	if skip {
		return nil, nil, true, nil
	}
	return args, removed, false, nil
}

// removalTargets extracts the slot arguments of kill and wipe argv.
func removalTargets(a Action, args []string) ([]string, error) {
	switch a {
	case ActKillSlot:
		if len(args) != 4 || args[0] != "luksKillSlot" || args[1] != "-q" {
			return nil, fmt.Errorf("kill-slot argv must be luksKillSlot -q DEV SLOT, got %q", args)
		}
		return []string{args[3]}, nil
	case ActWipeSlots:
		var out []string
		n := 0
		for _, x := range args {
			if v, ok := strings.CutPrefix(x, "--wipe-slot="); ok {
				n++
				out = strings.Split(v, ",")
			}
		}
		if n != 1 || len(out) == 0 {
			return nil, fmt.Errorf("wipe-slots argv must contain exactly one --wipe-slot=, got %q", args)
		}
		return out, nil
	}
	return nil, fmt.Errorf("action %s removes nothing", a)
}

// flagValue returns the argument after flag in args, e.g. "3" for
// "--key-slot" in [... --key-slot 3 ...].
func flagValue(args []string, flag string) (string, bool) {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			return args[i+1], true
		}
	}
	return "", false
}

func hasArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}
