package plan

import (
	"fmt"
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

func argsVerifySlot(dev, slot string) []string {
	return []string{"open", "--test-passphrase", "--disable-external-tokens", "--tries=1", "--key-slot", slot, dev}
}

func argsKillSlot(dev, slot string) []string {
	return []string{"luksKillSlot", "-q", dev, slot}
}

// argsEnrollTPM2: "--tpm2-pcrlock=" (empty) disables automatic use of a
// pcrlock policy; the option exists only since systemd 255, and older
// versions have no pcrlock to pick up.
func argsEnrollTPM2(dev string, pcrs []int, pinMode string, systemd int) []string {
	args := []string{"--tpm2-device=auto", "--tpm2-pcrs=" + PCRString(pcrs)}
	if systemd >= minSystemdPCRLock {
		args = append(args, "--tpm2-pcrlock=")
	}
	return append(args, "--tpm2-public-key=", "--tpm2-with-pin="+pinMode, dev)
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

// flagValue returns the value following flag in args ("--key-slot" "3").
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
