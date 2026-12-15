package execute

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
)

// slotSig and tokenSig are the parts of a slot or token that sameState and
// diff compare. FileBacked is left out because it is not in the header.
// Fingerprint makes a slot or token that another tool replaced in place
// (same ID) count as a change.
type slotSig struct {
	Kind        luks.SlotKind
	Shared      bool
	Token       int // -1 = none
	Unbound     bool
	Fingerprint string
}

type tokenSig struct {
	Type        string
	Keyslots    []luks.SlotID
	TPM2        *luks.TPM2
	Fingerprint string
}

func slotSigs(v *luks.Volume) map[luks.SlotID]slotSig {
	m := make(map[luks.SlotID]slotSig, len(v.Slots))
	for _, s := range v.Slots {
		t := -1
		if s.Token != nil {
			t = s.Token.ID
		}
		m[s.ID] = slotSig{Kind: s.Kind, Shared: s.Shared, Token: t, Unbound: s.Unbound, Fingerprint: s.Fingerprint}
	}
	return m
}

func tokenSigs(v *luks.Volume) map[int]tokenSig {
	m := make(map[int]tokenSig, len(v.Tokens))
	for _, t := range v.Tokens {
		ks := slices.Clone(t.Keyslots)
		slices.Sort(ks)
		var tp *luks.TPM2
		if t.TPM2 != nil {
			c := *t.TPM2
			// reflect.DeepEqual treats nil and empty slices as different.
			if len(c.PCRs) == 0 {
				c.PCRs = nil
			}
			tp = &c
		}
		m[t.ID] = tokenSig{Type: t.Type, Keyslots: ks, TPM2: tp, Fingerprint: t.Fingerprint}
	}
	return m
}

// sameState reports how b differs from a (nil if equal).
func sameState(a, b *luks.Volume) error {
	if a.UUID != b.UUID {
		return fmt.Errorf("volume UUID changed from %q to %q", a.UUID, b.UUID)
	}
	if !reflect.DeepEqual(slotSigs(a), slotSigs(b)) {
		return fmt.Errorf("keyslots changed: %s -> %s", describe(a), describe(b))
	}
	if !reflect.DeepEqual(tokenSigs(a), tokenSigs(b)) {
		return fmt.Errorf("tokens changed: %s -> %s", describe(a), describe(b))
	}
	return nil
}

// describe renders a slot table compactly, e.g. "[0:password 1:tpm2(t0)]".
func describe(v *luks.Volume) string {
	out := "["
	for i, s := range v.Slots {
		if i > 0 {
			out += " "
		}
		out += fmt.Sprintf("%d:%s", s.ID, s.Kind)
		if s.Token != nil {
			out += fmt.Sprintf("(t%d)", s.Token.ID)
		}
	}
	return out + "]"
}

// change is the observed difference between two snapshots.
type change struct {
	added       []luks.Slot // sorted by ID
	removed     []luks.SlotID
	addedTokens []luks.Token
}

// diff computes the change from pre to post. Untouched slots must keep their
// kind and token mapping, surviving tokens must be unchanged, removed tokens
// must reference only removed slots, and new tokens only new slots.
func diff(pre, post *luks.Volume) (change, error) {
	var c change
	if pre.UUID != post.UUID {
		return c, fmt.Errorf("volume UUID changed from %q to %q", pre.UUID, post.UUID)
	}
	ps, qs := slotSigs(pre), slotSigs(post)
	for _, s := range pre.Slots {
		q, ok := qs[s.ID]
		if !ok {
			c.removed = append(c.removed, s.ID)
			continue
		}
		if q != ps[s.ID] {
			return c, fmt.Errorf("untouched slot %d changed (%+v -> %+v)", s.ID, ps[s.ID], q)
		}
	}
	for _, s := range post.Slots {
		if _, ok := ps[s.ID]; !ok {
			c.added = append(c.added, s)
		}
	}
	slices.SortFunc(c.added, func(a, b luks.Slot) int { return int(a.ID) - int(b.ID) })
	slices.Sort(c.removed)

	pt, qt := tokenSigs(pre), tokenSigs(post)
	for id, t := range pt {
		q, ok := qt[id]
		if !ok {
			for _, k := range t.Keyslots {
				if !slices.Contains(c.removed, k) {
					return c, fmt.Errorf("token %d disappeared although its slot %d remains", id, k)
				}
			}
			continue
		}
		if !reflect.DeepEqual(t, q) {
			return c, fmt.Errorf("token %d changed", id)
		}
	}
	for _, t := range post.Tokens {
		for _, k := range t.Keyslots {
			if _, ok := qs[k]; !ok {
				return c, fmt.Errorf("token %d references missing slot %d", t.ID, k)
			}
		}
		if _, ok := pt[t.ID]; ok {
			continue
		}
		for _, k := range t.Keyslots {
			if _, old := ps[k]; old {
				return c, fmt.Errorf("new token %d references pre-existing slot %d", t.ID, k)
			}
		}
		c.addedTokens = append(c.addedTokens, t)
	}
	slices.SortFunc(c.addedTokens, func(a, b luks.Token) int { return a.ID - b.ID })
	return c, nil
}

func tokenTypeOf(k luks.SlotKind) string {
	switch k {
	case luks.KindRecovery:
		return luks.TokenRecovery
	case luks.KindTPM2:
		return luks.TokenTPM2
	}
	return ""
}

// match requires c to be exactly what e describes (I6). Besides the required
// removals, at most one slot of e.MayRemove may have disappeared; mayGone
// reports which.
func match(c change, e plan.Expect, resolved map[string]string) (mayGone []luks.SlotID, err error) {
	want := slices.Clone(e.Removed)
	for _, st := range e.RemovedNew {
		v, ok := resolved[plan.PlaceholderKey(plan.PHNewSlot, st)]
		if !ok {
			return nil, fmt.Errorf("slot added by step %q is unknown", st)
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, err
		}
		want = append(want, luks.SlotID(n))
	}
	slices.Sort(want)
	var extra []luks.SlotID
	for _, id := range c.removed {
		if !slices.Contains(want, id) {
			extra = append(extra, id)
		}
	}
	missing := slices.ContainsFunc(want, func(id luks.SlotID) bool { return !slices.Contains(c.removed, id) })
	switch {
	case missing:
		return nil, fmt.Errorf("expected slots %v removed, got %v", want, c.removed)
	case len(extra) == 0:
	case len(e.MayRemove) == 0:
		return nil, fmt.Errorf("expected slots %v removed, got %v", want, c.removed)
	case len(extra) > 1 || !slices.Contains(e.MayRemove, extra[0]):
		return nil, fmt.Errorf("expected slots %v removed and at most one of %v, got %v", want, e.MayRemove, c.removed)
	default:
		mayGone = extra
	}

	gotKinds := make([]luks.SlotKind, len(c.added))
	for i, s := range c.added {
		gotKinds[i] = s.Kind
	}
	wantKinds := slices.Clone(e.Added)
	slices.Sort(gotKinds)
	slices.Sort(wantKinds)
	if !slices.Equal(gotKinds, wantKinds) {
		return nil, fmt.Errorf("expected new slots of kinds %v, got %v", wantKinds, gotKinds)
	}
	if len(e.AddedIDs) > 0 {
		ids := make([]luks.SlotID, len(c.added))
		for i, s := range c.added {
			ids[i] = s.ID
		}
		w := slices.Clone(e.AddedIDs)
		slices.Sort(w)
		if !slices.Equal(ids, w) {
			return nil, fmt.Errorf("expected new slots %v, got %v", w, ids)
		}
	}

	nTok := 0
	for _, s := range c.added {
		tt := tokenTypeOf(s.Kind)
		if tt == "" {
			continue
		}
		nTok++
		found := 0
		for _, t := range c.addedTokens {
			if t.Type == tt && len(t.Keyslots) == 1 && t.Keyslots[0] == s.ID {
				found++
			}
		}
		if found != 1 {
			return nil, fmt.Errorf("new %s slot %d has %d matching new tokens, want 1", s.Kind, s.ID, found)
		}
	}
	if len(c.addedTokens) != nTok {
		return nil, fmt.Errorf("expected %d new tokens, got %d", nTok, len(c.addedTokens))
	}
	return mayGone, nil
}
