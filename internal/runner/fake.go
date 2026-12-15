package runner

import (
	"context"
	"fmt"
	"slices"
	"sync"
)

// Call records one invocation seen by a Fake. Secret content is never kept,
// only its length (-1 when Cmd.Secret was nil).
type Call struct {
	Path      string
	Args      []string
	Stdin     StdinMode
	SecretLen int
}

// Expectation is one scripted response. Create it with Fake.Expect or
// Fake.ExpectMatch, then set the response.
type Expectation struct {
	desc    string
	match   func(Cmd) bool
	result  Result
	err     error
	handler func(Cmd) (Result, error)
	times   int // calls it serves in total
	used    int
}

// Returns sets a canned Result.
func (e *Expectation) Returns(r Result) *Expectation { e.result = r; return e }

// Fails makes the call return err (a start/wait failure).
func (e *Expectation) Fails(err error) *Expectation { e.err = err; return e }

// Handler computes the response from the Cmd (e.g. to inspect Secret).
func (e *Expectation) Handler(h func(Cmd) (Result, error)) *Expectation { e.handler = h; return e }

// Times sets how many calls the expectation serves (default 1).
func (e *Expectation) Times(n int) *Expectation { e.times = n; return e }

// Fake is a scripted Runner for tests. Expectations are matched in
// registration order; the first unexhausted match wins. Unmatched calls
// return an error and are still recorded.
type Fake struct {
	mu        sync.Mutex
	exps      []*Expectation
	calls     []Call
	unmatched []Call
}

// NewFake returns an empty Fake.
func NewFake() *Fake { return &Fake{} }

// Expect registers an expectation for an exact path and argv.
func (f *Fake) Expect(path string, args ...string) *Expectation {
	want := slices.Clone(args)
	return f.add(fmt.Sprintf("%s %q", path, args), func(c Cmd) bool {
		return c.Path == path && slices.Equal(c.Args, want)
	})
}

// ExpectMatch registers an expectation with a custom matcher.
func (f *Fake) ExpectMatch(desc string, match func(Cmd) bool) *Expectation {
	return f.add(desc, match)
}

func (f *Fake) add(desc string, match func(Cmd) bool) *Expectation {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := &Expectation{desc: desc, match: match, times: 1}
	f.exps = append(f.exps, e)
	return e
}

// Run implements Runner.
func (f *Fake) Run(ctx context.Context, c Cmd) (Result, error) {
	f.mu.Lock()
	call := Call{Path: c.Path, Args: slices.Clone(c.Args), Stdin: c.Stdin, SecretLen: -1}
	if c.Secret != nil {
		call.SecretLen = len(c.Secret)
	}
	f.calls = append(f.calls, call)
	var hit *Expectation
	for _, e := range f.exps {
		if e.used < e.times && e.match(c) {
			hit = e
			e.used++
			break
		}
	}
	if hit == nil {
		f.unmatched = append(f.unmatched, call)
		f.mu.Unlock()
		return Result{}, fmt.Errorf("runner.Fake: unexpected call %s %q", c.Path, c.Args)
	}
	f.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	switch {
	case hit.handler != nil:
		return hit.handler(c)
	case hit.err != nil:
		return Result{}, hit.err
	}
	return hit.result, nil
}

// Calls returns a copy of all recorded calls in order.
func (f *Fake) Calls() []Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// TB is the subset of testing.TB used by AssertDone.
type TB interface {
	Helper()
	Errorf(format string, args ...any)
}

// AssertDone fails t if any expectation was not fully consumed or any call
// was unexpected.
func (f *Fake) AssertDone(t TB) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.exps {
		if e.used < e.times {
			t.Errorf("runner.Fake: expectation %s used %d of %d times", e.desc, e.used, e.times)
		}
	}
	for _, c := range f.unmatched {
		t.Errorf("runner.Fake: unexpected call %s %q", c.Path, c.Args)
	}
}
