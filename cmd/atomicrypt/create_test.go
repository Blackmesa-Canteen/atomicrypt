//go:build !integration

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/execute"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/ui"
)

func TestBlankAwareReader(t *testing.T) {
	const dev = "/dev/sdx"
	ctx := context.Background()
	isLuks := func(f *runner.Fake, code int) {
		f.Expect(runner.Cryptsetup, "isLuks", dev).Returns(runner.Result{ExitCode: code})
	}

	f := runner.NewFake()
	isLuks(f, 1)
	if _, err := blankAwareReader(f)(ctx, dev); !errors.Is(err, execute.ErrNoHeader) {
		t.Fatalf("not LUKS: %v", err)
	}
	f.AssertDone(t)

	// Any other failure is an error, never "no header".
	f = runner.NewFake()
	isLuks(f, 4)
	if _, err := blankAwareReader(f)(ctx, dev); err == nil || errors.Is(err, execute.ErrNoHeader) {
		t.Fatalf("access error: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "luks", "testdata", "password-only.json"))
	if err != nil {
		t.Fatal(err)
	}
	f = runner.NewFake()
	isLuks(f, 0)
	f.Expect(runner.Cryptsetup, "luksUUID", dev).Returns(runner.Result{Stdout: []byte("1234\n")})
	f.Expect(runner.Cryptsetup, "luksDump", "--dump-json-metadata", dev).Returns(runner.Result{Stdout: raw})
	v, err := blankAwareReader(f)(ctx, dev)
	if err != nil || v.UUID != "1234" || len(v.Slots) == 0 {
		t.Fatalf("%+v, %v", v, err)
	}
	f.AssertDone(t)
}

func TestCreateRefusedBeforeAnything(t *testing.T) {
	cases := []struct {
		name, device, dev string
		gen               *string
		want              string
	}{
		{"--device", "/dev/sdx", "/dev/sdx", nil, "does not take --device"},
		{"option-like", "", "--all", nil, "invalid device"},
		{"bad --generate", "", "/dev/sdx", ptrTo("digits"), "invalid --generate"},
	}
	for _, c := range cases {
		var out bytes.Buffer
		a := &app{device: c.device, ui: ui.New(nil, &out, false), rn: runner.NewFake()}
		err := a.datadiskCreate(context.Background(), c.dev, createOpts{generate: c.gen})
		var ee *exitErr
		if !errors.As(err, &ee) || ee.code != exitRefused || !strings.Contains(out.String()+ee.msg, c.want) {
			t.Errorf("%s: %v (%s)", c.name, err, out.String())
		}
	}
}

func ptrTo[T any](v T) *T { return &v }

func TestCreateGenerateDefault(t *testing.T) {
	root := (&app{}).rootCommand()
	c, _, err := root.Find([]string{"datadisk", "create"})
	if err != nil {
		t.Fatal(err)
	}
	if g := c.Flags().Lookup("generate"); g == nil || g.NoOptDefVal != ui.StyleWords {
		t.Fatalf("--generate without a value must mean words: %+v", g)
	}
	if err := c.Args(c, nil); err == nil {
		t.Error("DEVICE is required")
	}
	if err := c.Args(c, []string{"/dev/a", "/dev/b"}); err == nil {
		t.Error("only one DEVICE")
	}
}
