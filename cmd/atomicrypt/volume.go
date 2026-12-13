package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/execute"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
)

// luksUUID reads the volume UUID with `cryptsetup luksUUID` (read-only).
func luksUUID(ctx context.Context, rn runner.Runner, dev string) (string, error) {
	res, err := rn.Run(ctx, runner.Cmd{
		Path:  runner.Cryptsetup,
		Args:  []string{"luksUUID", dev},
		Stdin: runner.StdinNull,
	})
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("cryptsetup luksUUID %s: exit %d: %s", dev, res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	return strings.TrimSpace(string(res.Stdout)), nil
}

// volumeReader returns a reader that takes a fresh snapshot of dev on every
// call. The UUID is looked up once.
func volumeReader(ctx context.Context, rn runner.Runner, dev string) (execute.VolumeReader, error) {
	uuid, err := luksUUID(ctx, rn, dev)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, device string) (*luks.Volume, error) {
		raw, err := probe.ReadVolumeJSON(ctx, rn, device)
		if err != nil {
			return nil, err
		}
		return luks.Parse(device, uuid, raw)
	}, nil
}
