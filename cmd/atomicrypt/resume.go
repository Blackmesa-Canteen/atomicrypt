package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/execute"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/secret"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/ui"
)

func (a *app) resumeCmd() *cobra.Command {
	var clearRec bool
	c := &cobra.Command{
		Use:   "resume",
		Short: "Show an unfinished operation (intent record) and the current key slots",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.resume(cmd.Context(), clearRec)
		},
	}
	c.Flags().BoolVar(&clearRec, "clear", false, "remove the intent record after you confirm you reviewed the state")
	return c
}

// resume runs `resume [--clear]`: show the intent record and the current
// key slots, and with clearRec remove the record after confirmation.
func (a *app) resume(ctx context.Context, clearRec bool) error {
	if clearRec {
		// Removing the record is a mutation: harden and take the run lock as
		// guard does, but without guard's refusal when a record exists.
		warns, err := secret.Harden()
		if err != nil {
			return failed(fmt.Errorf(ui.MsgHardenFail, err))
		}
		for _, w := range warns {
			fmt.Fprintln(a.stderr, "WARNING: "+w)
		}
		release, err := acquireLock(a.paths.lock)
		if err != nil {
			return err
		}
		defer release()
	}
	journal := execute.FileJournal{Path: a.paths.journal}
	in, err := journal.Read()
	if err != nil {
		return failed(err)
	}
	if in == nil {
		a.ui.NoIntent()
		return nil
	}
	var cur *luks.Volume
	var curErr error
	if in.Op == plan.OpCreate {
		// The device may have no header at all (design §5.6).
		cur, curErr = blankAwareReader(a.rn)(ctx, in.Device)
	} else if read, err := volumeReader(ctx, a.rn, in.Device); err != nil {
		curErr = err
	} else {
		cur, curErr = read(ctx, in.Device)
	}
	a.ui.RenderIntent(in, cur, curErr)
	if in.Op == plan.OpCreate {
		a.ui.CreateInterrupted(in.Device)
	}
	if !clearRec {
		return nil
	}
	ok, err := a.ui.ConfirmReviewed(ctx)
	if err != nil {
		return failed(err)
	}
	if !ok {
		a.ui.IntentKept()
		return &exitErr{code: exitAborted}
	}
	if err := journal.Clear(); err != nil {
		return failed(err)
	}
	a.ui.IntentCleared()
	return nil
}
