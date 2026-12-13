package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/execute"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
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
			ctx := cmd.Context()
			if clearRec {
				// Removing the record is a mutation: same guards as other writers.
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
			if read, err := volumeReader(ctx, a.rn, in.Device); err != nil {
				curErr = err
			} else {
				cur, curErr = read(ctx, in.Device)
			}
			a.ui.RenderIntent(in, cur, curErr)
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
		},
	}
	c.Flags().BoolVar(&clearRec, "clearRec", false, "remove the intent record after you confirm you reviewed the state")
	return c
}
