package ui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"charm.land/huh/v2"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/plan"
)

// MaxConfirmTries is how often the user may mistype the serial number or
// size that confirms the device of datadisk create (design §5.6).
const MaxConfirmTries = 3

// humanSize renders n bytes in binary units with one decimal, e.g. "465.8 GiB".
func humanSize(n uint64) string {
	units := []string{"bytes", "KiB", "MiB", "GiB", "TiB", "PiB"}
	f, i := float64(n), 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d bytes", n)
	}
	return fmt.Sprintf("%.1f %s", f, units[i])
}

func orNone(s string) string {
	if s == "" {
		return msgCreateNone
	}
	return s
}

// renderCreateTarget describes the device a datadisk-create plan formats.
func (u *UI) renderCreateTarget(p *plan.Plan) {
	n := p.Create.Target.Node
	w := u.Out
	fmt.Fprintf(w, "\n%s\n", u.bold(msgCreateTarget))
	fmt.Fprintf(w, msgCreatePathF+"\n", p.Device)
	if n.Path != "" && n.Path != p.Device {
		fmt.Fprintf(w, "                (%s)\n", n.Path)
	}
	fmt.Fprintf(w, msgCreateKernelF+"\n", n.Name, n.Type)
	fmt.Fprintf(w, msgCreateModelF+"\n", orNone(n.Model))
	fmt.Fprintf(w, msgCreateSerialF+"\n", orNone(n.Serial))
	fmt.Fprintf(w, msgCreateSizeF+"\n", n.Size, humanSize(n.Size))
	fmt.Fprintf(w, msgCreateByIDF+"\n", orNone(strings.Join(p.Create.Target.ByID, ", ")))
	fmt.Fprintln(w, msgCreateBlank)
}

// ConfirmDevice asks the user to type the serial number (or, without one,
// the size in bytes) of the device datadisk create formats, at most
// MaxConfirmTries times. It returns true only for an exact match (blanks
// around the answer are ignored); an abort (end of input, Esc) is false.
func (u *UI) ConfirmDevice(ctx context.Context, dev string, c *plan.Create) (bool, error) {
	if c == nil || c.Confirm == "" {
		return false, errors.New("ui: nothing to confirm the device with")
	}
	var ok bool
	var err error
	if u.Rich {
		ok, err = u.confirmDeviceForm(ctx, dev, c)
	} else {
		ok, err = u.confirmDeviceLines(dev, c)
	}
	switch {
	case err != nil:
		return false, err
	case ok:
		u.println(msgConfirmDevOK)
	default:
		u.println(msgConfirmDevNone)
	}
	return ok, nil
}

// confirmDeviceLines asks on plain lines (line mode).
func (u *UI) confirmDeviceLines(dev string, c *plan.Create) (bool, error) {
	for try := 1; try <= MaxConfirmTries; try++ {
		if c.BySerial {
			u.printf(msgConfirmSerialF, dev, try, MaxConfirmTries)
		} else {
			u.printf(msgConfirmSizeF, dev, try, MaxConfirmTries)
		}
		line, err := readLine(u.In)
		if errors.Is(err, io.EOF) {
			u.println("")
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if strings.TrimSpace(line) == c.Confirm {
			u.Settle()
			return true, nil
		}
		u.println(msgConfirmDevBad)
	}
	return false, nil
}

// confirmDeviceForm asks in one huh input (rich mode): a wrong answer is
// reported inline and the field stays open until the last try, so no
// second program has to take over the terminal.
func (u *UI) confirmDeviceForm(ctx context.Context, dev string, c *plan.Create) (bool, error) {
	title := fmt.Sprintf(msgConfirmSerialT, dev, MaxConfirmTries)
	if !c.BySerial {
		title = fmt.Sprintf(msgConfirmSizeT, dev, MaxConfirmTries)
	}
	tries, matched, done := 0, false, false
	// huh validates on Enter and again when the field loses focus; once
	// decided, the answer is not counted again.
	validate := func(s string) error {
		if done {
			return nil
		}
		if strings.TrimSpace(s) == c.Confirm {
			matched, done = true, true
			return nil
		}
		tries++
		if tries >= MaxConfirmTries {
			done = true
			return nil
		}
		return fmt.Errorf(msgConfirmDevBadF, tries, MaxConfirmTries)
	}
	var s string
	in := huh.NewInput().Title(title).Value(&s).Validate(validate)
	if err := u.runForm(ctx, huh.NewForm(huh.NewGroup(in))); err != nil {
		if errors.Is(err, huh.ErrUserAborted) || errors.Is(err, context.Canceled) {
			return false, nil
		}
		return false, err
	}
	u.Settle()
	return matched, nil
}

// CreateDone closes a successful datadisk create with the next commands
// (design §5.6: no file system is made, auto-unlock is not chained).
func (u *UI) CreateDone(dev, uuid string) {
	name := "NAME"
	if uuid != "" {
		name = "luks-" + uuid
	}
	u.println("")
	u.printf(msgCreateDoneF+"\n", dev)
	u.println(msgCreateNext)
	u.printf(msgCreateOpenF+"\n", dev, name, name)
	u.printf(msgCreateMkfsF+"\n", name)
	u.printf(msgCreateAutoF+"\n", dev)
}

// CreateInterrupted explains how to start over after an interrupted
// datadisk create (also shown by resume).
func (u *UI) CreateInterrupted(dev string) {
	u.println("")
	u.printf(msgCreateAdviceF+"\n", dev)
}
