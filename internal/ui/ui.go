// Package ui is everything the user sees: prompts, banners, the secret
// display, plan and status rendering. It has two modes: rich (huh prompts,
// alternate screen for secrets) and plain line mode for --accessible, screen
// readers and non-terminals. Colour never carries meaning alone.
package ui

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"charm.land/huh/v2"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/secret"
)

// Terminal control sequences.
const (
	altScreenOn  = "\x1b[?1049h"
	altScreenOff = "\x1b[?1049l"
	clearScreen  = "\x1b[2J\x1b[H"
	eraseLine    = "\x1b[2K"
	bold         = "\x1b[1m"
	reset        = "\x1b[0m"
)

// MaxSecretTries is how often the user may mistype a displayed secret.
const MaxSecretTries = 3

// UI implements execute.UI and the rendering helpers of the CLI.
type UI struct {
	In    *os.File
	Out   io.Writer
	Rich  bool // huh prompts + alternate screen
	Color bool // bold/colour accents (never the only signal)

	// SecretStyle is the format of the generated secret being shown:
	// StyleWords (default) or StyleLetters. It selects the typing rule.
	SecretStyle string
}

// Secret styles.
const (
	StyleWords   = "words"   // words separated by single spaces; spaces are part of the secret
	StyleLetters = "letters" // letters only, displayed in groups
)

// New returns a UI. Colour is on only in rich mode and when NO_COLOR is unset.
func New(in *os.File, out io.Writer, rich bool) *UI {
	_, noColor := os.LookupEnv("NO_COLOR")
	return &UI{In: in, Out: out, Rich: rich, Color: rich && !noColor}
}

func (u *UI) bold(s string) string {
	if u.Color {
		return bold + s + reset
	}
	return s
}

func (u *UI) printf(format string, a ...any) { fmt.Fprintf(u.Out, format, a...) }
func (u *UI) println(s string)               { fmt.Fprintln(u.Out, s) }

// Banner announces the next external prompt in an unmistakable box.
func (u *UI) Banner(msg string) {
	width := min(max(len(msg)+4, 60), 100)
	if u.Rich {
		bar := strings.Repeat("═", width)
		u.printf("\n%s\n", u.bold("╔"+bar+"╗"))
		u.printf("%s\n", u.bold("  >>> "+msgBannerTitle+" <<<"))
		u.printf("  %s\n  %s\n", msgBannerLine, u.bold(msg))
		u.printf("%s\n\n", u.bold("╚"+bar+"╝"))
		return
	}
	bar := strings.Repeat("=", width)
	u.printf("\n%s\n>>> %s <<<\n%s\n%s\n%s\n\n", bar, msgBannerTitle, msgBannerLine, msg, bar)
}

// Info prints a progress message.
func (u *UI) Info(msg string) { u.println(msgInfoPrefix + msg) }

// Warn prints a warning; the word WARNING carries the meaning, not colour.
func (u *UI) Warn(msg string) { u.println(u.bold(msgWarnPrefix) + msg) }

// Line prints a plain line.
func (u *UI) Line(msg string) { u.println(msg) }

// Confirm asks a yes/no question. Line mode needs the typed word yes; rich
// mode uses a huh confirmation. Anything but yes is false.
func (u *UI) Confirm(ctx context.Context, question, linePrompt string) (bool, error) {
	if !u.Rich {
		u.printf("%s", linePrompt)
		line, err := readLine(u.In)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return false, nil
			}
			return false, err
		}
		u.Settle()
		return strings.TrimSpace(line) == "yes", nil
	}
	ok := false
	c := huh.NewConfirm().Title(question).Affirmative("Yes").Negative("No").Value(&ok)
	if err := u.runForm(ctx, huh.NewForm(huh.NewGroup(c))); err != nil {
		if errors.Is(err, huh.ErrUserAborted) || errors.Is(err, context.Canceled) {
			return false, nil
		}
		return false, err
	}
	u.Settle()
	return ok, nil
}

// ConfirmPlan asks whether to apply the plan.
func (u *UI) ConfirmPlan(ctx context.Context) (bool, error) {
	return u.Confirm(ctx, msgConfirmQ, msgConfirmLine)
}

// ConfirmReviewed asks whether the user reviewed the recorded state before
// the intent record is removed.
func (u *UI) ConfirmReviewed(ctx context.Context) (bool, error) {
	return u.Confirm(ctx, msgResumeReviewQ, msgResumeReviewLn)
}

// ShowSecret displays secret and asks the user to type it back (hidden), up
// to MaxSecretTries times. Rich mode uses the alternate screen, which is left
// on every exit path. The secret stays a []byte; comparison is constant time.
func (u *UI) ShowSecret(ctx context.Context, label string, secret []byte) error {
	var err error
	if u.Rich {
		err = u.secretScreen(ctx, label, secret)
	} else {
		u.showLine(label, secret)
		err = u.typeBack(ctx, secret)
	}
	if err == nil {
		u.println(msgSecretConfirmed)
		u.println(msgCleanTermTip)
	}
	return err
}

// secretScreen shows the secret on the alternate screen and always leaves it.
func (u *UI) secretScreen(ctx context.Context, label string, secret []byte) error {
	u.printf("%s%s", altScreenOn, clearScreen)
	defer u.printf("%s", altScreenOff)
	u.showRich(label, secret)
	return u.typeBack(ctx, secret)
}

// typeBack reads the secret back and compares in constant time. Rich mode
// on a terminal masks the input and Tab shows or hides it (readToggle).
// Line mode reads without echo: a screen reader would speak shown input.
func (u *UI) typeBack(ctx context.Context, secret []byte) error {
	toggle := u.Rich && IsTerminal(u.In)
	if toggle {
		u.println(msgSecretToggle)
	}
	for try := 1; try <= MaxSecretTries; try++ {
		prompt := fmt.Sprintf(msgSecretPrompt, try, MaxSecretTries)
		var got []byte
		var err error
		if toggle {
			got, err = readToggle(ctx, u.In, u.Out, prompt)
		} else {
			u.printf("%s", prompt)
			got, err = readHidden(ctx, u.In)
		}
		u.println("")
		if err != nil {
			zero(got)
			return err
		}
		ok := subtle.ConstantTimeCompare(got, secret) == 1
		zero(got)
		if ok {
			u.Settle()
			return nil
		}
		u.println(msgSecretMismatch)
	}
	return errors.New(msgSecretTooMany)
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// secretRule is the exact typing rule for the current style.
func (u *UI) secretRule() string {
	if u.SecretStyle == StyleLetters {
		return msgSecretLettersOnly
	}
	return msgSecretWordsRule
}

// showRich prints the secret large and grouped.
func (u *UI) showRich(label string, secret []byte) {
	u.printf("\n  %s\n\n", u.bold(msgSecretTitle))
	u.printf("  "+msgSecretIntro+"\n", label)
	u.printf("  %s\n  %s\n  %s\n\n", msgSecretWrite, u.secretRule(), msgSecretBack)
	shown := u.displayForm(secret)
	if u.SecretStyle == StyleLetters {
		spaced := make([]byte, 0, len(shown)*2)
		for _, c := range shown {
			if c == ' ' {
				spaced = append(spaced, ' ', ' ')
				continue
			}
			spaced = append(spaced, c, ' ')
		}
		zero(shown)
		shown = spaced
	}
	u.printf("  %s", bold)
	_, _ = u.Out.Write(shown)
	u.printf("%s\n\n", reset)
	zero(shown)
}

// displayForm returns the secret as shown: words as they are, letters grouped.
func (u *UI) displayForm(sec []byte) []byte {
	if u.SecretStyle == StyleLetters {
		return secret.Format(sec)
	}
	return append([]byte(nil), sec...)
}

// showLine prints the secret plainly with the line-mode warnings.
func (u *UI) showLine(label string, secret []byte) {
	u.println("")
	u.println(msgSecretLineWarn1)
	u.println(msgSecretLineWarn2)
	u.printf(msgSecretIntro+"\n", label)
	u.println(msgSecretWrite)
	u.println(u.secretRule())
	u.printf(msgSecretLineBegin+"\n", label)
	shown := u.displayForm(secret)
	_, _ = u.Out.Write(shown)
	zero(shown)
	u.println("")
	u.println(msgSecretLineEnd)
	u.println(msgSecretBack)
}
