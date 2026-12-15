// Package tui is the full-screen dashboard (design §6.1): a thin, read-only
// view over the report `status` computes. It never changes anything; it
// returns the user's choice and the caller runs the matching CLI flow in the
// normal terminal.
package tui

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/status"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/ui"
)

// Action is a CLI flow the dashboard can start.
type Action int

// Actions, in menu order.
const (
	ActPassphrase         Action = iota + 1 // passphrase change
	ActPassphraseGenerate                   // passphrase change --generate (words)
	ActRecoveryAdd                          // recovery add
	ActTPMEnroll                            // tpm enroll
	ActTPMChangePIN                         // tpm change-pin
	ActAutoUnlock                           // datadisk auto-unlock
	ActResume                               // resume
)

func (a Action) label() (cmd, desc string) {
	switch a {
	case ActPassphrase:
		return ui.MsgActPassphrase, ui.MsgActPassphraseDesc
	case ActPassphraseGenerate:
		return ui.MsgActPassphraseGenerate, ui.MsgActPassphraseGenerateDesc
	case ActRecoveryAdd:
		return ui.MsgActRecoveryAdd, ui.MsgActRecoveryAddDesc
	case ActTPMEnroll:
		return ui.MsgActTPMEnroll, ui.MsgActTPMEnrollDesc
	case ActTPMChangePIN:
		return ui.MsgActTPMChangePIN, ui.MsgActTPMChangePINDesc
	case ActAutoUnlock:
		return ui.MsgActAutoUnlock, ui.MsgActAutoUnlockDesc
	case ActResume:
		return ui.MsgActResume, ui.MsgActResumeDesc
	}
	return "?", ""
}

// Command is the subcommand the action runs, as typed after `atomicrypt`.
func (a Action) Command() string {
	c, _ := a.label()
	return c
}

// Actions lists what the menu offers for a volume: only resume while an
// intent record is pending, else the commands that apply to a system disk
// or a data disk. Whether an action can really run is the planner's call.
func Actions(v status.Volume, pending bool) []Action {
	switch {
	case pending:
		return []Action{ActResume}
	case v.Root:
		return []Action{ActPassphrase, ActPassphraseGenerate, ActRecoveryAdd, ActTPMEnroll, ActTPMChangePIN}
	}
	return []Action{ActPassphrase, ActPassphraseGenerate, ActAutoUnlock}
}

// Outcome is how the dashboard ended.
type Outcome int

// Outcomes.
const (
	Quit      Outcome = iota // q, esc or ctrl+c
	Refresh                  // r: re-read the state and show the dashboard again
	RunAction                // run Action on Device
)

// Result is the user's choice.
type Result struct {
	Outcome Outcome
	Action  Action
	Device  string
}

type mode int

const (
	modeMain mode = iota
	modeMenu
	modeHelp
)

// Default size until the terminal reports its own.
const (
	defaultWidth  = 80
	defaultHeight = 24
	narrowWidth   = 80 // below this the panes are stacked
)

// Model is the Bubble Tea model of the dashboard.
type Model struct {
	report  status.Report
	sel     int // selected volume
	mode    mode
	menu    []Action
	menuSel int
	width   int
	height  int
	result  Result
}

// New returns a dashboard over r.
func New(r status.Report) Model {
	return Model{report: r, width: defaultWidth, height: defaultHeight}
}

// Result is the choice once the program has ended.
func (m Model) Result() Result { return m.result }

// Init implements tea.Model.
func (m Model) Init() tea.Cmd { return nil }

// Update implements tea.Model.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case tea.KeyPressMsg:
		return m.key(msg.String())
	}
	return m, nil
}

func (m Model) end(r Result) (tea.Model, tea.Cmd) {
	m.result = r
	return m, tea.Quit
}

func (m Model) key(k string) (tea.Model, tea.Cmd) {
	if k == "ctrl+c" || k == "q" {
		return m.end(Result{Outcome: Quit})
	}
	switch m.mode {
	case modeHelp:
		if k == "esc" || k == "?" {
			m.mode = modeMain
		}
	case modeMenu:
		switch k {
		case "esc":
			m.mode = modeMain
		case "up", "k":
			m.menuSel = max(m.menuSel-1, 0)
		case "down", "j":
			m.menuSel = min(m.menuSel+1, len(m.menu)-1)
		case "enter":
			return m.end(Result{Outcome: RunAction, Action: m.menu[m.menuSel], Device: m.report.Volumes[m.sel].Device})
		}
	default:
		switch k {
		case "esc":
			return m.end(Result{Outcome: Quit})
		case "r":
			return m.end(Result{Outcome: Refresh})
		case "?":
			m.mode = modeHelp
		case "up", "k":
			m.sel = max(m.sel-1, 0)
		case "down", "j":
			m.sel = max(min(m.sel+1, len(m.report.Volumes)-1), 0)
		case "enter":
			if len(m.report.Volumes) > 0 {
				m.menu = Actions(m.report.Volumes[m.sel], m.report.Intent != nil)
				m.menuSel = 0
				m.mode = modeMenu
			}
		}
	}
	return m, nil
}

// View implements tea.Model.
func (m Model) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	return v
}

var (
	titleStyle = lipgloss.NewStyle().Bold(true)
	selStyle   = lipgloss.NewStyle().Reverse(true)
	boxStyle   = lipgloss.NewStyle().Border(lipgloss.RoundedBorder())
)

// line is one line of pane content and how to style it. Styling only
// emphasises: every line carries its meaning in words (selection is "> ").
type line struct {
	text  string
	style *lipgloss.Style
}

func plain(s string) line { return line{text: s} }

func (m Model) render() string {
	w, h := max(m.width, 20), max(m.height, 8)
	left, focus := m.listLines()
	right := m.rightLines()
	keys := ui.MsgDashKeys
	switch m.mode {
	case modeMenu:
		keys = ui.MsgDashMenuKeys
	case modeHelp:
		keys = ui.MsgDashHelpKeys
	}
	header := titleStyle.Render(fit(ui.MsgDashTitle, w))
	var footer []string
	for _, l := range wrap(keys, w) {
		footer = append(footer, fit(l, w))
	}
	body := h - 1 - len(footer)
	if w < narrowWidth {
		listH := max(min(len(left)+2, body/2, body-3), 3)
		return lipgloss.JoinVertical(lipgloss.Left, header,
			box(left, focus, w, listH, ui.MsgDashMoreList), box(right, 0, w, body-listH, ui.MsgDashMore), strings.Join(footer, "\n"))
	}
	leftW := min(max(longest(left)+4, 24), w/3)
	panes := lipgloss.JoinHorizontal(lipgloss.Top,
		box(left, focus, leftW, body, ui.MsgDashMoreList), box(right, 0, w-leftW, body, ui.MsgDashMore))
	return lipgloss.JoinVertical(lipgloss.Left, header, panes, strings.Join(footer, "\n"))
}

// listLines returns the volume list and the index of the selected line.
func (m Model) listLines() ([]line, int) {
	out := []line{{text: ui.MsgDashVolumes, style: &titleStyle}, plain("")}
	if len(m.report.Volumes) == 0 {
		return append(out, plain(ui.MsgDashNoVolumes)), 0
	}
	focus := 0
	for i, v := range m.report.Volumes {
		kind := ui.MsgDashDataDisk
		if v.Root {
			kind = ui.MsgDashSystemDisk
		}
		open := ui.MsgDashNotOpen
		if v.Dev != nil && v.Dev.Mapper != "" {
			open = fmt.Sprintf(ui.MsgDashOpenAs, v.Dev.Mapper)
		}
		mark := "  "
		var st *lipgloss.Style
		if i == m.sel {
			mark, st, focus = ui.MsgDashSelected, &selStyle, len(out)
		}
		out = append(out, line{text: mark + v.Device, style: st}, plain("    "+kind), plain("    "+open))
	}
	return out, focus
}

func (m Model) rightLines() []line {
	switch m.mode {
	case modeHelp:
		out := []line{{text: ui.MsgDashHelpTitle, style: &titleStyle}, plain("")}
		for _, s := range ui.MsgDashHelp {
			out = append(out, plain(s))
		}
		return out
	case modeMenu:
		dev := m.report.Volumes[m.sel].Device
		out := []line{{text: fmt.Sprintf(ui.MsgDashMenuTitle, dev), style: &titleStyle}, plain("")}
		if m.report.Intent != nil {
			out = append(out, plain(ui.MsgDashMenuIntent), plain(""))
		}
		width := 0
		for _, a := range m.menu {
			c, _ := a.label()
			width = max(width, len(c))
		}
		for i, a := range m.menu {
			c, d := a.label()
			mark := "  "
			var st *lipgloss.Style
			if i == m.menuSel {
				mark, st = ui.MsgDashSelected, &selStyle
			}
			out = append(out, line{text: fmt.Sprintf("%s%-*s  %s", mark, width, c, d), style: st})
		}
		return out
	}
	if len(m.report.Volumes) == 0 {
		return []line{plain(ui.MsgDashNoVolumes)}
	}
	text := strings.TrimRight(ui.VolumeStatusText(m.report, m.sel), "\n")
	var out []line
	for i, s := range strings.Split(text, "\n") {
		l := plain(s)
		if i == 0 {
			l.style = &titleStyle
		}
		out = append(out, l)
	}
	return out
}

func longest(ls []line) int {
	n := 0
	for _, l := range ls {
		n = max(n, ansi.StringWidth(l.text))
	}
	return n
}

// fit truncates s to width cells and pads it with spaces.
func fit(s string, width int) string {
	s = ansi.Truncate(s, width, "…")
	return s + strings.Repeat(" ", max(width-ansi.StringWidth(s), 0))
}

// wrap breaks s into lines of at most w cells at spaces. Continuation
// lines of an indented line (a finding, a table row) are indented under its
// text. A word longer than the line is left to fit, which truncates it.
func wrap(s string, w int) []string {
	if w < 8 || ansi.StringWidth(s) <= w {
		return []string{s}
	}
	lead := len(s) - len(strings.TrimLeft(s, " "))
	pad := ""
	if lead > 0 {
		pad = strings.Repeat(" ", min(lead+3, w/2))
	}
	var out []string
	for prefix := ""; s != ""; prefix = pad {
		avail := w - len(prefix)
		l := s
		if ansi.StringWidth(s) > avail {
			cut := ansi.Truncate(s, avail+1, "") // a space right after the fit still counts
			if i := strings.LastIndex(strings.TrimRight(cut, " "), " "); i > 0 && strings.TrimSpace(cut[:i]) != "" {
				l = cut[:i]
			}
		}
		out = append(out, prefix+strings.TrimRight(l, " "))
		s = strings.TrimLeft(s[len(l):], " ")
	}
	return out
}

// box draws lines in a bordered pane of exactly w×h cells. Long lines are
// wrapped. When the lines do not fit, the visible window keeps line focus in
// view and its last row is replaced by the more marker.
func box(lines []line, focus, w, h int, more string) string {
	iw, ih := max(w-2, 1), max(h-2, 1)
	var all []line
	for i, l := range lines {
		if i == focus {
			focus = len(all)
		}
		for _, s := range wrap(l.text, iw) {
			all = append(all, line{text: s, style: l.style})
		}
	}
	start := 0
	if len(all) > ih {
		start = max(min(focus-ih/2, len(all)-ih), 0)
	}
	var rows []string
	for i := start; i < len(all) && len(rows) < ih; i++ {
		l := all[i]
		if len(rows) == ih-1 && i < len(all)-1 {
			l = plain(more)
		}
		s := fit(l.text, iw)
		if l.style != nil {
			s = l.style.Render(s)
		}
		rows = append(rows, s)
	}
	for len(rows) < ih {
		rows = append(rows, strings.Repeat(" ", iw))
	}
	return boxStyle.Render(strings.Join(rows, "\n"))
}

// Run shows the dashboard on the alternate screen until the user quits,
// asks for a re-read or picks an action.
func Run(ctx context.Context, r status.Report, in io.Reader, out io.Writer) (Result, error) {
	if f, ok := in.(*os.File); ok {
		var done func()
		in, done = ui.PrivateTTY(f) // see PrivateTTY: no reader may outlive this run
		defer done()
	}
	final, err := tea.NewProgram(New(r), tea.WithContext(ctx), tea.WithInput(in), tea.WithOutput(out)).Run()
	if err != nil {
		return Result{}, err
	}
	return final.(Model).Result(), nil
}
