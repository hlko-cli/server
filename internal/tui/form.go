package tui

import (
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
)

type field struct {
	label    string
	password bool
}

// form is a vertical list of labelled inputs with one focused at a time.
type form struct {
	labels []string
	inputs []textinput.Model
	focus  int
}

func newForm(fields ...field) form {
	f := form{}
	for _, fd := range fields {
		ti := textinput.New()
		ti.Prompt = "› "
		ti.CharLimit = 256
		ti.Width = 40
		if fd.password {
			ti.EchoMode = textinput.EchoPassword
			ti.EchoCharacter = '•'
		}
		f.labels = append(f.labels, fd.label)
		f.inputs = append(f.inputs, ti)
	}
	f.setFocus(0)
	return f
}

func (f *form) setFocus(i int) tea.Cmd {
	for j := range f.inputs {
		f.inputs[j].Blur()
	}
	f.focus = i
	return f.inputs[i].Focus()
}

func (f *form) next() tea.Cmd { return f.setFocus((f.focus + 1) % len(f.inputs)) }

func (f *form) prev() tea.Cmd { return f.setFocus((f.focus - 1 + len(f.inputs)) % len(f.inputs)) }

func (f *form) onLast() bool { return f.focus == len(f.inputs)-1 }

func (f *form) update(msg tea.Msg) tea.Cmd {
	var cmd tea.Cmd
	f.inputs[f.focus], cmd = f.inputs[f.focus].Update(msg)
	return cmd
}

// value is the raw contents of field i; text is the trimmed contents.
func (f *form) value(i int) string { return f.inputs[i].Value() }
func (f *form) text(i int) string  { return strings.TrimSpace(f.inputs[i].Value()) }

func (f *form) view() string {
	var b strings.Builder
	for i, in := range f.inputs {
		label := styleLabel
		if i == f.focus {
			label = styleLabelFocus
		}
		b.WriteString(label.Render(f.labels[i]) + "\n")
		b.WriteString(in.View() + "\n\n")
	}
	return strings.TrimRight(b.String(), "\n")
}
