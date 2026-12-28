package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/skip2/go-qrcode"
)

var (
	colorAccent = lipgloss.Color("#7D56F4")
	colorOK     = lipgloss.Color("#04B575")
	colorErr    = lipgloss.Color("#FF5F87")
	colorDim    = lipgloss.Color("#767676")

	styleTitle      = lipgloss.NewStyle().Bold(true).Foreground(colorAccent)
	styleSubtitle   = lipgloss.NewStyle().Foreground(colorDim)
	styleLabel      = lipgloss.NewStyle().Foreground(colorDim)
	styleLabelFocus = lipgloss.NewStyle().Bold(true)
	styleOK         = lipgloss.NewStyle().Foreground(colorOK)
	styleErr        = lipgloss.NewStyle().Foreground(colorErr)
	styleHelp       = lipgloss.NewStyle().Foreground(colorDim)
	styleCode       = lipgloss.NewStyle().Foreground(colorAccent).Bold(true)
	styleSel        = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(colorAccent)
	styleBox        = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colorAccent).Padding(1, 3)
)

// qrHeightNeeded is the terminal height at which the setup dialog fits with a QR code.
const qrHeightNeeded = 40

// View implements tea.Model.
func (m *Model) View() string {
	box := styleBox.Render(m.body())
	if m.width > 0 && m.height > 0 {
		return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
	}
	return box
}

func (m *Model) body() string {
	var b strings.Builder
	b.WriteString(styleTitle.Render("HLKO server") + styleSubtitle.Render("  ·  local administration") + "\n\n")
	status := func() {
		if m.notice != "" {
			b.WriteString(styleOK.Render(wrap(m.notice, 70)) + "\n")
		}
		if m.errMsg != "" {
			b.WriteString(styleErr.Render(wrap(m.errMsg, 70)) + "\n")
		}
		if m.busy {
			b.WriteString(styleHelp.Render("working…") + "\n")
		}
	}
	help := func(s string) { b.WriteString("\n" + styleHelp.Render(s)) }
	formHelp := "tab/↑↓ move  •  enter next / submit  •  esc back  •  ctrl+c quit"

	switch m.screen {
	case scLoading:
		b.WriteString("Opening the database…\n")
		status()

	case scCreate:
		b.WriteString(styleSubtitle.Render("This server has no account yet. Create the one account;\nthe port opens as soon as it exists.") + "\n\n")
		b.WriteString(m.f.view() + "\n")
		status()
		help("tab/↑↓ move  •  enter next / continue  •  esc quit")

	case scTOTP:
		b.WriteString(m.totpBody())
		status()
		help("enter create account  •  ctrl+t QR code / backup codes  •  esc back")

	case scLogin:
		b.WriteString(styleSubtitle.Render("Sign in to administer this server.") + "\n\n")
		b.WriteString(m.f.view() + "\n")
		status()
		help("tab/↑↓ move  •  enter sign in  •  ctrl+r forgot password  •  esc quit")

	case scForgot:
		b.WriteString(styleErr.Render("Forgot password") + "\n\n")
		b.WriteString("Stored credentials are encrypted with the old password, so without it\nthey cannot be read. Resetting sets a new password and\n")
		b.WriteString(styleErr.Render("permanently deletes every stored credential and the vault.") + "\n")
		b.WriteString("An authenticator (or backup) code proves it is you.\n\n")
		b.WriteString(m.f.view() + "\n")
		status()
		help(formHelp)

	case scMenu:
		b.WriteString(styleSubtitle.Render(fmt.Sprintf("Signed in as %s   ·   %d stored credential(s)", m.acct.Username, len(m.records))) + "\n\n")
		for i, label := range menuItems {
			if i == m.menuSel {
				b.WriteString(styleSel.Render(fmt.Sprintf("▸ %d  %s", i+1, label)) + "\n")
			} else {
				b.WriteString(fmt.Sprintf("  %d  %s\n", i+1, label))
			}
		}
		b.WriteString("\n")
		status()
		help("↑/↓ or 1-5 choose  •  enter select  •  q quit")

	case scCreds:
		b.WriteString(styleSubtitle.Render("Stored credentials. The server keeps only encrypted secrets;\nit cannot read the passwords or private keys.") + "\n\n")
		if len(m.records) == 0 {
			b.WriteString(styleHelp.Render("Nothing stored yet. Add servers from the HLKO client.") + "\n")
		} else {
			b.WriteString(styleLabel.Render(pad("NAME", 22)+pad("CONNECTION", 34)+pad("AUTH", 10)+pad("HOST KEY", 12)+"SECRET") + "\n")
			for _, r := range m.records {
				fp := "unverified"
				if r.Fingerprint != "" {
					fp = "pinned"
				}
				b.WriteString(pad(r.Name, 22) + pad(fmt.Sprintf("%s@%s:%d", r.Username, r.Host, r.Port), 34) +
					pad(r.Auth, 10) + pad(fp, 12) + fmt.Sprintf("encrypted, %d bytes", len(r.SecretEnc)) + "\n")
			}
		}
		status()
		help("esc back")

	case scChange:
		b.WriteString(styleSubtitle.Render("Changes the account password and re-encrypts the stored vault key\nso saved credentials keep working. All clients are signed out.") + "\n\n")
		b.WriteString(m.f.view() + "\n")
		status()
		help(formHelp)

	case scRemove:
		b.WriteString(styleErr.Render("Remove the account") + "\n\n")
		b.WriteString("This deletes the account, its authenticator, every stored credential and\nall sessions. The port closes until a new account is created.\n\n")
		b.WriteString(m.f.view() + "\n")
		status()
		help(formHelp)

	case scStatus:
		b.WriteString(styleSubtitle.Render("Server status") + "\n\n")
		if m.status == nil {
			b.WriteString("Checking…\n")
		}
		for _, l := range m.status {
			b.WriteString(l + "\n")
		}
		help("esc back")
	}
	return b.String()
}

func (m *Model) totpBody() string {
	var b strings.Builder
	b.WriteString(styleTitle.Render("Set up your authenticator app") + "\n\n")
	if m.showCode {
		b.WriteString("Backup codes. Each works once if you lose your authenticator.\nSave them somewhere safe: they are shown only now.\n\n")
		for _, c := range m.setup.backups {
			b.WriteString("  " + styleCode.Render(c) + "\n")
		}
	} else {
		if m.height >= qrHeightNeeded {
			if q, err := qrcode.New(m.setup.uri, qrcode.Low); err == nil {
				q.DisableBorder = true // keep it short enough for a terminal
				b.WriteString(strings.TrimRight(q.ToSmallString(false), "\n") + "\n\n")
			}
		} else {
			b.WriteString(styleSubtitle.Render("This terminal is too short for a QR code (it needs about 40 rows).\nAdd the key below to your authenticator app by hand.") + "\n\n")
		}
		b.WriteString("Key: " + styleCode.Render(groupKey(m.setup.secret)) + "\n")
	}
	b.WriteString("\n" + m.f.view() + "\n")
	return b.String()
}

func groupKey(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func pad(s string, w int) string {
	r := []rune(s)
	if len(r) > w {
		r = append(r[:w-1], '…')
	}
	return string(r) + strings.Repeat(" ", w-len(r))
}

// wrap breaks s into lines of at most w characters at spaces.
func wrap(s string, w int) string {
	var out, line []string
	n := 0
	for _, word := range strings.Fields(s) {
		if n+len(word)+len(line) > w && len(line) > 0 {
			out = append(out, strings.Join(line, " "))
			line, n = nil, 0
		}
		line = append(line, word)
		n += len(word)
	}
	if len(line) > 0 {
		out = append(out, strings.Join(line, " "))
	}
	return strings.Join(out, "\n")
}
