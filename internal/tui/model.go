// Package tui is the local administration screen: `hlko-server --login`.
// With no account it creates the one account (username, password, authenticator
// app with a QR code). With an account it signs in with username, password and
// an authenticator code, then shows stored credentials and lets you change the
// password or remove the account. A forgotten password is reset from the
// sign-in screen with an authenticator (or backup) code, which deletes all
// stored credentials. None of this is possible over the network.
package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/saumyadip/hlko-server/internal/auth"
	"github.com/saumyadip/hlko-server/internal/config"
	"github.com/saumyadip/hlko-server/internal/service"
	"github.com/saumyadip/hlko-server/internal/store"
	"github.com/saumyadip/hlko-server/internal/vault"
)

const (
	minPassword = 10
	maxFailures = 5
)

type screen int

const (
	scLoading screen = iota
	scCreate         // new account: username, password, confirm
	scTOTP           // new account: QR code + confirmation code
	scLogin          // existing account: username, password, code
	scForgot         // reset the password with an authenticator code
	scMenu
	scCreds  // stored credentials
	scChange // change password
	scRemove // remove the account
	scStatus
)

type loadedMsg struct {
	acct    *store.Account
	records []store.Record
	err     error
}

type recordsMsg struct {
	records []store.Record
	err     error
}

type loginMsg struct{ ok bool }

type doneMsg struct {
	notice string
	err    error
	authed *bool // set the signed-in state, if non-nil
}

type statusMsg struct{ lines []string }

// pendingSetup is the authenticator setup shown while creating the account.
type pendingSetup struct {
	secret, uri  string
	backups      []string
	backupHashes []string
}

// Model is the Bubble Tea model.
type Model struct {
	ctx           context.Context
	cfg           config.Config
	st            *store.Store
	screen        screen
	width, height int

	f        form
	menuSel  int
	notice   string
	errMsg   string
	busy     bool
	authed   bool
	failures int
	acct     *store.Account
	records  []store.Record
	status   []string
	newUser  string
	newPass  string
	setup    pendingSetup
	showCode bool // show backup codes instead of the QR code
}

// New creates the model.
func New(ctx context.Context, cfg config.Config, st *store.Store) *Model {
	return &Model{ctx: ctx, cfg: cfg, st: st, screen: scLoading}
}

// Init implements tea.Model.
func (m *Model) Init() tea.Cmd { return tea.Batch(textinput.Blink, m.loadCmd()) }

// ---- commands ----

func (m *Model) loadCmd() tea.Cmd {
	ctx, st := m.ctx, m.st
	return func() tea.Msg {
		a, err := st.Account(ctx)
		if err != nil {
			return loadedMsg{err: err}
		}
		recs, err := st.Servers(ctx)
		return loadedMsg{acct: a, records: recs, err: err}
	}
}

func (m *Model) recordsCmd() tea.Cmd {
	ctx, st := m.ctx, m.st
	return func() tea.Msg {
		recs, err := st.Servers(ctx)
		return recordsMsg{recs, err}
	}
}

// secondFactor accepts a 6-digit authenticator code or a one-time backup code.
func secondFactor(ctx context.Context, st *store.Store, a *store.Account, code string) (bool, error) {
	c := strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(c) == 6 && strings.Trim(c, "0123456789") == "" {
		_, ok := auth.VerifyTOTP(a.TOTPSecret, c, time.Now())
		return ok, nil
	}
	return st.UseBackupCode(ctx, auth.HashBackupCode(code))
}

func (m *Model) loginCmd(user, pw, code string) tea.Cmd {
	ctx, st := m.ctx, m.st
	return func() tea.Msg {
		a, err := st.Account(ctx)
		if err != nil || a == nil {
			return loginMsg{}
		}
		pwOK := auth.VerifyPassword(pw, a.PasswordHash)
		userOK := strings.EqualFold(strings.TrimSpace(user), a.Username)
		ok := false
		if pwOK && userOK { // a backup code is only spent when the password was right
			ok, _ = secondFactor(ctx, st, a, code)
		}
		if !ok {
			time.Sleep(time.Second) // slow down guessing
		}
		return loginMsg{ok: ok}
	}
}

func (m *Model) createCmd() tea.Cmd {
	ctx, st, user, pw, s, listen := m.ctx, m.st, m.newUser, m.newPass, m.setup, m.cfg.Listen
	t := true
	return func() tea.Msg {
		hash, err := auth.HashPassword(pw)
		if err != nil {
			return doneMsg{err: err}
		}
		if err := st.CreateAccount(ctx, user, hash, s.secret, s.backupHashes); err != nil {
			return doneMsg{err: err}
		}
		return doneMsg{notice: fmt.Sprintf("Account created. The server opens %s within a few seconds (the service must be running: hlko-server --status).", listen), authed: &t}
	}
}

func (m *Model) changeCmd(current, next string) tea.Cmd {
	ctx, st := m.ctx, m.st
	return func() tea.Msg {
		a, err := st.Account(ctx)
		if err != nil || a == nil {
			return doneMsg{err: errors.New("no account")}
		}
		if !auth.VerifyPassword(current, a.PasswordHash) {
			return doneMsg{err: errors.New("The current password is wrong.")}
		}
		hash, err := auth.HashPassword(next)
		if err != nil {
			return doneMsg{err: err}
		}
		// The stored vault key is wrapped by the password: re-wrap it so the
		// client's saved credentials stay readable with the new password.
		var newVault *string
		raw, ok, err := st.Vault(ctx)
		if err != nil {
			return doneMsg{err: err}
		}
		if ok {
			var w vault.WrappedKey
			if err := json.Unmarshal([]byte(raw), &w); err != nil {
				return doneMsg{err: fmt.Errorf("the stored vault is unreadable: %w", err)}
			}
			key, nw, err := vault.Rewrap(current, next, w)
			if err != nil {
				return doneMsg{err: fmt.Errorf("the stored credentials were not encrypted with this password (%v). Sign out and use Forgot password to start over", err)}
			}
			vault.Zero(key)
			b, err := json.Marshal(nw)
			if err != nil {
				return doneMsg{err: err}
			}
			s := string(b)
			newVault = &s
		}
		if err := st.ChangePassword(ctx, hash, newVault); err != nil {
			return doneMsg{err: err}
		}
		return doneMsg{notice: "Password changed. Every signed-in client was signed out."}
	}
}

func (m *Model) forgotCmd(code, next string) tea.Cmd {
	ctx, st := m.ctx, m.st
	f := false
	return func() tea.Msg {
		a, err := st.Account(ctx)
		if err != nil || a == nil {
			return doneMsg{err: errors.New("no account")}
		}
		ok, err := secondFactor(ctx, st, a, code)
		if err != nil {
			return doneMsg{err: err}
		}
		if !ok {
			time.Sleep(time.Second)
			return doneMsg{err: errors.New("That authenticator code is not valid.")}
		}
		hash, err := auth.HashPassword(next)
		if err != nil {
			return doneMsg{err: err}
		}
		if err := st.ResetCredentials(ctx, hash); err != nil {
			return doneMsg{err: err}
		}
		return doneMsg{notice: "Password reset. All stored credentials were deleted. Sign in with the new password, then add your servers again from the HLKO client.", authed: &f}
	}
}

func (m *Model) removeCmd() tea.Cmd {
	ctx, st := m.ctx, m.st
	f := false
	return func() tea.Msg {
		if err := st.RemoveAccount(ctx); err != nil {
			return doneMsg{err: err}
		}
		return doneMsg{notice: "Account removed. The port closes within a few seconds.", authed: &f}
	}
}

func (m *Model) statusCmd() tea.Cmd {
	cfg, name := m.cfg, ""
	if m.acct != nil {
		name = m.acct.Username
	}
	return func() tea.Msg {
		lines, _ := service.StatusLines(cfg, name, true)
		return statusMsg{lines}
	}
}

// ---- update ----

// Update implements tea.Model.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil

	case loadedMsg:
		m.busy = false
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.acct, m.records = msg.acct, msg.records
		switch {
		case m.acct == nil:
			m.authed = false
			m.openCreate()
		case !m.authed:
			m.openLogin()
		default:
			m.screen = scMenu
		}
		return m, textinput.Blink

	case recordsMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.records = msg.records
		return m, nil

	case statusMsg:
		m.status = msg.lines
		return m, nil

	case loginMsg:
		m.busy = false
		if msg.ok {
			m.authed, m.failures, m.errMsg, m.notice = true, 0, "", ""
			m.screen = scMenu
			return m, nil
		}
		m.failures++
		if m.failures >= maxFailures {
			return m, tea.Quit
		}
		m.errMsg = "Wrong username, password or code."
		return m, nil

	case doneMsg:
		m.busy = false
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		if msg.authed != nil {
			m.authed = *msg.authed
		}
		m.errMsg, m.notice = "", msg.notice
		m.newUser, m.newPass, m.setup = "", "", pendingSetup{}
		return m, m.loadCmd()

	case tea.KeyMsg:
		if msg.String() == "ctrl+c" {
			return m, tea.Quit
		}
		if m.busy {
			return m, nil
		}
		return m.key(msg)
	}
	if m.isForm() {
		return m, m.f.update(msg)
	}
	return m, nil
}

func (m *Model) isForm() bool {
	switch m.screen {
	case scCreate, scTOTP, scLogin, scForgot, scChange, scRemove:
		return true
	}
	return false
}

func (m *Model) openForm(sc screen, fields ...field) {
	m.f = newForm(fields...)
	m.screen, m.errMsg = sc, ""
}

func (m *Model) openCreate() {
	m.openForm(scCreate,
		field{label: "Username (3-32 characters: letters, digits, . _ -)"},
		field{label: fmt.Sprintf("Password (at least %d characters)", minPassword), password: true},
		field{label: "Confirm password", password: true})
}

func (m *Model) openLogin() {
	m.openForm(scLogin,
		field{label: "Username"},
		field{label: "Password", password: true},
		field{label: "Authenticator code (or a backup code)"})
}

func (m *Model) openForgot() {
	m.openForm(scForgot,
		field{label: "Authenticator code (or a backup code)"},
		field{label: fmt.Sprintf("New password (at least %d characters)", minPassword), password: true},
		field{label: "Confirm new password", password: true},
		field{label: "Type RESET to confirm"})
}

var menuItems = []string{
	"Stored credentials",
	"Change password",
	"Server status",
	"Remove account",
	"Quit",
}

func (m *Model) key(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch m.screen {
	case scMenu:
		m.errMsg = ""
		switch s := k.String(); s {
		case "up", "k":
			if m.menuSel > 0 {
				m.menuSel--
			}
		case "down", "j":
			if m.menuSel < len(menuItems)-1 {
				m.menuSel++
			}
		case "1", "2", "3", "4", "5":
			return m.choose(int(s[0] - '1'))
		case "enter":
			return m.choose(m.menuSel)
		case "q", "esc":
			return m, tea.Quit
		}
		return m, nil

	case scCreds, scStatus:
		switch k.String() {
		case "esc", "q", "enter":
			m.screen, m.notice, m.errMsg = scMenu, "", ""
		}
		return m, nil
	}

	// forms
	switch k.String() {
	case "tab", "down":
		return m, m.f.next()
	case "shift+tab", "up":
		return m, m.f.prev()
	case "esc":
		return m.back()
	case "ctrl+r":
		if m.screen == scLogin {
			m.notice = ""
			m.openForgot()
			return m, textinput.Blink
		}
	case "ctrl+t":
		if m.screen == scTOTP {
			m.showCode = !m.showCode
			return m, nil
		}
	case "enter":
		if !m.f.onLast() {
			return m, m.f.next()
		}
		return m.submit()
	}
	return m, m.f.update(k)
}

func (m *Model) choose(i int) (tea.Model, tea.Cmd) {
	m.notice, m.errMsg = "", ""
	switch i {
	case 0:
		m.screen = scCreds
		return m, m.recordsCmd()
	case 1:
		m.openForm(scChange,
			field{label: "Current password", password: true},
			field{label: fmt.Sprintf("New password (at least %d characters)", minPassword), password: true},
			field{label: "Confirm new password", password: true})
	case 2:
		m.screen, m.status = scStatus, nil
		return m, m.statusCmd()
	case 3:
		m.openForm(scRemove, field{label: "Type REMOVE to confirm"})
	default:
		return m, tea.Quit
	}
	return m, textinput.Blink
}

func (m *Model) back() (tea.Model, tea.Cmd) {
	switch m.screen {
	case scCreate, scLogin:
		return m, tea.Quit
	case scTOTP:
		m.openCreate()
		return m, textinput.Blink
	case scForgot:
		m.openLogin()
		return m, textinput.Blink
	}
	m.screen, m.errMsg = scMenu, ""
	return m, nil
}

func validUsername(s string) bool {
	if len(s) < 3 || len(s) > 32 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func (m *Model) submit() (tea.Model, tea.Cmd) {
	switch m.screen {
	case scCreate:
		user, pw := m.f.text(0), m.f.value(1)
		switch {
		case !validUsername(user):
			m.errMsg = "The username must be 3-32 characters: letters, digits, dot, underscore or dash."
		case len(pw) < minPassword:
			m.errMsg = fmt.Sprintf("The password must be at least %d characters.", minPassword)
		case pw != m.f.value(2):
			m.errMsg = "The passwords do not match."
		default:
			secret, err := auth.NewTOTPSecret()
			if err != nil {
				m.errMsg = err.Error()
				return m, nil
			}
			backups, err := auth.NewBackupCodes(8)
			if err != nil {
				m.errMsg = err.Error()
				return m, nil
			}
			hashes := make([]string, len(backups))
			for i, c := range backups {
				hashes[i] = auth.HashBackupCode(c)
			}
			m.newUser, m.newPass = user, pw
			m.setup = pendingSetup{secret: secret, uri: auth.TOTPURI("HLKO", user, secret), backups: backups, backupHashes: hashes}
			m.showCode = false
			m.openForm(scTOTP, field{label: "Code from your authenticator app"})
			return m, textinput.Blink
		}
		return m, nil

	case scTOTP:
		if _, ok := auth.VerifyTOTP(m.setup.secret, m.f.text(0), time.Now()); !ok {
			m.errMsg = "That code is not right. Check the app, and that this computer's clock is correct."
			return m, nil
		}
		m.busy, m.errMsg = true, ""
		return m, m.createCmd()

	case scLogin:
		if m.f.text(0) == "" || m.f.value(1) == "" || m.f.text(2) == "" {
			m.errMsg = "Enter your username, password and authenticator code."
			return m, nil
		}
		m.busy, m.errMsg, m.notice = true, "", ""
		return m, m.loginCmd(m.f.text(0), m.f.value(1), m.f.text(2))

	case scForgot:
		next := m.f.value(1)
		switch {
		case m.f.text(0) == "":
			m.errMsg = "Enter an authenticator code or a backup code."
		case len(next) < minPassword:
			m.errMsg = fmt.Sprintf("The new password must be at least %d characters.", minPassword)
		case next != m.f.value(2):
			m.errMsg = "The new passwords do not match."
		case m.f.text(3) != "RESET":
			m.errMsg = "Type RESET in capital letters to confirm, or press esc to go back."
		default:
			m.busy, m.errMsg = true, ""
			return m, m.forgotCmd(m.f.text(0), next)
		}
		return m, nil

	case scChange:
		cur, next := m.f.value(0), m.f.value(1)
		switch {
		case cur == "":
			m.errMsg = "Enter the current password."
		case len(next) < minPassword:
			m.errMsg = fmt.Sprintf("The new password must be at least %d characters.", minPassword)
		case next != m.f.value(2):
			m.errMsg = "The new passwords do not match."
		default:
			m.busy, m.errMsg = true, ""
			return m, m.changeCmd(cur, next)
		}
		return m, nil

	case scRemove:
		if m.f.text(0) != "REMOVE" {
			m.errMsg = "Type REMOVE in capital letters to confirm, or press esc to go back."
			return m, nil
		}
		m.busy, m.errMsg = true, ""
		return m, m.removeCmd()
	}
	return m, nil
}
