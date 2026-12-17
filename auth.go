package main

import (
	"bytes"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	minPassword = 10
	maxPassword = 1024
	regTTL      = 15 * time.Minute
	loginTTL    = 5 * time.Minute
)

var (
	errInvalidCreds = errf(401, "invalid_credentials", "Invalid username or password.")
	usernameRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{2,31}$`)
)

// ---------- validation helpers ----------

func normalizeUsername(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if !usernameRe.MatchString(s) {
		return "", errf(400, "invalid_username", "Username must be 3-32 characters: letters, digits, '.', '_' or '-', starting with a letter or digit.")
	}
	return s, nil
}

func validPassword(p string) error {
	if len(p) < minPassword {
		return errf(400, "weak_password", "Password must be at least 10 characters.")
	}
	if len(p) > maxPassword {
		return errf(400, "invalid_password", "Password is too long.")
	}
	return nil
}

// isEncoded accepts base64 (std/url, padded or not) or hex. It deliberately rejects
// anything that looks like raw text (e.g. a PEM key), as a guard against a client
// accidentally uploading plaintext secrets.
func isEncoded(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if _, err := enc.DecodeString(s); err == nil {
			return true
		}
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func normObject(raw *json.RawMessage, max int) bool {
	if len(*raw) == 0 {
		return true
	}
	t := bytes.TrimSpace(*raw)
	if string(t) == "null" {
		*raw = nil
		return true
	}
	return len(t) <= max && len(t) > 0 && t[0] == '{' && json.Valid(t)
}

// Vault is the client's password-wrapped vault key plus the KDF data needed to unwrap it.
// The server treats every field as opaque.
type Vault struct {
	EncryptedVaultKey string          `json:"encrypted_vault_key"`
	Salt              string          `json:"salt"`
	Nonce             string          `json:"nonce"`
	KDF               json.RawMessage `json:"kdf,omitempty"`
	Version           int             `json:"version,omitempty"`
	Meta              json.RawMessage `json:"meta,omitempty"`
}

func (v *Vault) validate() error {
	bad := errf(400, "invalid_vault", "Vault must contain base64/hex encrypted_vault_key, salt and nonce.")
	if !isEncoded(v.EncryptedVaultKey, 8192) || !isEncoded(v.Salt, 1024) || !isEncoded(v.Nonce, 1024) {
		return bad
	}
	if !normObject(&v.KDF, 4096) || !normObject(&v.Meta, 4096) || v.Version < 0 || v.Version > 1000 {
		return bad
	}
	return nil
}

// ---------- registration: username + password + confirm, then prove the authenticator works ----------

// registerStart validates everything and returns a fresh TOTP secret. Nothing is created
// in `users` until registerComplete proves the user's authenticator app produces valid codes.
func (a *App) registerStart(w http.ResponseWriter, r *http.Request) error {
	if !a.cfg.RegistrationOpen {
		return errf(403, "registration_closed", "Registration is disabled on this server.")
	}
	var in struct {
		Username        string `json:"username"`
		Password        string `json:"password"`
		PasswordConfirm string `json:"password_confirm"`
		Vault           Vault  `json:"vault"`
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	username, err := normalizeUsername(in.Username)
	if err != nil {
		return err
	}
	if err := validPassword(in.Password); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(in.Password), []byte(in.PasswordConfirm)) != 1 {
		return errf(400, "password_mismatch", "Password and confirmation do not match.")
	}
	if err := in.Vault.validate(); err != nil {
		return err
	}
	if err := a.limit("reg-ip:"+a.clientIP(r), 10, time.Hour); err != nil {
		return err
	}
	var exists bool
	if err := a.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE username=?)`, username).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return errf(409, "username_taken", "That username is already taken.")
	}
	secret := newTOTPSecret()
	hash := a.hashPassword(in.Password)
	vault, _ := json.Marshal(in.Vault)
	id := randToken(18)
	if _, err := a.db.Exec(`INSERT INTO registrations(id,username,password_hash,vault,totp_secret,expires_at,created_at) VALUES(?,?,?,?,?,?,?)`,
		id, username, hash, string(vault), a.sealSecret(secret), now()+int64(regTTL.Seconds()), now()); err != nil {
		return err
	}
	issuer := a.cfg.ServerName
	uri := "otpauth://totp/" + url.PathEscape(issuer) + ":" + url.PathEscape(username) +
		"?secret=" + secret + "&issuer=" + url.QueryEscape(issuer) + "&algorithm=SHA1&digits=6&period=30"
	respond(w, 201, map[string]any{
		"registration_id": id,
		"expires_in":      int(regTTL.Seconds()),
		"totp":            map[string]any{"secret": secret, "uri": uri, "issuer": issuer, "account": username, "algorithm": "SHA1", "digits": 6, "period": 30},
	})
	return nil
}

func (a *App) registerComplete(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		RegistrationID string `json:"registration_id"`
		Code           string `json:"code"`
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if err := a.limit("regc-ip:"+a.clientIP(r), 30, 10*time.Minute); err != nil {
		return err
	}
	if len(in.RegistrationID) < 10 || len(in.RegistrationID) > 100 {
		return errInvalidCode
	}
	// Count the attempt atomically before checking the code.
	res, err := a.db.Exec(`UPDATE registrations SET attempts=attempts+1 WHERE id=? AND attempts<? AND expires_at>?`,
		in.RegistrationID, a.cfg.MaxCodeAttempts, now())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errInvalidCode
	}
	var username, hash, vault, enc string
	if err := a.db.QueryRow(`SELECT username,password_hash,vault,totp_secret FROM registrations WHERE id=?`, in.RegistrationID).
		Scan(&username, &hash, &vault, &enc); err != nil {
		return errInvalidCode
	}
	secret, err := a.openSecret(enc)
	if err != nil {
		return err
	}
	step, ok := verifyTOTP(secret, in.Code, 0)
	if !ok {
		return errInvalidCode
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	d, err := tx.Exec(`DELETE FROM registrations WHERE id=?`, in.RegistrationID)
	if err != nil {
		return err
	}
	if n, _ := d.RowsAffected(); n != 1 {
		return errInvalidCode
	}
	id := newID()
	if _, err := tx.Exec(`INSERT INTO users(id,username,password_hash,vault,totp_secret,totp_last_step,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`,
		id, username, hash, vault, enc, step, now(), now()); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return errf(409, "username_taken", "That username is already taken.")
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	respond(w, 201, map[string]any{"user_id": id, "username": username})
	return nil
}

// ---------- login: username + password, then TOTP code ----------

func (a *App) login(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	username, err := normalizeUsername(in.Username)
	if err != nil || in.Password == "" || len(in.Password) > maxPassword {
		return errInvalidCreds
	}
	ip := a.clientIP(r)
	if err := a.limit("login-ip:"+ip, 30, 10*time.Minute); err != nil {
		return err
	}
	if err := a.limit("login-user:"+username, 30, 15*time.Minute); err != nil {
		return err
	}
	if err := a.limit("login-pair:"+ip+"|"+username, 8, 15*time.Minute); err != nil {
		return err
	}
	var uid, hash string
	err = a.db.QueryRow(`SELECT id,password_hash FROM users WHERE username=?`, username).Scan(&uid, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		a.verifyPassword(in.Password, a.dummy) // equalise timing
		return errInvalidCreds
	} else if err != nil {
		return err
	}
	if !a.verifyPassword(in.Password, hash) {
		return errInvalidCreds
	}
	id := randToken(18)
	if _, err := a.db.Exec(`INSERT INTO challenges(id,user_id,expires_at,created_at) VALUES(?,?,?,?)`,
		id, uid, now()+int64(loginTTL.Seconds()), now()); err != nil {
		return err
	}
	respond(w, 200, map[string]any{"challenge_id": id, "totp_required": true, "expires_in": int(loginTTL.Seconds())})
	return nil
}

func (a *App) loginVerify(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		ChallengeID string `json:"challenge_id"`
		Code        string `json:"code"`
		DeviceName  string `json:"device_name"`
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	ip := a.clientIP(r)
	if err := a.limit("logv-ip:"+ip, 30, 10*time.Minute); err != nil {
		return err
	}
	if len(in.ChallengeID) < 10 || len(in.ChallengeID) > 100 {
		return errInvalidCode
	}
	res, err := a.db.Exec(`UPDATE challenges SET attempts=attempts+1 WHERE id=? AND used=0 AND expires_at>? AND attempts<?`,
		in.ChallengeID, now(), a.cfg.MaxCodeAttempts)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errInvalidCode
	}
	var uid, username, enc string
	var last int64
	if err := a.db.QueryRow(`SELECT u.id,u.username,u.totp_secret,u.totp_last_step FROM challenges c JOIN users u ON u.id=c.user_id WHERE c.id=?`,
		in.ChallengeID).Scan(&uid, &username, &enc, &last); err != nil {
		return errInvalidCode
	}
	if err := a.limit("totp-user:"+uid, 10, 10*time.Minute); err != nil {
		return err
	}
	secret, err := a.openSecret(enc)
	if err != nil {
		return err
	}
	step, ok := verifyTOTP(secret, in.Code, last)
	if !ok {
		return errInvalidCode
	}
	// Single-use: only one request can advance last_step to this value.
	u, err := a.db.Exec(`UPDATE users SET totp_last_step=? WHERE id=? AND totp_last_step<?`, step, uid, step)
	if err != nil {
		return err
	}
	if n, _ := u.RowsAffected(); n != 1 {
		return errInvalidCode
	}
	c, err := a.db.Exec(`UPDATE challenges SET used=1 WHERE id=? AND used=0`, in.ChallengeID)
	if err != nil {
		return err
	}
	if n, _ := c.RowsAffected(); n != 1 {
		return errInvalidCode
	}
	device := strings.TrimSpace(in.DeviceName)
	if device == "" {
		device = "Unknown device"
	}
	if len(device) > 100 {
		device = device[:100]
	}
	token := randToken(32)
	sid := newID()
	exp := now() + int64(a.cfg.SessionTTL.Seconds())
	if _, err := a.db.Exec(`INSERT INTO sessions(id,user_id,token_hash,device_name,ip,created_at,last_used_at,expires_at) VALUES(?,?,?,?,?,?,?,?)`,
		sid, uid, sha256hex(token), device, ip, now(), now(), exp); err != nil {
		return err
	}
	var vault string
	if err := a.db.QueryRow(`SELECT vault FROM users WHERE id=?`, uid).Scan(&vault); err != nil {
		return err
	}
	respond(w, 200, map[string]any{
		"session_token": token, "session_id": sid, "expires_at": exp,
		"user":  map[string]string{"id": uid, "username": username},
		"vault": json.RawMessage(vault),
	})
	return nil
}

// ---------- sessions ----------

func (a *App) authenticate(r *http.Request) (*Session, error) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return nil, errUnauthorized
	}
	tok := strings.TrimSpace(h[7:])
	if len(tok) < 20 || len(tok) > 200 {
		return nil, errUnauthorized
	}
	var s Session
	var last, exp int64
	err := a.db.QueryRow(`SELECT s.id,s.user_id,u.username,s.last_used_at,s.expires_at
		FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.revoked_at IS NULL`, sha256hex(tok)).
		Scan(&s.ID, &s.UserID, &s.Username, &last, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errUnauthorized
	} else if err != nil {
		return nil, err
	}
	n := now()
	if exp <= n || n-last > int64(a.cfg.SessionIdleTTL.Seconds()) {
		return nil, errUnauthorized
	}
	if n-last > 60 {
		_, _ = a.db.Exec(`UPDATE sessions SET last_used_at=? WHERE id=?`, n, s.ID)
	}
	return &s, nil
}

func (a *App) sessionInfo(w http.ResponseWriter, r *http.Request, s *Session) error {
	var exp int64
	if err := a.db.QueryRow(`SELECT expires_at FROM sessions WHERE id=?`, s.ID).Scan(&exp); err != nil {
		return err
	}
	respond(w, 200, map[string]any{"session_id": s.ID, "user": map[string]string{"id": s.UserID, "username": s.Username}, "expires_at": exp})
	return nil
}

func (a *App) logout(w http.ResponseWriter, r *http.Request, s *Session) error {
	if _, err := a.db.Exec(`UPDATE sessions SET revoked_at=? WHERE id=?`, now(), s.ID); err != nil {
		return err
	}
	respond(w, 200, map[string]any{"logged_out": true})
	return nil
}

func (a *App) logoutAll(w http.ResponseWriter, r *http.Request, s *Session) error {
	res, err := a.db.Exec(`UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL`, now(), s.UserID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	respond(w, 200, map[string]any{"revoked": n})
	return nil
}

func (a *App) listSessions(w http.ResponseWriter, r *http.Request, s *Session) error {
	rows, err := a.db.Query(`SELECT id,device_name,ip,created_at,last_used_at,expires_at FROM sessions
		WHERE user_id=? AND revoked_at IS NULL AND expires_at>? ORDER BY last_used_at DESC`, s.UserID, now())
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, dev, ip string
		var c, l, e int64
		if err := rows.Scan(&id, &dev, &ip, &c, &l, &e); err != nil {
			return err
		}
		out = append(out, map[string]any{"id": id, "device_name": dev, "ip": ip, "created_at": c, "last_used_at": l, "expires_at": e, "current": id == s.ID})
	}
	respond(w, 200, map[string]any{"sessions": out})
	return rows.Err()
}

func (a *App) deleteSession(w http.ResponseWriter, r *http.Request, s *Session) error {
	res, err := a.db.Exec(`UPDATE sessions SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at IS NULL`, now(), r.PathValue("id"), s.UserID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errNotFound
	}
	respond(w, 200, map[string]any{"revoked": true})
	return nil
}

// ---------- vault & password ----------

func (a *App) getVault(w http.ResponseWriter, r *http.Request, s *Session) error {
	var v string
	if err := a.db.QueryRow(`SELECT vault FROM users WHERE id=?`, s.UserID).Scan(&v); err != nil {
		return err
	}
	respond(w, 200, map[string]any{"vault": json.RawMessage(v)})
	return nil
}

func (a *App) changePassword(w http.ResponseWriter, r *http.Request, s *Session) error {
	var in struct {
		Current         string `json:"current_password"`
		New             string `json:"new_password"`
		NewConfirm      string `json:"new_password_confirm"`
		Vault           Vault  `json:"vault"`
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if err := a.limit("pw-user:"+s.UserID, 5, 15*time.Minute); err != nil {
		return err
	}
	if err := validPassword(in.New); err != nil {
		return err
	}
	if in.NewConfirm != "" && subtle.ConstantTimeCompare([]byte(in.New), []byte(in.NewConfirm)) != 1 {
		return errf(400, "password_mismatch", "New password and confirmation do not match.")
	}
	if err := in.Vault.validate(); err != nil {
		return err
	}
	var oldHash string
	if err := a.db.QueryRow(`SELECT password_hash FROM users WHERE id=?`, s.UserID).Scan(&oldHash); err != nil {
		return err
	}
	if in.Current == "" || len(in.Current) > maxPassword || !a.verifyPassword(in.Current, oldHash) {
		return errf(403, "wrong_password", "The current password is incorrect.")
	}
	newHash := a.hashPassword(in.New)
	vault, _ := json.Marshal(in.Vault)

	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE users SET password_hash=?, vault=?, updated_at=? WHERE id=? AND password_hash=?`,
		newHash, string(vault), now(), s.UserID, oldHash)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errf(409, "conflict", "Account changed concurrently. Please retry.")
	}
	// Other devices must log in again (they hold a vault key wrapped under the old password).
	rv, err := tx.Exec(`UPDATE sessions SET revoked_at=? WHERE user_id=? AND id<>? AND revoked_at IS NULL`, now(), s.UserID, s.ID)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	n, _ := rv.RowsAffected()
	respond(w, 200, map[string]any{"changed": true, "other_sessions_revoked": n})
	return nil
}
