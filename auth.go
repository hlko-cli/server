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
	"net/mail"
	"strings"
	"time"
)

const (
	minPassword = 10
	maxPassword = 1024
	regTokenTTL = 15 * time.Minute
)

var errInvalidCreds = errf(401, "invalid_credentials", "Invalid email or password.")

// ---------- validation helpers ----------

func normalizeEmail(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	bad := errf(400, "invalid_email", "Please provide a valid email address.")
	if s == "" || len(s) > 254 {
		return "", bad
	}
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Address != s {
		return "", bad
	}
	at := strings.LastIndex(s, "@")
	if at < 1 || !strings.Contains(s[at+1:], ".") {
		return "", bad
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

// ---------- OTP challenges ----------

type challenge struct{ Email, UserID string }

func (a *App) recentChallenges(email, purpose string, since int64) (n int, err error) {
	err = a.db.QueryRow(`SELECT COUNT(*) FROM challenges WHERE email=? AND purpose=? AND created_at>?`, email, purpose, since).Scan(&n)
	return
}

func (a *App) newChallenge(purpose, email, userID string) (id, code string, err error) {
	id, code = randToken(18), newOTP()
	var uid any
	if userID != "" {
		uid = userID
	}
	_, err = a.db.Exec(`INSERT INTO challenges(id,purpose,email,user_id,code_hash,expires_at,created_at) VALUES(?,?,?,?,?,?,?)`,
		id, purpose, email, uid, a.otpHash(id, code), now()+int64(a.cfg.OTPTTL.Seconds()), now())
	return
}

// checkOTP counts the attempt atomically *before* comparing, so concurrent guesses
// cannot exceed the attempt limit.
func (a *App) checkOTP(id, purpose, code string) (*challenge, error) {
	if len(id) < 10 || len(id) > 100 || len(code) != 6 {
		return nil, errInvalidOTP
	}
	res, err := a.db.Exec(`UPDATE challenges SET attempts=attempts+1
		WHERE id=? AND purpose=? AND consumed=0 AND verified_at IS NULL AND expires_at>? AND attempts<?`,
		id, purpose, now(), a.cfg.OTPMaxAttempts)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, errInvalidOTP
	}
	var c challenge
	var uid sql.NullString
	var hash string
	if err := a.db.QueryRow(`SELECT email,user_id,code_hash FROM challenges WHERE id=?`, id).Scan(&c.Email, &uid, &hash); err != nil {
		return nil, errInvalidOTP
	}
	c.UserID = uid.String
	if subtle.ConstantTimeCompare([]byte(hash), []byte(a.otpHash(id, code))) != 1 {
		return nil, errInvalidOTP
	}
	return &c, nil
}

// ---------- registration ----------

func (a *App) registerStart(w http.ResponseWriter, r *http.Request) error {
	if !a.cfg.RegistrationOpen {
		return errf(403, "registration_closed", "Registration is disabled on this server.")
	}
	var in struct {
		Email string `json:"email"`
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	email, err := normalizeEmail(in.Email)
	if err != nil {
		return err
	}
	if err := a.limit("reg-ip:"+a.clientIP(r), 10, time.Hour); err != nil {
		return err
	}
	if err := a.limit("reg-email:"+email, 5, time.Hour); err != nil {
		return err
	}
	n, err := a.recentChallenges(email, "register", now()-3600)
	if err != nil {
		return err
	}
	if n >= 5 {
		return errRateLimited
	}

	var exists bool
	if err := a.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE email=?)`, email).Scan(&exists); err != nil {
		return err
	}
	id := randToken(18)
	if exists {
		// Same response as a fresh signup (no account enumeration); tell the owner by email.
		a.sendAsync(email, a.cfg.ServerName+" registration attempt",
			"Someone tried to register this email address, but an account already exists. If this was you, log in instead. If not, you can ignore this email.\n")
	} else {
		cid, code, err := a.newChallenge("register", email, "")
		if err != nil {
			return err
		}
		id = cid
		a.sendOTP(email, code, "registration")
	}
	respond(w, 202, map[string]any{"challenge_id": id, "expires_in": int(a.cfg.OTPTTL.Seconds())})
	return nil
}

func (a *App) registerVerify(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		ChallengeID string `json:"challenge_id"`
		OTP         string `json:"otp"`
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if err := a.limit("regv-ip:"+a.clientIP(r), 30, 10*time.Minute); err != nil {
		return err
	}
	if _, err := a.checkOTP(in.ChallengeID, "register", strings.TrimSpace(in.OTP)); err != nil {
		return err
	}
	token := randToken(32)
	res, err := a.db.Exec(`UPDATE challenges SET verified_at=?, token_hash=?, expires_at=? WHERE id=? AND verified_at IS NULL`,
		now(), sha256hex(token), now()+int64(regTokenTTL.Seconds()), in.ChallengeID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errInvalidOTP
	}
	respond(w, 200, map[string]any{"registration_token": token, "expires_in": int(regTokenTTL.Seconds())})
	return nil
}

func (a *App) registerComplete(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Token           string `json:"registration_token"`
		Password        string `json:"password"`
		PasswordConfirm string `json:"password_confirm"`
		Vault           Vault  `json:"vault"`
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if err := a.limit("regc-ip:"+a.clientIP(r), 20, time.Hour); err != nil {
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
	badTok := errf(400, "invalid_token", "Registration session is invalid or has expired. Please start again.")
	if len(in.Token) < 20 || len(in.Token) > 100 {
		return badTok
	}
	th := sha256hex(in.Token)
	var email string
	err := a.db.QueryRow(`SELECT email FROM challenges WHERE token_hash=? AND purpose='register' AND consumed=0 AND expires_at>?`, th, now()).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return badTok
	} else if err != nil {
		return err
	}
	hash := a.hashPassword(in.Password)
	vault, _ := json.Marshal(in.Vault)

	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE challenges SET consumed=1 WHERE token_hash=? AND purpose='register' AND consumed=0 AND expires_at>?`, th, now())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return badTok
	}
	id := newID()
	if _, err := tx.Exec(`INSERT INTO users(id,email,password_hash,vault,created_at,updated_at) VALUES(?,?,?,?,?,?)`,
		id, email, hash, string(vault), now(), now()); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return errf(409, "email_taken", "An account with this email already exists.")
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	respond(w, 201, map[string]any{"user_id": id, "email": email})
	return nil
}

// ---------- login ----------

func (a *App) login(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	email, err := normalizeEmail(in.Email)
	if err != nil {
		return err
	}
	if in.Password == "" || len(in.Password) > maxPassword {
		return errInvalidCreds
	}
	ip := a.clientIP(r)
	if err := a.limit("login-ip:"+ip, 30, 10*time.Minute); err != nil {
		return err
	}
	if err := a.limit("login-email:"+email, 30, 15*time.Minute); err != nil {
		return err
	}
	if err := a.limit("login-pair:"+ip+"|"+email, 8, 15*time.Minute); err != nil {
		return err
	}
	var uid, hash string
	err = a.db.QueryRow(`SELECT id,password_hash FROM users WHERE email=?`, email).Scan(&uid, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		a.verifyPassword(in.Password, a.dummy) // equalise timing
		return errInvalidCreds
	} else if err != nil {
		return err
	}
	if !a.verifyPassword(in.Password, hash) {
		return errInvalidCreds
	}
	n, err := a.recentChallenges(email, "login", now()-3600)
	if err != nil {
		return err
	}
	if n >= 8 {
		return errRateLimited
	}
	id, code, err := a.newChallenge("login", email, uid)
	if err != nil {
		return err
	}
	a.sendOTP(email, code, "login")
	respond(w, 200, map[string]any{"challenge_id": id, "otp_required": true, "expires_in": int(a.cfg.OTPTTL.Seconds())})
	return nil
}

func (a *App) loginVerify(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		ChallengeID string `json:"challenge_id"`
		OTP         string `json:"otp"`
		DeviceName  string `json:"device_name"`
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	ip := a.clientIP(r)
	if err := a.limit("logv-ip:"+ip, 30, 10*time.Minute); err != nil {
		return err
	}
	c, err := a.checkOTP(in.ChallengeID, "login", strings.TrimSpace(in.OTP))
	if err != nil {
		return err
	}
	res, err := a.db.Exec(`UPDATE challenges SET verified_at=? WHERE id=? AND verified_at IS NULL`, now(), in.ChallengeID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errInvalidOTP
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
		sid, c.UserID, sha256hex(token), device, ip, now(), now(), exp); err != nil {
		return err
	}
	var vault string
	if err := a.db.QueryRow(`SELECT vault FROM users WHERE id=?`, c.UserID).Scan(&vault); err != nil {
		return err
	}
	respond(w, 200, map[string]any{
		"session_token": token, "session_id": sid, "expires_at": exp,
		"user":  map[string]string{"id": c.UserID, "email": c.Email},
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
	err := a.db.QueryRow(`SELECT s.id,s.user_id,u.email,s.last_used_at,s.expires_at
		FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.revoked_at IS NULL`, sha256hex(tok)).
		Scan(&s.ID, &s.UserID, &s.Email, &last, &exp)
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
	respond(w, 200, map[string]any{"session_id": s.ID, "user": map[string]string{"id": s.UserID, "email": s.Email}, "expires_at": exp})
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
	a.sendAsync(s.Email, a.cfg.ServerName+" password changed",
		"Your account password was just changed and other devices were signed out. If this wasn't you, contact the server administrator immediately.\n")
	respond(w, 200, map[string]any{"changed": true, "other_sessions_revoked": n})
	return nil
}
