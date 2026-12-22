package app

import (
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/types"
	qrcode "github.com/skip2/go-qrcode"
)

const (
	sessionCookieName = "hlko_session"
	pendingCookieName = "hlko_2fa"

	sessionTTL = 7 * 24 * time.Hour
	pendingTTL = 5 * time.Minute
)

// findSingleUser returns the only account, or (nil, nil) before setup.
func (s *server) findSingleUser() (*core.Record, error) {
	rec, err := s.app.FindFirstRecordByFilter(usersCollection, "id != ''", nil)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return rec, nil
}

func (s *server) findUserByUsername(username string) (*core.Record, error) {
	return s.app.FindFirstRecordByFilter(usersCollection,
		"usernameKey = {:u}",
		dbx.Params{"u": strings.ToLower(strings.TrimSpace(username))},
	)
}

func (s *server) createSession(e *core.RequestEvent, userID, kind string, ttl time.Duration) (string, error) {
	col, err := s.app.FindCollectionByNameOrId(sessionsCollection)
	if err != nil {
		return "", err
	}
	token, err := newSessionToken()
	if err != nil {
		return "", err
	}
	rec := core.NewRecord(col)
	rec.Set("tokenHash", hashSessionToken(token))
	rec.Set("userId", userID)
	rec.Set("kind", kind)
	rec.Set("expiresAt", float64(time.Now().Add(ttl).Unix()))
	if err := s.app.Save(rec); err != nil {
		return "", err
	}
	return token, nil
}

// lookupSession resolves the cookie to a session record and its user. It
// returns (nil, nil, nil) when the cookie is absent, unknown or expired.
func (s *server) lookupSession(e *core.RequestEvent, cookieName, kind string) (*core.Record, *core.Record, error) {
	cookie, err := e.Request.Cookie(cookieName)
	if err != nil || cookie.Value == "" {
		return nil, nil, nil
	}
	sess, err := s.app.FindFirstRecordByFilter(sessionsCollection,
		"tokenHash = {:h} && kind = {:k}",
		dbx.Params{"h": hashSessionToken(cookie.Value), "k": kind},
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	if int64(sess.GetFloat("expiresAt")) <= time.Now().Unix() {
		_ = s.app.Delete(sess)
		return nil, nil, nil
	}
	user, err := s.app.FindRecordById(usersCollection, sess.GetString("userId"))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			_ = s.app.Delete(sess)
			return nil, nil, nil
		}
		return nil, nil, err
	}
	return sess, user, nil
}

func (s *server) currentSession(e *core.RequestEvent) (*core.Record, *core.Record, error) {
	return s.lookupSession(e, sessionCookieName, "session")
}

func (s *server) pendingSession(e *core.RequestEvent) (*core.Record, *core.Record, error) {
	return s.lookupSession(e, pendingCookieName, "2fa")
}

func requestIsSecure(e *core.RequestEvent) bool {
	if e.Request.TLS != nil {
		return true
	}
	proto := e.Request.Header.Get("X-Forwarded-Proto")
	if i := strings.IndexByte(proto, ','); i >= 0 {
		proto = proto[:i]
	}
	return strings.EqualFold(strings.TrimSpace(proto), "https")
}

func (s *server) setCookie(e *core.RequestEvent, name, value string, ttl time.Duration) {
	e.SetCookie(&http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		Secure:   requestIsSecure(e),
		SameSite: http.SameSiteLaxMode,
	})
}

func clearCookie(e *core.RequestEvent, name string) {
	e.SetCookie(&http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   requestIsSecure(e),
		SameSite: http.SameSiteLaxMode,
	})
}

// deleteCookieSession removes the session referenced by cookieName without
// emitting a cookie header.
func (s *server) deleteCookieSession(e *core.RequestEvent, cookieName, kind string) error {
	cookie, err := e.Request.Cookie(cookieName)
	if err != nil || cookie.Value == "" {
		return nil
	}
	rec, err := s.app.FindFirstRecordByFilter(sessionsCollection,
		"tokenHash = {:h} && kind = {:k}",
		dbx.Params{"h": hashSessionToken(cookie.Value), "k": kind},
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if err := s.app.Delete(rec); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return nil
}

func (s *server) startSession(e *core.RequestEvent, userID string) error {
	token, err := s.createSession(e, userID, "session", sessionTTL)
	if err != nil {
		return err
	}
	s.setCookie(e, sessionCookieName, token, sessionTTL)
	return nil
}

func (s *server) completePendingLogin(e *core.RequestEvent, pendingSess, user *core.Record) error {
	if err := s.app.Delete(pendingSess); err != nil {
		return err
	}
	token, err := s.createSession(e, user.Id, "session", sessionTTL)
	if err != nil {
		return err
	}
	s.setCookie(e, sessionCookieName, token, sessionTTL)
	clearCookie(e, pendingCookieName)
	return nil
}

func (s *server) requireUser(e *core.RequestEvent) (*core.Record, error) {
	_, user, err := s.currentSession(e)
	return user, err
}

func userJSON(rec *core.Record) map[string]any {
	return map[string]any{"id": rec.Id, "username": rec.GetString("username")}
}

func enablePendingSetup(user *core.Record) {
	pending := user.GetString("totpPendingSecret")
	backups := jsonFieldString(user, "pendingBackupCodes")
	if backups == "" || backups == "null" {
		backups = "[]"
	}
	user.Set("totpSecret", pending)
	user.Set("totpEnabled", true)
	user.Set("backupCodes", backups)
	user.Set("totpPendingSecret", "")
	user.Set("pendingBackupCodes", types.JSONRaw("[]"))
}

// consumeBackupCode removes one matching hashed backup code from the given
// JSON field. It returns false when no code matches.
func consumeBackupCode(user *core.Record, field, code string) bool {
	var hashes []string
	if err := json.Unmarshal([]byte(jsonFieldString(user, field)), &hashes); err != nil {
		return false
	}
	target := hashBackupCode(code)
	found := -1
	for i, h := range hashes {
		if subtle.ConstantTimeCompare([]byte(h), []byte(target)) == 1 {
			found = i
		}
	}
	if found < 0 {
		return false
	}
	hashes = append(hashes[:found], hashes[found+1:]...)
	if len(hashes) == 0 {
		hashes = []string{}
	}
	user.Set(field, hashes)
	return true
}

// ---- handlers ----

func (s *server) usernameAvailable(e *core.RequestEvent) error {
	if err := checkOrigin(e); err != nil {
		return err
	}
	var in struct {
		Username string `json:"username"`
	}
	if err := decodeJSON(e, &in); err != nil {
		return fail(e, http.StatusBadRequest, "invalid request body")
	}
	username := strings.TrimSpace(in.Username)
	available := validUsername(username)
	if available {
		user, err := s.findSingleUser()
		switch {
		case err != nil:
			return s.internalError(e, err)
		case user != nil:
			available = false
		}
	}
	return e.JSON(http.StatusOK, map[string]bool{"available": available})
}

func (s *server) signUp(e *core.RequestEvent) error {
	if err := checkOrigin(e); err != nil {
		return err
	}
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		Name     string `json:"name"`
		Username string `json:"username"`
	}
	if err := decodeJSON(e, &in); err != nil {
		return fail(e, http.StatusBadRequest, "invalid request body")
	}
	username := strings.TrimSpace(in.Username)
	if !validUsername(username) {
		return fail(e, http.StatusBadRequest, "the username must be 3-32 characters: letters, digits, dot, underscore or dash")
	}
	if err := validPassword(in.Password); err != nil {
		return fail(e, http.StatusBadRequest, err.Error())
	}
	// The server hosts a single account. Account creation happens once, in
	// the browser setup page; afterwards all registration paths are closed.
	existing, err := s.findSingleUser()
	if err != nil {
		return s.internalError(e, err)
	}
	if existing != nil {
		return fail(e, http.StatusConflict, "setup already completed; sign in instead")
	}

	hash, err := hashPassword(in.Password)
	if err != nil {
		return s.internalError(e, err)
	}
	col, err := s.app.FindCollectionByNameOrId(usersCollection)
	if err != nil {
		return s.internalError(e, err)
	}
	rec := core.NewRecord(col)
	rec.Set("username", username)
	rec.Set("usernameKey", strings.ToLower(username))
	rec.Set("passwordHash", hash)
	rec.Set("totpEnabled", false)
	rec.Set("backupCodes", types.JSONRaw("[]"))
	rec.Set("pendingBackupCodes", types.JSONRaw("[]"))
	if err := s.app.Save(rec); err != nil {
		// A concurrent setup request may have won the single-account race.
		if existing, ferr := s.findSingleUser(); ferr == nil && existing != nil {
			return fail(e, http.StatusConflict, "setup already completed; sign in instead")
		}
		return s.internalError(e, err)
	}
	if err := s.startSession(e, rec.Id); err != nil {
		return s.internalError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"user": userJSON(rec)})
}

func (s *server) signIn(e *core.RequestEvent) error {
	if err := checkOrigin(e); err != nil {
		return err
	}
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(e, &in); err != nil {
		return fail(e, http.StatusBadRequest, "invalid request body")
	}
	now := time.Now()
	limitKey := "login:" + clientIP(e.Request)
	if s.loginLimiter.blocked(limitKey, now) {
		return tooManyAttempts(e)
	}
	user, err := s.findUserByUsername(in.Username)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			s.loginLimiter.fail(limitKey, now)
			return fail(e, http.StatusUnauthorized, "invalid username or password")
		}
		return s.internalError(e, err)
	}
	if !verifyPassword(in.Password, user.GetString("passwordHash")) {
		s.loginLimiter.fail(limitKey, now)
		return fail(e, http.StatusUnauthorized, "invalid username or password")
	}
	s.loginLimiter.reset(limitKey)

	// Replace any session or pending login the client still holds.
	if err := s.deleteCookieSession(e, sessionCookieName, "session"); err != nil {
		return s.internalError(e, err)
	}
	if err := s.deleteCookieSession(e, pendingCookieName, "2fa"); err != nil {
		return s.internalError(e, err)
	}

	if user.GetBool("totpEnabled") {
		token, err := s.createSession(e, user.Id, "2fa", pendingTTL)
		if err != nil {
			return s.internalError(e, err)
		}
		s.setCookie(e, pendingCookieName, token, pendingTTL)
		clearCookie(e, sessionCookieName)
		return e.JSON(http.StatusOK, map[string]bool{"twoFactorRedirect": true})
	}

	// Authenticator setup was never finished: open a normal session so the
	// client can enable and verify the second factor next.
	if err := s.startSession(e, user.Id); err != nil {
		return s.internalError(e, err)
	}
	clearCookie(e, pendingCookieName)
	return e.JSON(http.StatusOK, map[string]any{
		"twoFactorRedirect": false,
		"user":              userJSON(user),
	})
}

func (s *server) enableTwoFactor(e *core.RequestEvent) error {
	if err := checkOrigin(e); err != nil {
		return err
	}
	_, user, err := s.currentSession(e)
	if err != nil {
		return s.internalError(e, err)
	}
	if user == nil {
		return fail(e, http.StatusUnauthorized, "authentication required")
	}
	var in struct {
		Password string `json:"password"`
		Issuer   string `json:"issuer"`
	}
	if err := decodeJSON(e, &in); err != nil {
		return fail(e, http.StatusBadRequest, "invalid request body")
	}
	if !verifyPassword(in.Password, user.GetString("passwordHash")) {
		return fail(e, http.StatusUnauthorized, "invalid password")
	}
	if user.GetBool("totpEnabled") {
		return fail(e, http.StatusBadRequest, "two-factor authentication is already enabled")
	}
	secret, err := generateTOTPSecret()
	if err != nil {
		return s.internalError(e, err)
	}
	codes, err := generateBackupCodes()
	if err != nil {
		return s.internalError(e, err)
	}
	hashes := make([]string, len(codes))
	for i, code := range codes {
		hashes[i] = hashBackupCode(code)
	}
	user.Set("totpPendingSecret", secret)
	user.Set("pendingBackupCodes", hashes)
	if err := s.app.Save(user); err != nil {
		return s.internalError(e, err)
	}
	issuer := strings.TrimSpace(in.Issuer)
	if issuer == "" {
		issuer = "HLKO"
	}
	uri := totpURI(issuer, user.GetString("username"), secret)
	// The browser setup page displays a QR code. Generating it here keeps the
	// UI free of another dependency; the launcher ignores the extra field.
	qrPNG, err := qrcode.Encode(uri, qrcode.Low, 256)
	if err != nil {
		return s.internalError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{
		"totpURI":     uri,
		"backupCodes": codes,
		"qrDataURL":   "data:image/png;base64," + base64.StdEncoding.EncodeToString(qrPNG),
	})
}

func (s *server) verifyTOTP(e *core.RequestEvent) error {
	if err := checkOrigin(e); err != nil {
		return err
	}
	var in struct {
		Code        string `json:"code"`
		TrustDevice bool   `json:"trustDevice"`
	}
	if err := decodeJSON(e, &in); err != nil {
		return fail(e, http.StatusBadRequest, "invalid request body")
	}
	now := time.Now()
	limitKey := "verify:" + clientIP(e.Request)
	if s.verifyLimiter.blocked(limitKey, now) {
		return tooManyAttempts(e)
	}

	// 1. Confirming authenticator setup for an already signed-in account.
	_, user, err := s.currentSession(e)
	if err != nil {
		return s.internalError(e, err)
	}
	if user != nil {
		pending := user.GetString("totpPendingSecret")
		if pending == "" || !verifyTOTPCode(pending, in.Code, now) {
			s.verifyLimiter.fail(limitKey, now)
			return fail(e, http.StatusBadRequest, "invalid authentication code")
		}
		enablePendingSetup(user)
		if err := s.app.Save(user); err != nil {
			return s.internalError(e, err)
		}
		s.verifyLimiter.reset(limitKey)
		return e.JSON(http.StatusOK, map[string]bool{"ok": true})
	}

	// 2. Completing a password login that redirected to the second factor.
	pendingSess, pendingUser, err := s.pendingSession(e)
	if err != nil {
		return s.internalError(e, err)
	}
	if pendingSess == nil || pendingUser == nil {
		return fail(e, http.StatusUnauthorized, "authentication required")
	}
	if !pendingUser.GetBool("totpEnabled") ||
		!verifyTOTPCode(pendingUser.GetString("totpSecret"), in.Code, now) {
		s.verifyLimiter.fail(limitKey, now)
		return fail(e, http.StatusBadRequest, "invalid authentication code")
	}
	if err := s.completePendingLogin(e, pendingSess, pendingUser); err != nil {
		return s.internalError(e, err)
	}
	s.verifyLimiter.reset(limitKey)
	return e.JSON(http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) verifyBackupCode(e *core.RequestEvent) error {
	if err := checkOrigin(e); err != nil {
		return err
	}
	var in struct {
		Code        string `json:"code"`
		TrustDevice bool   `json:"trustDevice"`
	}
	if err := decodeJSON(e, &in); err != nil {
		return fail(e, http.StatusBadRequest, "invalid request body")
	}
	now := time.Now()
	limitKey := "verify:" + clientIP(e.Request)
	if s.verifyLimiter.blocked(limitKey, now) {
		return tooManyAttempts(e)
	}
	pendingSess, user, err := s.pendingSession(e)
	if err != nil {
		return s.internalError(e, err)
	}
	if pendingSess == nil || user == nil {
		return fail(e, http.StatusUnauthorized, "authentication required")
	}
	if !user.GetBool("totpEnabled") || !consumeBackupCode(user, "backupCodes", in.Code) {
		s.verifyLimiter.fail(limitKey, now)
		return fail(e, http.StatusBadRequest, "invalid backup code")
	}
	if err := s.app.Save(user); err != nil {
		return s.internalError(e, err)
	}
	if err := s.completePendingLogin(e, pendingSess, user); err != nil {
		return s.internalError(e, err)
	}
	s.verifyLimiter.reset(limitKey)
	return e.JSON(http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) signOut(e *core.RequestEvent) error {
	if err := checkOrigin(e); err != nil {
		return err
	}
	if err := s.deleteCookieSession(e, sessionCookieName, "session"); err != nil {
		return s.internalError(e, err)
	}
	if err := s.deleteCookieSession(e, pendingCookieName, "2fa"); err != nil {
		return s.internalError(e, err)
	}
	clearCookie(e, sessionCookieName)
	clearCookie(e, pendingCookieName)
	return e.JSON(http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) changePassword(e *core.RequestEvent) error {
	if err := checkOrigin(e); err != nil {
		return err
	}
	sess, user, err := s.currentSession(e)
	if err != nil {
		return s.internalError(e, err)
	}
	if user == nil {
		return fail(e, http.StatusUnauthorized, "authentication required")
	}
	var in struct {
		CurrentPassword     string `json:"currentPassword"`
		NewPassword         string `json:"newPassword"`
		RevokeOtherSessions bool   `json:"revokeOtherSessions"`
	}
	if err := decodeJSON(e, &in); err != nil {
		return fail(e, http.StatusBadRequest, "invalid request body")
	}
	if !verifyPassword(in.CurrentPassword, user.GetString("passwordHash")) {
		return fail(e, http.StatusBadRequest, "the current password is incorrect")
	}
	if err := validPassword(in.NewPassword); err != nil {
		return fail(e, http.StatusBadRequest, err.Error())
	}
	hash, err := hashPassword(in.NewPassword)
	if err != nil {
		return s.internalError(e, err)
	}
	user.Set("passwordHash", hash)
	if err := s.app.Save(user); err != nil {
		return s.internalError(e, err)
	}
	if in.RevokeOtherSessions {
		others, err := s.app.FindRecordsByFilter(sessionsCollection,
			"userId = {:u} && id != {:id}",
			"", 0, 0,
			dbx.Params{"u": user.Id, "id": sess.Id},
		)
		if err != nil {
			return s.internalError(e, err)
		}
		for _, rec := range others {
			if err := s.app.Delete(rec); err != nil {
				return s.internalError(e, err)
			}
		}
	}
	return e.JSON(http.StatusOK, map[string]bool{"ok": true})
}
