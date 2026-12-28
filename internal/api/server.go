// Package api is the REST API the HLKO client talks to. It speaks plain HTTP on
// localhost; a tunnel (cloudflared) in front of it provides the domain and HTTPS. The paths and
// bodies follow what the client sends: Better Auth style sign-in with a
// username, a TOTP second step, and the app's own /api/vault and /api/servers.
//
// Accounts are never created or removed over the network: there is no
// registration; the one account is managed locally with `hlko-server --login`.
package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/saumyadip/hlko-server/internal/auth"
	"github.com/saumyadip/hlko-server/internal/config"
	"github.com/saumyadip/hlko-server/internal/store"
)

const (
	sessionCookie = "hlko_session"
	pendingCookie = "hlko_2fa"
	pendingTTL    = 5 * time.Minute
	maxBody       = 256 << 10
	maxServers    = 500
	minPassword   = 10
)

const closedMsg = "This server has one account, managed on the server itself. Run `sudo hlko-server --login` there."

var idPattern = regexp.MustCompile(`^[a-f0-9]{16}$`)

// Server serves the API.
type Server struct {
	st  *store.Store
	cfg config.Config
	log *slog.Logger
	lim *limiter

	mu           sync.Mutex
	pendingFails map[string]int
}

// New creates the API server.
func New(st *store.Store, cfg config.Config, log *slog.Logger) *Server {
	return &Server{st: st, cfg: cfg, log: log, lim: newLimiter(5, 15*time.Minute), pendingFails: map[string]int{}}
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]any{"ok": true, "service": "hlko-server"}) })

	mux.HandleFunc("POST /api/auth/is-username-available", s.usernameAvailable)
	mux.HandleFunc("POST /api/auth/sign-up/email", s.closed)
	mux.HandleFunc("POST /api/auth/two-factor/enable", s.closed)
	mux.HandleFunc("POST /api/auth/sign-in/username", s.signIn)
	mux.HandleFunc("POST /api/auth/two-factor/verify-totp", s.verifyTOTP)
	mux.HandleFunc("POST /api/auth/two-factor/verify-backup-code", s.verifyBackup)
	mux.HandleFunc("POST /api/auth/sign-out", s.signOut)
	mux.HandleFunc("POST /api/auth/change-password", s.session(s.changePassword))

	mux.HandleFunc("GET /api/vault", s.session(s.getVault))
	mux.HandleFunc("PUT /api/vault", s.session(s.putVault))
	mux.HandleFunc("GET /api/servers", s.session(s.listServers))
	mux.HandleFunc("PUT /api/servers/{id}", s.session(s.putServer))
	mux.HandleFunc("DELETE /api/servers/{id}", s.session(s.deleteServer))
	return s.wrap(mux)
}

// ---- middleware ----

type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(code int) { r.status = code; r.ResponseWriter.WriteHeader(code) }

func (s *Server) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &recorder{ResponseWriter: w, status: 200}
		defer func() {
			if v := recover(); v != nil {
				s.log.Error("panic in handler", "panic", fmt.Sprint(v), "path", r.URL.Path)
				writeErr(rec, http.StatusInternalServerError, "internal error")
			}
			s.log.Info("request", "method", r.Method, "path", r.URL.Path, "status", rec.status,
				"ip", clientIP(r), "ms", time.Since(start).Milliseconds())
		}()
		h := rec.Header()
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'")
		// CSRF: a browser always sends Origin on cross-site writes. It must be https and
		// this host (the public name, which the tunnel passes as Host or X-Forwarded-Host).
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if o := r.Header.Get("Origin"); o != "" {
				u, err := url.Parse(o)
				if err != nil || u.Scheme != "https" || (u.Host != r.Host && u.Host != r.Header.Get("X-Forwarded-Host")) {
					writeErr(rec, http.StatusForbidden, "cross-origin request refused")
					return
				}
			}
		}
		next.ServeHTTP(rec, r)
	})
}

// session requires a fully signed-in session cookie.
func (s *Server) session(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil || c.Value == "" {
			writeErr(w, http.StatusUnauthorized, "not signed in")
			return
		}
		ok, err := s.st.SessionValid(r.Context(), hashToken(c.Value), store.KindSession)
		if err != nil {
			s.internal(w, err)
			return
		}
		if !ok {
			writeErr(w, http.StatusUnauthorized, "not signed in")
			return
		}
		h(w, r)
	}
}

// ---- auth handlers ----

func (s *Server) closed(w http.ResponseWriter, r *http.Request) { writeErr(w, http.StatusForbidden, closedMsg) }

// usernameAvailable always answers "taken": registration is closed, and a
// fixed answer does not reveal the account's name.
func (s *Server) usernameAvailable(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"available": false})
}

func (s *Server) signIn(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.refuseIfLocked(w, ip) {
		return
	}
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decode(w, r, &in) {
		return
	}
	acct, err := s.st.Account(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	ok := false
	if acct != nil {
		pwOK := auth.VerifyPassword(in.Password, acct.PasswordHash) // always run, so timing does not reveal the username
		userOK := subtle.ConstantTimeCompare([]byte(strings.ToLower(in.Username)), []byte(strings.ToLower(acct.Username))) == 1
		ok = pwOK && userOK
	} else {
		auth.VerifyDummy(in.Password)
	}
	if !ok {
		s.lim.fail(ip)
		time.Sleep(300 * time.Millisecond)
		s.log.Warn("failed sign-in", "ip", ip)
		writeErr(w, http.StatusUnauthorized, "Invalid username or password")
		return
	}
	token, err := s.newSession(r.Context(), store.KindPending, pendingTTL)
	if err != nil {
		s.internal(w, err)
		return
	}
	setCookie(w, pendingCookie, token, "/api/auth", int(pendingTTL.Seconds()))
	writeJSON(w, http.StatusOK, map[string]bool{"twoFactorRedirect": true})
}

func (s *Server) verifyTOTP(w http.ResponseWriter, r *http.Request) {
	s.secondFactor(w, r, func(ctx context.Context, acct *store.Account, code string) (bool, error) {
		step, ok := auth.VerifyTOTP(acct.TOTPSecret, code, time.Now())
		if !ok {
			return false, nil
		}
		return s.st.ConsumeTOTPStep(ctx, step) // each code works once
	})
}

func (s *Server) verifyBackup(w http.ResponseWriter, r *http.Request) {
	s.secondFactor(w, r, func(ctx context.Context, _ *store.Account, code string) (bool, error) {
		return s.st.UseBackupCode(ctx, auth.HashBackupCode(code))
	})
}

// secondFactor is shared by the TOTP and backup-code endpoints.
func (s *Server) secondFactor(w http.ResponseWriter, r *http.Request, check func(context.Context, *store.Account, string) (bool, error)) {
	ip := clientIP(r)
	if s.refuseIfLocked(w, ip) {
		return
	}
	pc, err := r.Cookie(pendingCookie)
	if err != nil || pc.Value == "" {
		writeErr(w, http.StatusUnauthorized, "Sign in with your password first")
		return
	}
	pendingHash := hashToken(pc.Value)
	valid, err := s.st.SessionValid(r.Context(), pendingHash, store.KindPending)
	if err != nil {
		s.internal(w, err)
		return
	}
	if !valid {
		writeErr(w, http.StatusUnauthorized, "Sign in with your password first")
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if !decode(w, r, &in) {
		return
	}
	acct, err := s.st.Account(r.Context())
	if err != nil || acct == nil {
		s.internal(w, errors.New("no account"))
		return
	}
	ok, err := check(r.Context(), acct, in.Code)
	if err != nil {
		s.internal(w, err)
		return
	}
	if !ok {
		s.lim.fail(ip)
		s.mu.Lock()
		s.pendingFails[pendingHash]++
		tooMany := s.pendingFails[pendingHash] >= 5
		if tooMany {
			delete(s.pendingFails, pendingHash)
		}
		s.mu.Unlock()
		if tooMany { // five wrong codes end this sign-in attempt
			_ = s.st.DeleteSession(r.Context(), pendingHash)
		}
		time.Sleep(300 * time.Millisecond)
		s.log.Warn("failed second factor", "ip", ip)
		writeErr(w, http.StatusUnauthorized, "Invalid code")
		return
	}

	_ = s.st.DeleteSession(r.Context(), pendingHash)
	s.mu.Lock()
	delete(s.pendingFails, pendingHash)
	s.mu.Unlock()
	token, err := s.newSession(r.Context(), store.KindSession, s.cfg.SessionTTL)
	if err != nil {
		s.internal(w, err)
		return
	}
	s.lim.reset(ip)
	setCookie(w, pendingCookie, "", "/api/auth", -1)
	setCookie(w, sessionCookie, token, "/", int(s.cfg.SessionTTL.Seconds()))
	s.log.Info("signed in", "ip", ip)
	writeJSON(w, http.StatusOK, map[string]any{"user": map[string]string{"username": acct.Username}})
}

func (s *Server) signOut(w http.ResponseWriter, r *http.Request) {
	for _, name := range []string{sessionCookie, pendingCookie} {
		if c, err := r.Cookie(name); err == nil && c.Value != "" {
			_ = s.st.DeleteSession(r.Context(), hashToken(c.Value))
		}
	}
	setCookie(w, sessionCookie, "", "/", -1)
	setCookie(w, pendingCookie, "", "/api/auth", -1)
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.refuseIfLocked(w, ip) {
		return
	}
	var in struct {
		Current string `json:"currentPassword"`
		New     string `json:"newPassword"`
	}
	if !decode(w, r, &in) {
		return
	}
	if len(in.New) < minPassword || len(in.New) > 256 {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("The new password must be %d to 256 characters", minPassword))
		return
	}
	acct, err := s.st.Account(r.Context())
	if err != nil || acct == nil {
		s.internal(w, errors.New("no account"))
		return
	}
	if !auth.VerifyPassword(in.Current, acct.PasswordHash) {
		s.lim.fail(ip)
		writeErr(w, http.StatusBadRequest, "The current password is wrong")
		return
	}
	hash, err := auth.HashPassword(in.New)
	if err != nil {
		s.internal(w, err)
		return
	}
	if err := s.st.UpdatePassword(r.Context(), hash); err != nil {
		s.internal(w, err)
		return
	}
	s.log.Info("password changed over the API")
	writeJSON(w, http.StatusOK, map[string]bool{"status": true})
}

// ---- vault and saved servers ----

func (s *Server) getVault(w http.ResponseWriter, r *http.Request) {
	raw, ok, err := s.st.Vault(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "no vault yet")
		return
	}
	writeJSON(w, http.StatusOK, map[string]json.RawMessage{"wrapped": json.RawMessage(raw)})
}

func (s *Server) putVault(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Wrapped json.RawMessage `json:"wrapped"`
	}
	if !decode(w, r, &in) {
		return
	}
	var v struct {
		Version    int    `json:"v"`
		KDF        string `json:"kdf"`
		Salt       []byte `json:"salt"`
		Nonce      []byte `json:"nonce"`
		Ciphertext []byte `json:"ciphertext"`
	}
	if len(in.Wrapped) == 0 || len(in.Wrapped) > 8<<10 || json.Unmarshal(in.Wrapped, &v) != nil ||
		v.Version != 1 || v.KDF != "argon2id" || len(v.Salt) < 16 || len(v.Nonce) == 0 || len(v.Ciphertext) == 0 {
		writeErr(w, http.StatusBadRequest, "invalid vault")
		return
	}
	if err := s.st.PutVault(r.Context(), string(in.Wrapped)); err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) listServers(w http.ResponseWriter, r *http.Request) {
	list, err := s.st.Servers(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"servers": list})
}

func (s *Server) putServer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var rec store.Record
	if !decode(w, r, &rec) {
		return
	}
	if !idPattern.MatchString(id) || rec.ID != id {
		writeErr(w, http.StatusBadRequest, "invalid server id")
		return
	}
	if msg := validateRecord(rec); msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	exists, err := s.st.ServerExists(r.Context(), id)
	if err != nil {
		s.internal(w, err)
		return
	}
	if !exists {
		if n, err := s.st.CountServers(r.Context()); err != nil {
			s.internal(w, err)
			return
		} else if n >= maxServers {
			writeErr(w, http.StatusConflict, "too many saved servers")
			return
		}
	}
	if err := s.st.SaveServer(r.Context(), rec); err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) deleteServer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !idPattern.MatchString(id) {
		writeErr(w, http.StatusBadRequest, "invalid server id")
		return
	}
	if _, err := s.st.DeleteServer(r.Context(), id); err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func validateRecord(r store.Record) string {
	switch {
	case l(r.Name) < 1 || l(r.Name) > 100:
		return "invalid name"
	case l(r.Host) < 1 || l(r.Host) > 255 || strings.ContainsAny(r.Host, " /@"):
		return "invalid host"
	case r.Port < 1 || r.Port > 65535:
		return "invalid port"
	case l(r.Username) < 1 || l(r.Username) > 100:
		return "invalid username"
	case r.Auth != "password" && r.Auth != "key":
		return "invalid auth method"
	case r.Fingerprint != "" && (!strings.HasPrefix(r.Fingerprint, "SHA256:") || l(r.Fingerprint) > 100):
		return "invalid fingerprint"
	case len(r.SecretEnc) < 1 || len(r.SecretEnc) > 64<<10:
		return "invalid credential size"
	}
	return ""
}

func l(s string) int { return len([]rune(s)) }

// ---- helpers ----

func (s *Server) refuseIfLocked(w http.ResponseWriter, ip string) bool {
	if d, locked := s.lim.locked(ip); locked {
		w.Header().Set("Retry-After", fmt.Sprint(int(d.Seconds())+1))
		writeErr(w, http.StatusTooManyRequests, fmt.Sprintf("Too many failed attempts. Try again in %d minutes.", int(d.Minutes())+1))
		return true
	}
	return false
}

func (s *Server) internal(w http.ResponseWriter, err error) {
	s.log.Error("internal error", "err", err)
	writeErr(w, http.StatusInternalServerError, "internal error")
}

func (s *Server) newSession(ctx context.Context, kind string, ttl time.Duration) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(b)
	return token, s.st.CreateSession(ctx, hashToken(token), kind, ttl)
}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

func setCookie(w http.ResponseWriter, name, value, path string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: path, MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
}

// clientIP is the caller's address for rate limiting. Every request arrives
// from the local tunnel process, so behind it the real address is in
// CF-Connecting-IP; that header is only believed when the connection itself
// comes from the loopback interface.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if cf := net.ParseIP(strings.TrimSpace(r.Header.Get("CF-Connecting-IP"))); cf != nil {
			return cf.String()
		}
	}
	return host
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"message": msg})
}
