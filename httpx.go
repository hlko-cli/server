package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const maxBody = 256 << 10

type apiError struct {
	Status        int
	Code, Message string
}

func (e *apiError) Error() string { return e.Code }
func errf(status int, code, msg string) *apiError {
	return &apiError{status, code, msg}
}

var (
	errInvalidOTP   = errf(400, "invalid_otp", "The code is invalid or has expired.")
	errUnauthorized = errf(401, "unauthorized", "Authentication required, or the session has expired.")
	errRateLimited  = errf(429, "rate_limited", "Too many requests. Please try again later.")
	errNotFound     = errf(404, "not_found", "Resource not found.")
)

type App struct {
	cfg     *Config
	db      *sql.DB
	log     *slog.Logger
	mailer  Mailer
	rl      *limiter
	hashSem chan struct{}
	dummy   string
}

type Session struct{ ID, UserID, Email string }

type handler func(http.ResponseWriter, *http.Request) error
type authedHandler func(http.ResponseWriter, *http.Request, *Session) error

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func respond(w http.ResponseWriter, status int, data any) {
	writeJSON(w, status, map[string]any{"data": data})
}

func (a *App) wrap(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		err := h(w, r)
		if err == nil {
			return
		}
		var ae *apiError
		if errors.As(err, &ae) {
			writeJSON(w, ae.Status, map[string]any{"error": map[string]string{"code": ae.Code, "message": ae.Message}})
			return
		}
		a.log.Error("internal error", "path", r.URL.Path, "err", err.Error())
		writeJSON(w, 500, map[string]any{"error": map[string]string{"code": "internal", "message": "Internal server error."}})
	}
}

func (a *App) authed(h authedHandler) http.HandlerFunc {
	return a.wrap(func(w http.ResponseWriter, r *http.Request) error {
		s, err := a.authenticate(r)
		if err != nil {
			return err
		}
		return h(w, r, s)
	})
}

func decode(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return errf(413, "payload_too_large", "Request body is too large.")
		}
		return errf(400, "invalid_json", "Request body must be valid JSON.")
	}
	if dec.More() {
		return errf(400, "invalid_json", "Request body must contain a single JSON object.")
	}
	return nil
}

func (a *App) isHTTPS(r *http.Request) bool {
	return r.TLS != nil || (a.cfg.TrustProxy && r.Header.Get("X-Forwarded-Proto") == "https")
}

func (a *App) clientIP(r *http.Request) string {
	if a.cfg.TrustProxy {
		if xf := r.Header.Get("X-Forwarded-For"); xf != "" {
			parts := strings.Split(xf, ",")
			return strings.TrimSpace(parts[len(parts)-1]) // entry appended by our own proxy
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (s *statusWriter) WriteHeader(c int) {
	s.status, s.wrote = c, true
	s.ResponseWriter.WriteHeader(c)
}
func (s *statusWriter) Write(b []byte) (int, error) {
	s.wrote = true
	return s.ResponseWriter.Write(b)
}

// middleware: panic recovery, request log (method/path/status only - never bodies,
// headers or query strings), HTTPS enforcement, security headers, global rate limit.
func (a *App) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rid := randToken(6)
		ip := a.clientIP(r)
		sw := &statusWriter{ResponseWriter: w, status: 200}
		sw.Header().Set("X-Request-Id", rid)
		sw.Header().Set("X-Content-Type-Options", "nosniff")
		defer func() {
			if rec := recover(); rec != nil {
				a.log.Error("panic", "rid", rid, "panic", fmt.Sprint(rec))
				if !sw.wrote {
					writeJSON(sw, 500, map[string]any{"error": map[string]string{"code": "internal", "message": "Internal server error."}})
				}
			}
			a.log.Info("request", "rid", rid, "method", r.Method, "path", r.URL.Path, "status", sw.status, "ms", time.Since(start).Milliseconds(), "ip", ip)
		}()
		if r.URL.Path != "/healthz" {
			if a.cfg.RequireHTTPS && !a.isHTTPS(r) {
				writeJSON(sw, 400, map[string]any{"error": map[string]string{"code": "https_required", "message": "This server only accepts HTTPS connections."}})
				return
			}
			if !a.rl.allow("global:"+ip, 300, time.Minute) {
				writeJSON(sw, 429, map[string]any{"error": map[string]string{"code": errRateLimited.Code, "message": errRateLimited.Message}})
				return
			}
		}
		if a.isHTTPS(r) {
			sw.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(sw, r)
	})
}

// ---- in-memory sliding-window rate limiter (per process; resets on restart) ----

type limiter struct {
	mu   sync.Mutex
	hits map[string][]int64
}

func newLimiter() *limiter { return &limiter{hits: map[string][]int64{}} }

func (l *limiter) allow(key string, max int, window time.Duration) bool {
	now := time.Now().UnixNano()
	cut := now - int64(window)
	l.mu.Lock()
	defer l.mu.Unlock()
	h := l.hits[key]
	i := 0
	for i < len(h) && h[i] < cut {
		i++
	}
	h = h[i:]
	if len(h) >= max {
		l.hits[key] = h
		return false
	}
	l.hits[key] = append(h, now)
	return true
}

func (l *limiter) prune(maxAge time.Duration) {
	cut := time.Now().Add(-maxAge).UnixNano()
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, h := range l.hits {
		if len(h) == 0 || h[len(h)-1] < cut {
			delete(l.hits, k)
		}
	}
}

func (a *App) limit(key string, max int, window time.Duration) error {
	if !a.rl.allow(key, max, window) {
		return errRateLimited
	}
	return nil
}

func now() int64 { return time.Now().Unix() }
