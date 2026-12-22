package app

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/pocketbase/pocketbase/core"
)

// attemptLimiter slows down password and TOTP guessing. It counts failed
// attempts per key (the client IP) in a fixed window and is intentionally
// in-memory: the server is a single process for a single user.
type attemptLimiter struct {
	mu       sync.Mutex
	max      int
	window   time.Duration
	attempts map[string]*attemptWindow
}

type attemptWindow struct {
	count int
	reset time.Time
}

func newAttemptLimiter(max int, window time.Duration) *attemptLimiter {
	return &attemptLimiter{max: max, window: window, attempts: make(map[string]*attemptWindow)}
}

func (l *attemptLimiter) blocked(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.attempts[key]
	if !ok {
		return false
	}
	if !now.Before(w.reset) {
		delete(l.attempts, key)
		return false
	}
	return w.count >= l.max
}

func (l *attemptLimiter) fail(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.attempts[key]
	if !ok || !now.Before(w.reset) {
		w = &attemptWindow{reset: now.Add(l.window)}
		l.attempts[key] = w
	}
	w.count++
}

func (l *attemptLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, key)
}

// clientIP returns the remote address of the request without the port.
// The server is expected to be reached directly (no trusted reverse proxy).
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}

func tooManyAttempts(e *core.RequestEvent) error {
	return fail(e, http.StatusTooManyRequests, "too many failed attempts, try again later")
}
