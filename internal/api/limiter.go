package api

import (
	"sync"
	"time"
)

// limiter locks a key out for a while after too many failures.
type limiter struct {
	mu   sync.Mutex
	max  int
	lock time.Duration
	m    map[string]*entry
}

type entry struct {
	fails int
	first time.Time
	until time.Time
}

func newLimiter(max int, lock time.Duration) *limiter {
	return &limiter{max: max, lock: lock, m: map[string]*entry{}}
}

// locked reports whether key is locked out and for how much longer.
func (l *limiter) locked(key string) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.m[key]
	if e == nil {
		return 0, false
	}
	if d := time.Until(e.until); d > 0 {
		return d, true
	}
	return 0, false
}

// fail records a failed attempt. Failures older than the lock window are forgotten.
func (l *limiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) > 10000 { // bound memory under a flood of distinct addresses
		for k, e := range l.m {
			if time.Since(e.first) > l.lock && time.Now().After(e.until) {
				delete(l.m, k)
			}
		}
	}
	e := l.m[key]
	if e == nil || time.Since(e.first) > l.lock {
		e = &entry{first: time.Now()}
		l.m[key] = e
	}
	e.fails++
	if e.fails >= l.max {
		e.until = time.Now().Add(l.lock)
	}
}

// reset forgets key (after a successful login).
func (l *limiter) reset(key string) {
	l.mu.Lock()
	delete(l.m, key)
	l.mu.Unlock()
}
