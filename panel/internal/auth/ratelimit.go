package auth

import (
	"sync"
	"time"
)

const (
	loginWindow       = 3 * time.Minute
	loginMaxFailures  = 5
	passkeyOptMax     = 20
	passkeyFinishMax  = 5
)

// RateLimiter implements sliding-window brute-force protection in memory:
//   - (IP, username) login failures: 5 failures within 3 minutes => locked
//   - Passkey options: 20 requests within 3 minutes per IP
//   - Passkey finish: 5 requests within 3 minutes per IP
type RateLimiter struct {
	mu          sync.Mutex
	nowFn       func() time.Time
	loginFails  map[string][]time.Time
	passkeyOpts map[string][]time.Time
	passkeyFin  map[string][]time.Time
}

// NewRateLimiter constructs a RateLimiter using time.Now().UTC().
func NewRateLimiter() *RateLimiter {
	return &RateLimiter{
		nowFn:       func() time.Time { return time.Now().UTC() },
		loginFails:  make(map[string][]time.Time),
		passkeyOpts: make(map[string][]time.Time),
		passkeyFin:  make(map[string][]time.Time),
	}
}

func loginKey(ip, username string) string {
	return ip + "\x00" + username
}

// CheckLoginAllowed returns whether (ip, username) is currently allowed to attempt login
// and the retry-after duration if locked.
func (rl *RateLimiter) CheckLoginAllowed(ip, username string) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.nowFn()
	key := loginKey(ip, username)
	events := pruneWindow(rl.loginFails[key], now, loginWindow)
	if len(events) == 0 {
		delete(rl.loginFails, key)
		return true, 0
	}
	rl.loginFails[key] = events
	if len(events) >= loginMaxFailures {
		retryAfter := loginWindow - now.Sub(events[0])
		if retryAfter < time.Second {
			retryAfter = time.Second
		}
		return false, retryAfter
	}
	return true, 0
}

// RecordLoginFailure records a failed authentication attempt for (ip, username).
// Returns true if this failure just reached or exceeded the lockout threshold.
func (rl *RateLimiter) RecordLoginFailure(ip, username string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.nowFn()
	key := loginKey(ip, username)
	events := pruneWindow(rl.loginFails[key], now, loginWindow)
	events = append(events, now)
	rl.loginFails[key] = events
	return len(events) >= loginMaxFailures
}

// ResetLoginFailures clears failure history for (ip, username) after successful login.
func (rl *RateLimiter) ResetLoginFailures(ip, username string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.loginFails, loginKey(ip, username))
}

// AllowPasskeyOptions enforces 20 requests / 3 minutes per IP.
func (rl *RateLimiter) AllowPasskeyOptions(ip string) (bool, time.Duration) {
	return rl.allowBucket(rl.passkeyOpts, ip, passkeyOptMax)
}

// AllowPasskeyFinish enforces 5 requests / 3 minutes per IP.
func (rl *RateLimiter) AllowPasskeyFinish(ip string) (bool, time.Duration) {
	return rl.allowBucket(rl.passkeyFin, ip, passkeyFinishMax)
}

func (rl *RateLimiter) allowBucket(bucket map[string][]time.Time, ip string, max int) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.nowFn()
	events := pruneWindow(bucket[ip], now, loginWindow)
	if len(events) >= max {
		bucket[ip] = events
		retryAfter := loginWindow - now.Sub(events[0])
		if retryAfter < time.Second {
			retryAfter = time.Second
		}
		return false, retryAfter
	}
	events = append(events, now)
	bucket[ip] = events
	return true, 0
}

func pruneWindow(events []time.Time, now time.Time, window time.Duration) []time.Time {
	cutoff := now.Add(-window)
	idx := 0
	for idx < len(events) && !events[idx].After(cutoff) {
		idx++
	}
	if idx == 0 {
		return events
	}
	if idx >= len(events) {
		return nil
	}
	return append([]time.Time(nil), events[idx:]...)
}
