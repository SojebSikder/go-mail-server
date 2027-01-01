// Package ratelimit provides brute-force protection and connection limits.
package ratelimit

import (
	"net"
	"sync"
	"time"
)

// FailureLimiter blocks a key (typically an IP or IP+user) after too many
// failures inside a sliding window.
type FailureLimiter struct {
	max    int
	window time.Duration

	mu       sync.Mutex
	failures map[string][]time.Time
	lastGC   time.Time
}

// NewFailureLimiter allows at most max failures per key per window.
func NewFailureLimiter(max int, window time.Duration) *FailureLimiter {
	return &FailureLimiter{max: max, window: window, failures: map[string][]time.Time{}}
}

// Blocked reports whether key has exhausted its failure budget.
func (l *FailureLimiter) Blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.prune(key, time.Now())) >= l.max
}

// Count returns the number of events recorded for key inside the window.
func (l *FailureLimiter) Count(key string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.prune(key, time.Now()))
}

// Fail records a failure for key.
func (l *FailureLimiter) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.failures[key] = append(l.prune(key, now), now)
	if now.Sub(l.lastGC) > l.window {
		l.lastGC = now
		for k := range l.failures {
			if len(l.prune(k, now)) == 0 {
				delete(l.failures, k)
			}
		}
	}
}

// Reset clears failures for key (e.g. after a successful login).
func (l *FailureLimiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, key)
}

func (l *FailureLimiter) prune(key string, now time.Time) []time.Time {
	ts := l.failures[key]
	i := 0
	for i < len(ts) && now.Sub(ts[i]) > l.window {
		i++
	}
	ts = ts[i:]
	l.failures[key] = ts
	return ts
}

// IP extracts the host part of a net.Addr or "host:port" string.
func IP(addr any) string {
	var s string
	switch a := addr.(type) {
	case net.Addr:
		if a == nil {
			return ""
		}
		s = a.String()
	case string:
		s = a
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	return s
}

// LimitListener caps concurrent connections, in total and per remote IP.
type LimitListener struct {
	net.Listener
	total chan struct{}
	perIP int

	mu    sync.Mutex
	count map[string]int
}

// NewLimitListener wraps l with total and per-IP connection caps.
func NewLimitListener(l net.Listener, total, perIP int) *LimitListener {
	return &LimitListener{Listener: l, total: make(chan struct{}, total), perIP: perIP, count: map[string]int{}}
}

// Accept waits for a free slot and rejects IPs over their limit by closing
// the connection immediately.
func (l *LimitListener) Accept() (net.Conn, error) {
	for {
		l.total <- struct{}{}
		c, err := l.Listener.Accept()
		if err != nil {
			<-l.total
			return nil, err
		}
		ip := IP(c.RemoteAddr())
		l.mu.Lock()
		if l.count[ip] >= l.perIP {
			l.mu.Unlock()
			c.Close()
			<-l.total
			continue
		}
		l.count[ip]++
		l.mu.Unlock()
		return &limitConn{Conn: c, release: func() {
			l.mu.Lock()
			if l.count[ip]--; l.count[ip] <= 0 {
				delete(l.count, ip)
			}
			l.mu.Unlock()
			<-l.total
		}}, nil
	}
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
