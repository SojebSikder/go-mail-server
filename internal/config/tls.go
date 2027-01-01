package config

import (
	"crypto/tls"
	"os"
	"sync"
	"time"
)

// certLoader serves a certificate from disk and reloads it when the files'
// modification time changes (checked at most once a minute).
type certLoader struct {
	certFile, keyFile string

	mu        sync.Mutex
	cert      *tls.Certificate
	modTime   time.Time
	checkedAt time.Time
}

func (l *certLoader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.cert != nil && time.Since(l.checkedAt) < time.Minute {
		return l.cert, nil
	}
	l.checkedAt = time.Now()

	mod := latestModTime(l.certFile, l.keyFile)
	if l.cert != nil && !mod.After(l.modTime) {
		return l.cert, nil
	}

	cert, err := tls.LoadX509KeyPair(l.certFile, l.keyFile)
	if err != nil {
		if l.cert != nil {
			return l.cert, nil // keep serving the old cert on a bad reload
		}
		return nil, err
	}
	l.cert, l.modTime = &cert, mod
	return l.cert, nil
}

func latestModTime(paths ...string) time.Time {
	var t time.Time
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil && fi.ModTime().After(t) {
			t = fi.ModTime()
		}
	}
	return t
}
