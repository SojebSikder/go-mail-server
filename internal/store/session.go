package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"gorm.io/gorm"
)

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// CreateSession starts a web session and returns the bearer token.
func (s *Store) CreateSession(userID uint, ttl time.Duration) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(b)
	err := s.DB.Create(&WebSession{TokenHash: hashToken(token), UserID: userID, ExpiresAt: time.Now().Add(ttl)}).Error
	return token, err
}

// SessionUser resolves a session token to its user.
func (s *Store) SessionUser(token string) (*User, error) {
	if token == "" {
		return nil, ErrNotFound
	}
	var sess WebSession
	err := s.DB.Where("token_hash = ? AND expires_at > ?", hashToken(token), time.Now()).First(&sess).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return s.GetUserByID(sess.UserID)
}

// DeleteSession ends a web session.
func (s *Store) DeleteSession(token string) error {
	return s.DB.Where("token_hash = ?", hashToken(token)).Delete(&WebSession{}).Error
}

// PurgeExpiredSessions removes stale sessions.
func (s *Store) PurgeExpiredSessions() error {
	return s.DB.Where("expires_at <= ?", time.Now()).Delete(&WebSession{}).Error
}
