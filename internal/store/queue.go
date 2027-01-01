package store

import "time"

// Enqueue schedules a remote delivery attempt as soon as possible.
func (s *Store) Enqueue(sender, recipient string, raw []byte) error {
	return s.DB.Create(&QueuedMessage{
		Sender: sender, Recipient: recipient, Raw: raw, NextAttemptAt: time.Now(),
	}).Error
}

// DueQueued returns up to limit queue entries whose next attempt is due.
func (s *Store) DueQueued(now time.Time, limit int) ([]QueuedMessage, error) {
	var q []QueuedMessage
	err := s.DB.Select("id", "sender", "recipient", "attempts", "next_attempt_at", "last_error", "created_at").
		Where("next_attempt_at <= ?", now).Order("next_attempt_at").Limit(limit).Find(&q).Error
	return q, err
}

// GetQueuedRaw loads the message body of a queue entry.
func (s *Store) GetQueuedRaw(id uint) ([]byte, error) {
	var q QueuedMessage
	if err := s.DB.Select("raw").First(&q, id).Error; err != nil {
		return nil, err
	}
	return q.Raw, nil
}

// RescheduleQueued records a failed attempt.
func (s *Store) RescheduleQueued(id uint, attempts int, next time.Time, lastErr string) error {
	return s.DB.Model(&QueuedMessage{}).Where("id = ?", id).Updates(map[string]any{
		"attempts": attempts, "next_attempt_at": next, "last_error": lastErr,
	}).Error
}

// ClaimQueued pushes next_attempt_at forward so a crashed worker's entries
// are retried later instead of being picked twice in the same tick.
func (s *Store) ClaimQueued(id uint, until time.Time) error {
	return s.DB.Model(&QueuedMessage{}).Where("id = ?", id).Update("next_attempt_at", until).Error
}

// DeleteQueued removes a delivered or bounced entry.
func (s *Store) DeleteQueued(id uint) error {
	return s.DB.Delete(&QueuedMessage{}, id).Error
}

// ListQueued returns the whole queue (for the admin CLI).
func (s *Store) ListQueued() ([]QueuedMessage, error) {
	var q []QueuedMessage
	err := s.DB.Select("id", "sender", "recipient", "attempts", "next_attempt_at", "last_error", "created_at").
		Order("created_at").Find(&q).Error
	return q, err
}
