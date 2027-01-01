package store

import "sync"

// hub fans out "mailbox changed" signals to subscribers (IMAP IDLE
// sessions). Signals carry no data and coalesce: a subscriber that has not
// consumed the previous one simply gets a single pending wake-up, then
// re-reads the mailbox state from the database.
type hub struct {
	mu   sync.Mutex
	subs map[uint]map[chan struct{}]struct{}
}

// Subscribe returns a channel that receives a value whenever the mailbox
// changes, and a function to cancel the subscription.
func (s *Store) Subscribe(mailboxID uint) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	h := &s.hub
	h.mu.Lock()
	if h.subs == nil {
		h.subs = map[uint]map[chan struct{}]struct{}{}
	}
	if h.subs[mailboxID] == nil {
		h.subs[mailboxID] = map[chan struct{}]struct{}{}
	}
	h.subs[mailboxID][ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.subs[mailboxID], ch)
		if len(h.subs[mailboxID]) == 0 {
			delete(h.subs, mailboxID)
		}
		h.mu.Unlock()
	}
}

// notify wakes the subscribers of the given mailboxes. Call it after the
// change has been committed.
func (s *Store) notify(mailboxIDs ...uint) {
	h := &s.hub
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, id := range mailboxIDs {
		for ch := range h.subs[id] {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}
}
