// Package memory provides an in-memory emailchange.Store, for tests and for
// single-process deployments that can afford to lose a pending change on restart.
package memory

import (
	"sync"
	"time"

	"github.com/go-bumbu/userauth/flow/emailchange"
)

// Store is an in-memory emailchange.Store, safe for concurrent use.
type Store struct {
	mu      sync.Mutex
	pending map[string]emailchange.Pending
}

var _ emailchange.Store = (*Store)(nil)

// New returns an empty store.
func New() *Store {
	return &Store{pending: make(map[string]emailchange.Pending)}
}

// Set implements emailchange.Store.
func (s *Store) Set(p emailchange.Pending) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending[p.UserID] = p
	return nil
}

// Get implements emailchange.Store.
func (s *Store) Get(userID string) (emailchange.Pending, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.live(userID)
	if !ok {
		return emailchange.Pending{}, emailchange.ErrNoPendingChange
	}
	return p, nil
}

// Consume implements emailchange.Store.
func (s *Store) Consume(userID, codeHash string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.live(userID)
	if !ok {
		return "", emailchange.ErrNoPendingChange
	}
	if p.CodeHash != codeHash {
		// the request survives a wrong code: a typo must not cancel it
		return "", emailchange.ErrInvalidCode
	}
	delete(s.pending, userID)
	return p.NewEmail, nil
}

// PurgeUser removes the user's pending change, so a user delete can cascade here.
// It satisfies user.Purger.
func (s *Store) PurgeUser(userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pending, userID)
	return nil
}

// live returns the pending change if there is one and it has not expired,
// dropping it if it has. The caller holds the lock.
func (s *Store) live(userID string) (emailchange.Pending, bool) {
	p, ok := s.pending[userID]
	if !ok {
		return emailchange.Pending{}, false
	}
	if time.Now().UTC().After(p.ExpiresAt) {
		delete(s.pending, userID)
		return emailchange.Pending{}, false
	}
	return p, true
}
