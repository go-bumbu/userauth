// Package memory is an in-memory secondfactor.Store, for tests and
// single-process deployments that do not need the preference to survive a
// restart.
package memory

import (
	"sync"

	"github.com/go-bumbu/userauth/service/secondfactor"
)

type flagKey struct {
	userID string
	factor secondfactor.Kind
}

// Store keeps one flag per user and factor in a map. Safe for concurrent use.
type Store struct {
	mu    sync.RWMutex
	flags map[flagKey]bool
}

var _ secondfactor.Store = (*Store)(nil)

func New() *Store {
	return &Store{flags: make(map[flagKey]bool)}
}

// Enabled reports whether the user turned the factor on; an unset flag is off.
func (s *Store) Enabled(userID string, factor secondfactor.Kind) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.flags[flagKey{userID, factor}], nil
}

// SetEnabled turns the factor on or off for the user.
func (s *Store) SetEnabled(userID string, factor secondfactor.Kind, enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flags[flagKey{userID, factor}] = enabled
	return nil
}

// PurgeUser deletes every second-factor flag the user has. It satisfies
// userdb.UserPurger so this store can join a user-delete cascade.
func (s *Store) PurgeUser(userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.flags {
		if k.userID == userID {
			delete(s.flags, k)
		}
	}
	return nil
}
