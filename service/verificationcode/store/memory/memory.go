package memory

import (
	"sync"
	"time"

	"github.com/go-bumbu/userauth/service/verificationcode"
)

type codeEntry struct {
	hash      string
	expiresAt time.Time
	attempts  int
}

// Store is an in-memory CodeStore. Safe for concurrent use. One Store instance
// backs one code channel (e.g. email or SMS).
type Store struct {
	mu    sync.Mutex
	codes map[string]codeEntry
}

func New() *Store {
	return &Store{codes: make(map[string]codeEntry)}
}

// StoreCode saves the hash for userID, replacing any previous code.
func (s *Store) StoreCode(userID, hash string, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.codes[userID] = codeEntry{hash: hash, expiresAt: expiresAt}
	return nil
}

// ConsumeCode atomically checks for a non-expired matching hash and deletes it
// on a match (one-time use). Absent and expired codes report NoCode; a wrong
// hash costs one attempt and reports Mismatch, or NoCode when the guess
// exhausts maxAttempts and destroys the code.
func (s *Store) ConsumeCode(userID, hash string, maxAttempts int) (verificationcode.Outcome, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.codes[userID]
	if !ok {
		return verificationcode.NoCode, nil
	}
	if time.Now().After(entry.expiresAt) {
		delete(s.codes, userID)
		return verificationcode.NoCode, nil
	}
	if entry.hash != hash {
		entry.attempts++
		if entry.attempts >= maxAttempts {
			delete(s.codes, userID)
			return verificationcode.NoCode, nil
		}
		s.codes[userID] = entry
		return verificationcode.Mismatch, nil
	}
	delete(s.codes, userID)
	return verificationcode.Consumed, nil
}

// PurgeUser deletes the user's outstanding codes held by this Store instance.
// One instance backs one channel (see Store's doc comment), so each channel's
// instance must be registered separately in Opts.OnDelete — unlike the GORM
// store, where one registration covers every channel because all channels share
// one table. It satisfies userdb.UserPurger.
func (s *Store) PurgeUser(userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.codes, userID)
	return nil
}
