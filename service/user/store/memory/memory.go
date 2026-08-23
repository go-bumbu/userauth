// Package memory provides an in-memory user.Store. It exists so that a consumer
// can test against the library without a database: before it, every test that
// touched a user lifecycle needed SQLite.
//
// State is per-instance and lost when the process exits.
package memory

import (
	"sort"
	"sync"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/service/user"
)

// Store is an in-memory user.Store, safe for concurrent use.
type Store struct {
	mu sync.RWMutex
	// users is keyed by canonical ID; the login ID index is derived on lookup
	// rather than stored, because the number of users a test holds is small and a
	// second map is one more thing to keep consistent.
	users map[string]user.Record
}

var _ user.Store = (*Store)(nil)

// New returns an empty store.
func New() *Store {
	return &Store{users: make(map[string]user.Record)}
}

// Insert implements user.Store.
func (s *Store) Insert(rec user.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, taken := s.findByLogin(rec.LoginID); taken {
		return user.ErrLoginIDTaken
	}
	s.users[rec.ID] = copyRecord(rec)
	return nil
}

// InsertIfEmpty implements user.Store. The whole check-and-insert happens under
// the write lock, which is this store's atomicity.
//
// The batch is staged in a map and only published once every record is accepted,
// so a collision in the middle of a bootstrap leaves the store empty rather than
// half-seeded — a half-seeded store never bootstraps again.
func (s *Store) InsertIfEmpty(recs []user.Record) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.users) > 0 {
		return false, nil
	}
	staged := make(map[string]user.Record, len(recs))
	seen := make(map[string]struct{}, len(recs))
	for _, rec := range recs {
		if _, dup := seen[rec.LoginID]; dup {
			return false, user.ErrLoginIDTaken
		}
		seen[rec.LoginID] = struct{}{}
		staged[rec.ID] = copyRecord(rec)
	}
	for id, rec := range staged {
		s.users[id] = rec
	}
	return true, nil
}

// Get implements user.Store.
func (s *Store) Get(id string) (user.Record, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.users[id]
	if !ok {
		return user.Record{}, userauth.ErrUserNotFound
	}
	return copyRecord(rec), nil
}

// GetByLogin implements user.Store.
func (s *Store) GetByLogin(loginID string) (user.Record, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.findByLogin(loginID)
	if !ok {
		return user.Record{}, userauth.ErrUserNotFound
	}
	return copyRecord(rec), nil
}

// Update implements user.Store.
func (s *Store) Update(id string, p user.Patch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.users[id]
	if !ok {
		return userauth.ErrUserNotFound
	}
	if p.LoginID != nil && *p.LoginID != rec.LoginID {
		if _, taken := s.findByLogin(*p.LoginID); taken {
			return user.ErrLoginIDTaken
		}
		rec.LoginID = *p.LoginID
	}
	applyIfSet(&rec.Name, p.Name)
	applyIfSet(&rec.HashPw, p.HashPw)
	applyIfSet(&rec.Enabled, p.Enabled)
	applyIfSet(&rec.PrimaryEmail, p.PrimaryEmail)
	applyIfSet(&rec.PrimaryEmailVerified, p.PrimaryEmailVerified)
	applyIfSet(&rec.BackupEmail, p.BackupEmail)
	applyIfSet(&rec.BackupEmailVerified, p.BackupEmailVerified)
	s.users[id] = rec
	return nil
}

// Delete implements user.Store. The record carries its own group memberships, so
// removing it removes them.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[id]; !ok {
		return userauth.ErrUserNotFound
	}
	delete(s.users, id)
	return nil
}

// List implements user.Store.
func (s *Store) List(limit, offset int) (user.Page, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	ordered := make([]user.Record, 0, len(s.users))
	for _, rec := range s.users {
		listed := copyRecord(rec)
		// the contract leaves Groups out of a listing, so that a SQL store does
		// not have to run a query per row for a field the service drops anyway
		listed.Groups = nil
		ordered = append(ordered, listed)
	}
	sortByLoginID(ordered)

	page := user.Page{Total: len(ordered), Records: []user.Record{}}
	if offset >= len(ordered) {
		return page, nil
	}
	end := offset + limit
	if limit <= 0 || end > len(ordered) {
		end = len(ordered)
	}
	page.Records = ordered[offset:end]
	return page, nil
}

// Count implements user.Store.
func (s *Store) Count() (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return int64(len(s.users)), nil
}

// Groups implements user.Store.
func (s *Store) Groups(id string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.users[id]
	if !ok {
		// an unknown user has no memberships; absence of group data is a valid
		// state, not a failure
		return []string{}, nil
	}
	return append([]string(nil), rec.Groups...), nil
}

// SetGroups implements user.Store.
func (s *Store) SetGroups(id string, groups []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.users[id]
	if !ok {
		return userauth.ErrUserNotFound
	}
	rec.Groups = append([]string(nil), groups...)
	s.users[id] = rec
	return nil
}

// findByLogin scans for a login ID. The caller holds the lock.
func (s *Store) findByLogin(loginID string) (user.Record, bool) {
	for _, rec := range s.users {
		if rec.LoginID == loginID {
			return rec, true
		}
	}
	return user.Record{}, false
}

// copyRecord deep-copies the group slice, so neither side can mutate stored
// state through a slice the other holds.
func copyRecord(rec user.Record) user.Record {
	rec.Groups = append([]string(nil), rec.Groups...)
	return rec
}

func applyIfSet[T any](dst *T, src *T) {
	if src != nil {
		*dst = *src
	}
}

// sortByLoginID orders records the way the contract requires: login ID ascending.
func sortByLoginID(recs []user.Record) {
	sort.Slice(recs, func(i, j int) bool { return recs[i].LoginID < recs[j].LoginID })
}
