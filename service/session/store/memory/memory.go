// Package memory provides an in-memory session.Store for tests, demos, and
// applications that do not use a database. Safe for concurrent use.
//
// Sessions do not survive a restart here, which is the whole point of the
// stateless flavour too — reach for store/db when they must.
package memory

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/go-bumbu/userauth/service/session"
)

// Store is an in-memory session.Store keyed by record ID.
type Store struct {
	mu   sync.Mutex
	recs map[string]session.Record
}

var _ session.Store = (*Store)(nil)

func New() *Store {
	return &Store{recs: make(map[string]session.Record)}
}

func (s *Store) Insert(rec session.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.recs[rec.ID]; exists {
		return fmt.Errorf("session ID %q already exists", rec.ID)
	}
	s.recs[rec.ID] = rec
	return nil
}

func (s *Store) Get(id string) (session.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.recs[id]
	if !ok {
		return session.Record{}, session.ErrSessionNotFound
	}
	return rec, nil
}

func (s *Store) ListByUser(userID string) ([]session.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []session.Record
	for _, rec := range s.recs {
		if rec.UserID == userID {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (s *Store) Touch(id string, lastSeen, idleExpiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.recs[id]
	if !ok {
		return session.ErrSessionNotFound
	}
	rec.LastSeenAt = lastSeen
	rec.IdleExpiresAt = idleExpiresAt
	s.recs[id] = rec
	return nil
}

// Delete removes the record. An absent record is not an error: two tabs logging
// out at once must both succeed.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.recs, id)
	return nil
}

func (s *Store) DeleteByUser(userID, exceptID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, rec := range s.recs {
		if rec.UserID != userID || id == exceptID {
			continue
		}
		delete(s.recs, id)
		n++
	}
	return n, nil
}

func (s *Store) PurgeExpired(now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, rec := range s.recs {
		if !rec.IdleExpiresAt.After(now) || !rec.AbsoluteExpiresAt.After(now) {
			delete(s.recs, id)
			n++
		}
	}
	return n, nil
}
