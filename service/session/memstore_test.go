package session

import (
	"fmt"
	"sort"
	"time"
)

// memStore is an in-package test double. It counts Touch calls so the write
// throttle can be asserted, and can be made to fail on demand.
type memStore struct {
	recs      map[string]Record
	touches   int
	failTouch error
}

func newMemStore() *memStore {
	return &memStore{recs: make(map[string]Record)}
}

func (s *memStore) Insert(rec Record) error {
	if _, exists := s.recs[rec.ID]; exists {
		return fmt.Errorf("session ID %q already exists", rec.ID)
	}
	s.recs[rec.ID] = rec
	return nil
}

func (s *memStore) Get(id string) (Record, error) {
	rec, ok := s.recs[id]
	if !ok {
		return Record{}, ErrSessionNotFound
	}
	return rec, nil
}

func (s *memStore) ListByUser(userID string) ([]Record, error) {
	var out []Record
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

func (s *memStore) Touch(id string, lastSeen, idleExpiresAt time.Time) error {
	s.touches++
	if s.failTouch != nil {
		return s.failTouch
	}
	rec, ok := s.recs[id]
	if !ok {
		return ErrSessionNotFound
	}
	rec.LastSeenAt = lastSeen
	rec.IdleExpiresAt = idleExpiresAt
	s.recs[id] = rec
	return nil
}

func (s *memStore) Delete(id string) error {
	delete(s.recs, id)
	return nil
}

func (s *memStore) DeleteByUser(userID, exceptID string) (int, error) {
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

func (s *memStore) PurgeExpired(now time.Time) (int, error) {
	n := 0
	for id, rec := range s.recs {
		if !rec.IdleExpiresAt.After(now) || !rec.AbsoluteExpiresAt.After(now) {
			delete(s.recs, id)
			n++
		}
	}
	return n, nil
}
