// Package storetest provides a conformance suite that every session.Store
// implementation must pass. Store tests call Run with a factory returning a
// fresh, empty store.
package storetest

import (
	"errors"
	"testing"
	"time"

	"github.com/go-bumbu/userauth/service/session"
)

// Run exercises the Store contract against a fresh store per subtest.
func Run(t *testing.T, newStore func(t *testing.T) session.Store) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)

	rec := func(id, userID string) session.Record {
		return session.Record{
			ID:                id,
			UserID:            userID,
			CreatedAt:         now,
			LastSeenAt:        now,
			IdleExpiresAt:     now.Add(time.Hour),
			AbsoluteExpiresAt: now.Add(24 * time.Hour),
			Renew:             true,
		}
	}

	t.Run("insert and get round-trip", testInsertGetRoundTrip(newStore, rec, now))
	t.Run("renew false round-trips false", testRenewFalse(newStore, rec))
	t.Run("get absent returns ErrSessionNotFound", testGetAbsent(newStore))
	t.Run("duplicate ID rejected", testDuplicateID(newStore, rec))
	t.Run("list by user, oldest first, ties break by ID", testListByUser(newStore, rec, now))
	t.Run("touch updates last-seen and idle deadline", testTouch(newStore, rec, now))
	t.Run("touch on absent record returns ErrSessionNotFound", testTouchAbsent(newStore, now))
	t.Run("delete of an absent record is not an error", testDeleteAbsent(newStore, rec))
	t.Run("delete by user, empty exceptID deletes all including the newest", testDeleteByUserAll(newStore, rec, now))
	t.Run("delete by user spares exceptID", testDeleteByUserExcept(newStore, rec))
	t.Run("delete by user of a stranger deletes nothing", testDeleteByUserStranger(newStore, rec))
	t.Run("purge expired removes rows past either deadline", testPurgeExpired(newStore, rec, now))
}

func testInsertGetRoundTrip(newStore func(t *testing.T) session.Store, rec func(string, string) session.Record, now time.Time) func(*testing.T) {
	return func(t *testing.T) {
		s := newStore(t)
		if err := s.Insert(rec("s1", "user1")); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		got, err := s.Get("s1")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.ID != "s1" || got.UserID != "user1" || !got.Renew {
			t.Errorf("round-trip mismatch: %+v", got)
		}
		if !got.CreatedAt.Equal(now) || !got.LastSeenAt.Equal(now) {
			t.Errorf("timestamps mismatch: %+v", got)
		}
		if !got.IdleExpiresAt.Equal(now.Add(time.Hour)) ||
			!got.AbsoluteExpiresAt.Equal(now.Add(24*time.Hour)) {
			t.Errorf("deadlines mismatch: %+v", got)
		}
	}
}

func testRenewFalse(newStore func(t *testing.T) session.Store, rec func(string, string) session.Record) func(*testing.T) {
	return func(t *testing.T) {
		s := newStore(t)
		in := rec("norenew", "user1")
		in.Renew = false
		if err := s.Insert(in); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		got, err := s.Get("norenew")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.Renew {
			t.Error("Renew should round-trip false")
		}
	}
}

func testGetAbsent(newStore func(t *testing.T) session.Store) func(*testing.T) {
	return func(t *testing.T) {
		s := newStore(t)
		if _, err := s.Get("nope"); !errors.Is(err, session.ErrSessionNotFound) {
			t.Errorf("want ErrSessionNotFound, got %v", err)
		}
	}
}

func testDuplicateID(newStore func(t *testing.T) session.Store, rec func(string, string) session.Record) func(*testing.T) {
	return func(t *testing.T) {
		s := newStore(t)
		if err := s.Insert(rec("dup", "user1")); err != nil {
			t.Fatalf("first Insert: %v", err)
		}
		if err := s.Insert(rec("dup", "user2")); err == nil {
			t.Error("second Insert with the same ID should fail")
		}
	}
}

func testListByUser(newStore func(t *testing.T) session.Store, rec func(string, string) session.Record, now time.Time) func(*testing.T) {
	return func(t *testing.T) {
		s := newStore(t)
		a := rec("b_older", "user1")
		a.CreatedAt = now.Add(-2 * time.Hour)
		b := rec("a_newer", "user1")
		b.CreatedAt = now.Add(-1 * time.Hour)
		tie1 := rec("t_b", "user1")
		tie1.CreatedAt = now
		tie2 := rec("t_a", "user1")
		tie2.CreatedAt = now
		other := rec("s_other", "user2")
		for _, r := range []session.Record{b, tie2, a, other, tie1} {
			if err := s.Insert(r); err != nil {
				t.Fatalf("Insert %s: %v", r.ID, err)
			}
		}
		got, err := s.ListByUser("user1")
		if err != nil {
			t.Fatalf("ListByUser: %v", err)
		}
		want := []string{"b_older", "a_newer", "t_a", "t_b"}
		if len(got) != len(want) {
			t.Fatalf("got %d records, want %d: %+v", len(got), len(want), got)
		}
		for i, id := range want {
			if got[i].ID != id {
				t.Errorf("position %d = %q, want %q", i, got[i].ID, id)
			}
		}
		none, err := s.ListByUser("stranger")
		if err != nil || len(none) != 0 {
			t.Errorf("ListByUser(stranger) = %v, %v", none, err)
		}
	}
}

func testTouch(newStore func(t *testing.T) session.Store, rec func(string, string) session.Record, now time.Time) func(*testing.T) {
	return func(t *testing.T) {
		s := newStore(t)
		if err := s.Insert(rec("t1", "user1")); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		seen := now.Add(30 * time.Minute)
		idle := now.Add(90 * time.Minute)
		if err := s.Touch("t1", seen, idle); err != nil {
			t.Fatalf("Touch: %v", err)
		}
		got, err := s.Get("t1")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if !got.LastSeenAt.Equal(seen) || !got.IdleExpiresAt.Equal(idle) {
			t.Errorf("Touch did not persist: %+v", got)
		}
		if !got.AbsoluteExpiresAt.Equal(now.Add(24 * time.Hour)) {
			t.Errorf("Touch moved the absolute deadline: %v", got.AbsoluteExpiresAt)
		}
	}
}

func testTouchAbsent(newStore func(t *testing.T) session.Store, now time.Time) func(*testing.T) {
	return func(t *testing.T) {
		s := newStore(t)
		if err := s.Touch("absent", now, now); !errors.Is(err, session.ErrSessionNotFound) {
			t.Errorf("want ErrSessionNotFound, got %v", err)
		}
	}
}

func testDeleteAbsent(newStore func(t *testing.T) session.Store, rec func(string, string) session.Record) func(*testing.T) {
	return func(t *testing.T) {
		s := newStore(t)
		if err := s.Delete("absent"); err != nil {
			t.Errorf("Delete(absent) = %v, want nil", err)
		}
		if err := s.Insert(rec("d1", "user1")); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		if err := s.Delete("d1"); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if err := s.Delete("d1"); err != nil {
			t.Errorf("second Delete = %v, want nil", err)
		}
		if _, err := s.Get("d1"); !errors.Is(err, session.ErrSessionNotFound) {
			t.Errorf("record should be gone, got %v", err)
		}
	}
}

func testDeleteByUserAll(newStore func(t *testing.T) session.Store, rec func(string, string) session.Record, now time.Time) func(*testing.T) {
	return func(t *testing.T) {
		s := newStore(t)
		oldest := rec("old", "user1")
		oldest.CreatedAt = now.Add(-time.Hour)
		newest := rec("new", "user1")
		other := rec("keep", "user2")
		for _, r := range []session.Record{oldest, newest, other} {
			if err := s.Insert(r); err != nil {
				t.Fatalf("Insert %s: %v", r.ID, err)
			}
		}
		n, err := s.DeleteByUser("user1", "")
		if err != nil {
			t.Fatalf("DeleteByUser: %v", err)
		}
		if n != 2 {
			t.Errorf("deleted %d, want 2", n)
		}
		if _, err := s.Get("new"); !errors.Is(err, session.ErrSessionNotFound) {
			t.Errorf("newest survived an empty exceptID: %v", err)
		}
		if _, err := s.Get("keep"); err != nil {
			t.Errorf("another user's record was deleted: %v", err)
		}
	}
}

func testDeleteByUserExcept(newStore func(t *testing.T) session.Store, rec func(string, string) session.Record) func(*testing.T) {
	return func(t *testing.T) {
		s := newStore(t)
		for _, id := range []string{"a", "b", "c"} {
			if err := s.Insert(rec(id, "user1")); err != nil {
				t.Fatalf("Insert %s: %v", id, err)
			}
		}
		n, err := s.DeleteByUser("user1", "b")
		if err != nil {
			t.Fatalf("DeleteByUser: %v", err)
		}
		if n != 2 {
			t.Errorf("deleted %d, want 2", n)
		}
		if _, err := s.Get("b"); err != nil {
			t.Errorf("exceptID was deleted: %v", err)
		}
	}
}

func testDeleteByUserStranger(newStore func(t *testing.T) session.Store, rec func(string, string) session.Record) func(*testing.T) {
	return func(t *testing.T) {
		s := newStore(t)
		if err := s.Insert(rec("a", "user1")); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		n, err := s.DeleteByUser("stranger", "")
		if err != nil {
			t.Fatalf("DeleteByUser: %v", err)
		}
		if n != 0 {
			t.Errorf("deleted %d, want 0", n)
		}
	}
}

func testPurgeExpired(newStore func(t *testing.T) session.Store, rec func(string, string) session.Record, now time.Time) func(*testing.T) {
	return func(t *testing.T) {
		s := newStore(t)
		live := rec("live", "user1")
		idleGone := rec("idle", "user1")
		idleGone.IdleExpiresAt = now.Add(-time.Minute)
		absGone := rec("abs", "user1")
		absGone.AbsoluteExpiresAt = now.Add(-time.Minute)
		for _, r := range []session.Record{live, idleGone, absGone} {
			if err := s.Insert(r); err != nil {
				t.Fatalf("Insert %s: %v", r.ID, err)
			}
		}
		n, err := s.PurgeExpired(now)
		if err != nil {
			t.Fatalf("PurgeExpired: %v", err)
		}
		if n != 2 {
			t.Errorf("purged %d, want 2", n)
		}
		if _, err := s.Get("live"); err != nil {
			t.Errorf("live record was purged: %v", err)
		}
	}
}
