// Package storetest provides a conformance suite that every emailchange.Store
// implementation must pass. Store tests call Run with a factory that returns a
// fresh, empty store.
package storetest

import (
	"errors"
	"testing"
	"time"

	"github.com/go-bumbu/userauth/flow/emailchange"
)

// Run exercises the emailchange.Store contract against a fresh store per subtest.
//
//nolint:gocyclo // Conformance suite with one subtest per contract clause
func Run(t *testing.T, newStore func(t *testing.T) emailchange.Store) {
	t.Helper()

	pending := func(userID, email, hash string) emailchange.Pending {
		return emailchange.Pending{
			UserID:    userID,
			NewEmail:  email,
			CodeHash:  hash,
			ExpiresAt: time.Now().UTC().Add(10 * time.Minute),
		}
	}

	t.Run("get on an empty store reports ErrNoPendingChange", func(t *testing.T) {
		s := newStore(t)
		if _, err := s.Get("nobody"); !errors.Is(err, emailchange.ErrNoPendingChange) {
			t.Errorf("Get: err = %v, want emailchange.ErrNoPendingChange", err)
		}
	})

	t.Run("consume on an empty store reports ErrNoPendingChange", func(t *testing.T) {
		s := newStore(t)
		if _, err := s.Consume("nobody", "hash"); !errors.Is(err, emailchange.ErrNoPendingChange) {
			t.Errorf("Consume: err = %v, want emailchange.ErrNoPendingChange", err)
		}
	})

	t.Run("set and get round-trip", func(t *testing.T) {
		s := newStore(t)
		in := pending("user1", "new@example.com", "hash-1")
		if err := s.Set(in); err != nil {
			t.Fatalf("Set: %v", err)
		}
		got, err := s.Get("user1")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.UserID != in.UserID || got.NewEmail != in.NewEmail || got.CodeHash != in.CodeHash {
			t.Errorf("round-trip = %+v, want %+v", got, in)
		}
		if !got.ExpiresAt.Equal(in.ExpiresAt.Truncate(time.Second)) &&
			got.ExpiresAt.Sub(in.ExpiresAt).Abs() > time.Second {
			t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, in.ExpiresAt)
		}
	})

	t.Run("set replaces the previous pending change", func(t *testing.T) {
		s := newStore(t)
		if err := s.Set(pending("user1", "first@example.com", "hash-1")); err != nil {
			t.Fatalf("Set: %v", err)
		}
		if err := s.Set(pending("user1", "second@example.com", "hash-2")); err != nil {
			t.Fatalf("Set again: %v", err)
		}
		got, err := s.Get("user1")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.NewEmail != "second@example.com" {
			t.Errorf("pending address = %q, want the second request", got.NewEmail)
		}
		// the first code must be dead, or a stale email in an inbox still works
		if _, err := s.Consume("user1", "hash-1"); !errors.Is(err, emailchange.ErrInvalidCode) {
			t.Errorf("Consume with the replaced hash: err = %v, want emailchange.ErrInvalidCode", err)
		}
	})

	t.Run("consume returns the address and removes the change", func(t *testing.T) {
		s := newStore(t)
		if err := s.Set(pending("user1", "new@example.com", "hash-1")); err != nil {
			t.Fatalf("Set: %v", err)
		}
		email, err := s.Consume("user1", "hash-1")
		if err != nil {
			t.Fatalf("Consume: %v", err)
		}
		if email != "new@example.com" {
			t.Errorf("Consume returned %q, want new@example.com", email)
		}
		if _, err := s.Consume("user1", "hash-1"); !errors.Is(err, emailchange.ErrNoPendingChange) {
			t.Errorf("Consume twice: err = %v, want emailchange.ErrNoPendingChange — a code is single use", err)
		}
		if _, err := s.Get("user1"); !errors.Is(err, emailchange.ErrNoPendingChange) {
			t.Errorf("Get after Consume: err = %v, want emailchange.ErrNoPendingChange", err)
		}
	})

	t.Run("a wrong hash is invalid and leaves the change in place", func(t *testing.T) {
		s := newStore(t)
		if err := s.Set(pending("user1", "new@example.com", "hash-1")); err != nil {
			t.Fatalf("Set: %v", err)
		}
		if _, err := s.Consume("user1", "wrong"); !errors.Is(err, emailchange.ErrInvalidCode) {
			t.Fatalf("Consume with a wrong hash: err = %v, want emailchange.ErrInvalidCode", err)
		}
		// a mistyped code must not cancel the request the user asked for
		if _, err := s.Get("user1"); err != nil {
			t.Errorf("the pending change was dropped by a wrong code: %v", err)
		}
		if _, err := s.Consume("user1", "hash-1"); err != nil {
			t.Errorf("the right code stopped working after a wrong one: %v", err)
		}
	})

	t.Run("an expired change is reported as none", func(t *testing.T) {
		s := newStore(t)
		expired := pending("user1", "new@example.com", "hash-1")
		expired.ExpiresAt = time.Now().UTC().Add(-time.Minute)
		if err := s.Set(expired); err != nil {
			t.Fatalf("Set: %v", err)
		}
		if _, err := s.Get("user1"); !errors.Is(err, emailchange.ErrNoPendingChange) {
			t.Errorf("Get an expired change: err = %v, want emailchange.ErrNoPendingChange", err)
		}
		if _, err := s.Consume("user1", "hash-1"); !errors.Is(err, emailchange.ErrNoPendingChange) {
			t.Errorf("Consume an expired change: err = %v, want emailchange.ErrNoPendingChange", err)
		}
	})

	t.Run("changes are per user", func(t *testing.T) {
		s := newStore(t)
		if err := s.Set(pending("user1", "one@example.com", "hash-1")); err != nil {
			t.Fatalf("Set user1: %v", err)
		}
		if err := s.Set(pending("user2", "two@example.com", "hash-2")); err != nil {
			t.Fatalf("Set user2: %v", err)
		}
		if _, err := s.Consume("user2", "hash-1"); !errors.Is(err, emailchange.ErrInvalidCode) {
			t.Errorf("one user's code worked for another: err = %v, want emailchange.ErrInvalidCode", err)
		}
		if _, err := s.Consume("user1", "hash-1"); err != nil {
			t.Fatalf("Consume user1: %v", err)
		}
		if _, err := s.Get("user2"); err != nil {
			t.Errorf("user2's change disappeared when user1 consumed theirs: %v", err)
		}
	})
}
