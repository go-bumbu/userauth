// Package storetest provides a conformance suite that every
// verificationcode.CodeStore implementation must pass. Store tests call Run
// with a factory that returns a fresh, empty store.
package storetest

import (
	"testing"
	"time"

	"github.com/go-bumbu/userauth/service/verificationcode"
)

// Run exercises the CodeStore contract against a fresh store per subtest.
//
// Atomicity is not verified by this suite. Concurrency cannot be tested this
// way — a timing-dependent test against an in-memory SQLite would be flaky, and
// flaky tests in a conformance suite are worse than an honest gap. An
// implementation must guarantee that two concurrent ConsumeCode calls for the
// same user and the same correct hash do not both report Consumed; a
// single-use code consumed twice is a free replay. Serialize the
// read-decide-delete sequence: the in-memory store holds a mutex for all of
// ConsumeCode; a SQL store needs the decision and the delete in one
// transaction, with the delete conditional on the hash so its affected-row
// count decides the winner.
//
//nolint:gocyclo // Conformance suite with multiple test scenarios is inherently complex
func Run(t *testing.T, newStore func(t *testing.T) verificationcode.CodeStore) {
	t.Helper()

	future := time.Now().UTC().Add(10 * time.Minute)
	past := time.Now().UTC().Add(-time.Minute)

	t.Run("consume on empty store reports NoCode", func(t *testing.T) {
		s := newStore(t)
		out, err := s.ConsumeCode("nobody", "hash", 5)
		if err != nil {
			t.Fatalf("ConsumeCode: %v", err)
		}
		if out != verificationcode.NoCode {
			t.Errorf("ConsumeCode on empty store = %v, want NoCode", out)
		}
	})

	t.Run("store then consume the matching hash succeeds", func(t *testing.T) {
		s := newStore(t)
		if err := s.StoreCode("u1", "hash1", future); err != nil {
			t.Fatalf("StoreCode: %v", err)
		}
		out, err := s.ConsumeCode("u1", "hash1", 5)
		if err != nil {
			t.Fatalf("ConsumeCode: %v", err)
		}
		if out != verificationcode.Consumed {
			t.Errorf("ConsumeCode with the matching hash = %v, want Consumed", out)
		}
	})

	t.Run("a consumed code cannot be consumed twice", func(t *testing.T) {
		// one-time use is the whole point: a replayed code is a free login
		s := newStore(t)
		if err := s.StoreCode("u1", "hash1", future); err != nil {
			t.Fatalf("StoreCode: %v", err)
		}
		if _, err := s.ConsumeCode("u1", "hash1", 5); err != nil {
			t.Fatalf("first ConsumeCode: %v", err)
		}
		out, err := s.ConsumeCode("u1", "hash1", 5)
		if err != nil {
			t.Fatalf("second ConsumeCode: %v", err)
		}
		if out != verificationcode.NoCode {
			t.Errorf("second ConsumeCode = %v, want NoCode", out)
		}
	})

	t.Run("a wrong hash reports Mismatch and does not consume the code", func(t *testing.T) {
		s := newStore(t)
		if err := s.StoreCode("u1", "right", future); err != nil {
			t.Fatalf("StoreCode: %v", err)
		}
		if out, err := s.ConsumeCode("u1", "wrong", 5); err != nil || out != verificationcode.Mismatch {
			t.Fatalf("wrong hash = (%v, %v), want (Mismatch, nil)", out, err)
		}
		out, err := s.ConsumeCode("u1", "right", 5)
		if err != nil {
			t.Fatalf("ConsumeCode after a wrong guess: %v", err)
		}
		if out != verificationcode.Consumed {
			t.Error("a wrong guess destroyed a code that still had attempts left")
		}
	})

	t.Run("an expired code reports NoCode and is discarded", func(t *testing.T) {
		s := newStore(t)
		if err := s.StoreCode("u1", "hash1", past); err != nil {
			t.Fatalf("StoreCode: %v", err)
		}
		if out, err := s.ConsumeCode("u1", "hash1", 5); err != nil || out != verificationcode.NoCode {
			t.Fatalf("expired code = (%v, %v), want (NoCode, nil)", out, err)
		}
		// discarded, not merely rejected: it must not come back to life
		if out, err := s.ConsumeCode("u1", "hash1", 5); err != nil || out != verificationcode.NoCode {
			t.Fatalf("expired code after retry = (%v, %v), want (NoCode, nil)", out, err)
		}
	})

	t.Run("reaching maxAttempts invalidates the code", func(t *testing.T) {
		// codes are short, so the attempt cap is what makes them
		// non-brute-forceable
		s := newStore(t)
		if err := s.StoreCode("u1", "right", future); err != nil {
			t.Fatalf("StoreCode: %v", err)
		}
		// budget of 2: the first wrong guess leaves the code live, the second
		// destroys it — and reports NoCode, because retrying is now pointless
		if out, err := s.ConsumeCode("u1", "wrong", 2); err != nil || out != verificationcode.Mismatch {
			t.Fatalf("wrong guess 1 = (%v, %v), want (Mismatch, nil)", out, err)
		}
		if out, err := s.ConsumeCode("u1", "wrong", 2); err != nil || out != verificationcode.NoCode {
			t.Fatalf("wrong guess 2 = (%v, %v), want (NoCode, nil)", out, err)
		}
		out, err := s.ConsumeCode("u1", "right", 2)
		if err != nil {
			t.Fatalf("ConsumeCode after the cap: %v", err)
		}
		if out != verificationcode.NoCode {
			t.Error("the correct code still worked after maxAttempts wrong guesses")
		}
	})

	t.Run("maxAttempts=1: no wrong guesses allowed", func(t *testing.T) {
		s := newStore(t)
		if err := s.StoreCode("u1", "right", future); err != nil {
			t.Fatalf("StoreCode: %v", err)
		}
		if out, err := s.ConsumeCode("u1", "wrong", 1); err != nil || out != verificationcode.NoCode {
			t.Fatalf("wrong guess = (%v, %v), want (NoCode, nil)", out, err)
		}
		out, err := s.ConsumeCode("u1", "right", 1)
		if err != nil {
			t.Fatalf("ConsumeCode after one wrong guess: %v", err)
		}
		if out != verificationcode.NoCode {
			t.Error("code still valid after its single allowed failure; maxAttempts=1 must lock out on first miss")
		}
	})

	t.Run("storing a new code resets the attempt count", func(t *testing.T) {
		s := newStore(t)
		if err := s.StoreCode("u1", "first", future); err != nil {
			t.Fatalf("StoreCode: %v", err)
		}
		if out, err := s.ConsumeCode("u1", "wrong", 2); err != nil || out != verificationcode.Mismatch {
			t.Fatalf("wrong guess = (%v, %v), want (Mismatch, nil)", out, err)
		}
		if err := s.StoreCode("u1", "second", future); err != nil {
			t.Fatalf("StoreCode again: %v", err)
		}
		// one wrong guess against the new code must not exhaust a budget of 2
		if out, err := s.ConsumeCode("u1", "wrong", 2); err != nil || out != verificationcode.Mismatch {
			t.Fatalf("wrong guess on the new code = (%v, %v), want (Mismatch, nil)", out, err)
		}
		out, err := s.ConsumeCode("u1", "second", 2)
		if err != nil {
			t.Fatalf("ConsumeCode: %v", err)
		}
		if out != verificationcode.Consumed {
			t.Error("attempts carried over from the replaced code")
		}
	})

	t.Run("storing a new code invalidates the previous one", func(t *testing.T) {
		s := newStore(t)
		if err := s.StoreCode("u1", "first", future); err != nil {
			t.Fatalf("StoreCode: %v", err)
		}
		if err := s.StoreCode("u1", "second", future); err != nil {
			t.Fatalf("StoreCode again: %v", err)
		}
		// the replaced code is a wrong guess against the live one: Mismatch
		if out, err := s.ConsumeCode("u1", "first", 5); err != nil || out != verificationcode.Mismatch {
			t.Fatalf("replaced code = (%v, %v), want (Mismatch, nil)", out, err)
		}
	})

	t.Run("codes are per user", func(t *testing.T) {
		s := newStore(t)
		if err := s.StoreCode("u1", "h1", future); err != nil {
			t.Fatalf("StoreCode u1: %v", err)
		}
		if err := s.StoreCode("u2", "h2", future); err != nil {
			t.Fatalf("StoreCode u2: %v", err)
		}
		if out, err := s.ConsumeCode("u1", "h2", 5); err != nil || out == verificationcode.Consumed {
			t.Fatalf("u1 consuming u2's hash = (%v, %v), want a failure", out, err)
		}
		if out, err := s.ConsumeCode("u2", "h2", 5); err != nil || out != verificationcode.Consumed {
			t.Fatalf("u2 consuming its own hash = (%v, %v), want (Consumed, nil)", out, err)
		}
	})
}
