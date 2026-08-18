// Package emailchange owns the persistence contract for a pending email change:
// the address a user asked to move to, held until a code confirms it.
//
// What is missing is the engine. Changing an address is a multi-step flow —
// request, verify, apply — and by the library's placement rules that belongs here
// in flow/. Until it lands, this package ships only the contract, its two
// implementations and the conformance suite, so that the table has one owner and
// does not have to be re-homed a second time. The engine will compose
// service/verificationcode for the code lifecycle and service/user for the write.
//
// The store takes a code hash and never hashes. Hashing is policy, it belongs to
// whoever issued the code, and a store that hashes cannot be reused with a
// different scheme.
package emailchange

import (
	"errors"
	"time"
)

// Pending is an email change awaiting confirmation. One per user: asking again
// replaces the previous request, so a user cannot accumulate live changes.
type Pending struct {
	UserID    string
	NewEmail  string
	CodeHash  string
	ExpiresAt time.Time
}

// Store persists pending email changes. Implementations are pure persistence:
// they compare hashes for equality and enforce expiry, and know nothing about how
// a code was generated or hashed.
type Store interface {
	// Set stores the pending change, replacing any previous one for the user.
	Set(p Pending) error

	// Get returns the pending change. A change that has expired is reported as
	// ErrNoPendingChange, so a caller never has to check the clock itself.
	Get(userID string) (Pending, error)

	// Consume verifies the hash and returns the new address, removing the pending
	// change. A hash mismatch is ErrInvalidCode and leaves the change in place —
	// a typo must not cancel the request. Nothing pending, or an expired change,
	// is ErrNoPendingChange.
	Consume(userID, codeHash string) (newEmail string, err error)
}

// ErrNoPendingChange reports that the user has no pending email change, or that
// it has expired. The two are one answer on purpose: an expired change is not
// something a caller can act on, and distinguishing them would only invite a
// caller to try.
var ErrNoPendingChange = errors.New("emailchange: no pending email change")

// ErrInvalidCode reports a code hash that does not match the pending change.
var ErrInvalidCode = errors.New("emailchange: invalid code")
