// Package session owns session-registry policy: how long a session lives, when
// it renews, how often its last-seen time is written, and what listing or
// revoking one means. Persistence is delegated to a Store (GORM implementation
// in service/session/store/db, in-memory one in service/session/store/memory).
//
// It never sees an *http.Request. The cookie belongs to auth/cookieauth, which
// declares the seam this service satisfies.
package session

import (
	"errors"
	"time"
)

// Record is what the store persists. Every field is opaque to the store: it
// generates nothing, hashes nothing, and decides no deadline.
type Record struct {
	// ID is the SHA-256 hex digest of the session identifier held by the
	// client. The identifier itself is never stored, so a database dump
	// cannot be replayed as a session even if the cookie keys leak with it.
	ID                string
	UserID            string
	CreatedAt         time.Time
	LastSeenAt        time.Time
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time
	Renew             bool
}

// ErrSessionNotFound reports a session that is absent, or one addressed by a
// user who does not own it — the two are deliberately the same answer, so a
// listing endpoint cannot be turned into an existence oracle.
var ErrSessionNotFound = errors.New("session: not found")

// Store persists session records. Implementations are pure persistence.
type Store interface {
	// Insert stores a new record. ID must be unique.
	Insert(rec Record) error

	// Get returns the record or ErrSessionNotFound.
	Get(id string) (Record, error)

	// ListByUser returns the user's records, oldest first. Ties on CreatedAt
	// break by ID, so the order is total and both implementations agree.
	ListByUser(userID string) ([]Record, error)

	// Touch sets LastSeenAt and IdleExpiresAt. It returns ErrSessionNotFound
	// for an absent record: a touch on a session that vanished means it was
	// revoked mid-request, which the service reports as "not authenticated".
	Touch(id string, lastSeen, idleExpiresAt time.Time) error

	// Delete removes the record. An absent record is not an error — logout
	// races itself across tabs, and the second call must not fail.
	Delete(id string) error

	// DeleteByUser removes every record of the user except exceptID, and
	// returns how many it removed. An empty exceptID deletes all of them.
	DeleteByUser(userID, exceptID string) (int, error)

	// PurgeExpired removes every record past either of its deadlines at now,
	// and returns how many it removed.
	PurgeExpired(now time.Time) (int, error)
}
