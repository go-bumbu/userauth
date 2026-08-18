// Package user owns the identity lifecycle: what a login identifier may look
// like, what identity a new account gets, whether it starts enabled, how large a
// page of users is, the create-if-empty bootstrap ceremony, and what else is
// deleted when a user is. Persistence is delegated to a Store (implementations
// under store/).
//
// It never picks a password algorithm or cost. Accounts are created with a hash
// the caller already has, and Registrar is the adapter that turns a plaintext
// password into one by delegating to service/password. That split is deliberate:
// the store used to hash for itself, which is how the library ended up with two
// costs that could not be kept in step.
//
// The root interfaces stay vocabulary: *Service implements userauth.UserGetter
// and userauth.UserUpdater, and Registrar implements userauth.UserRegistrar, so
// auth/, flow/login, flow/register and service/pat consume this service without
// knowing it exists.
package user

import "errors"

// Record is one stored user. Every field is a decision the service has already
// made: a store never mints an ID, validates a login ID, hashes a password, or
// applies a default.
type Record struct {
	ID                   string // canonical identity, minted by the service; never changes
	LoginID              string // unique login identifier
	Name                 string
	HashPw               string // already hashed; the store never hashes
	Enabled              bool
	PrimaryEmail         string
	PrimaryEmailVerified bool
	BackupEmail          string
	BackupEmailVerified  bool
	// Groups are the memberships written with the row, already deduplicated and
	// sorted by the service. Group values are opaque: they are identity facts,
	// never policy — what a membership permits is the consuming application's
	// business.
	Groups []string
}

// Patch is a partial update: a nil field is left untouched. It is one method
// instead of a setter per field so that two concurrent writes to different
// fields cannot clobber each other, which a read-modify-write of the whole
// record would allow.
type Patch struct {
	LoginID              *string
	Name                 *string
	HashPw               *string
	Enabled              *bool
	PrimaryEmail         *string
	PrimaryEmailVerified *bool
	BackupEmail          *string
	BackupEmailVerified  *bool
}

// Page is one page of stored users plus the total, ignoring the page bounds, so
// a caller can render "page X of Y".
type Page struct {
	Records []Record
	Total   int
}

// Store persists users and their group memberships. Implementations are pure
// persistence: no validation, no hashing, no defaults, no identity generation.
//
// It is the widest store interface in the library, and that is inherent: a user
// record is the one entity with a lifecycle, a secondary lookup key, a partial
// update surface, pagination and a satellite table. It is a single interface
// because both shipped implementations support all of it and a conformance suite
// is only meaningful over a whole contract; the first consumer whose backend can
// do users but not groups is the reason to split it.
type Store interface {
	// Insert stores a new user together with its Groups, atomically. It returns
	// ErrLoginIDTaken when the login ID already exists.
	Insert(rec Record) error

	// InsertIfEmpty stores every record only if the store holds no users at all,
	// reporting whether it did. The emptiness check and the inserts must be
	// atomic with respect to other writers: it is the primitive the Bootstrap
	// ceremony is built on, and two concurrent callers must not both seed.
	InsertIfEmpty(recs []Record) (seeded bool, err error)

	// Get returns the user by canonical ID, or userauth.ErrUserNotFound.
	Get(id string) (Record, error)
	// GetByLogin returns the user by login ID, or userauth.ErrUserNotFound.
	GetByLogin(loginID string) (Record, error)

	// Update applies the non-nil fields of p. An all-nil patch is a no-op, not an
	// error. It returns userauth.ErrUserNotFound for an unknown ID and
	// ErrLoginIDTaken when a new login ID collides with another user.
	Update(id string, p Patch) error

	// Delete removes the user and every row this store owns for them (their group
	// memberships) atomically, so the login ID is immediately reusable. It
	// returns userauth.ErrUserNotFound when there was nothing to delete.
	Delete(id string) error

	// List returns one page ordered by login ID ascending, plus the total. The
	// service has already resolved limit and offset to concrete values.
	//
	// Records carry no Groups: the service maps them to userauth.User, which has
	// none, so a store must not pay a query per row for a field nobody reads.
	List(limit, offset int) (Page, error)

	// Count returns the number of stored users.
	Count() (int64, error)

	// Groups returns the user's memberships, sorted ascending. A user with no
	// memberships — including an unknown user — yields an empty slice, not an
	// error: absence of group data is a valid state, and callers have already
	// resolved the user by the time they ask.
	Groups(id string) ([]string, error)
	// SetGroups replaces every membership; an empty slice removes them all. The
	// input is already deduplicated and sorted. It returns
	// userauth.ErrUserNotFound for an unknown user: memberships written for an ID
	// nobody holds are rows no cascade can ever reach.
	SetGroups(id string, groups []string) error
}

// Purger deletes one user's rows from a satellite store — a TOTP enrolment,
// recovery codes, personal access tokens, verification codes, second-factor
// flags, a pending email change, or a table the consuming application owns.
//
// Service.Delete calls every registered purger after the user record is gone,
// and carries no transaction across them: a purger may live on another database
// or another backend entirely, and requiring a shared handle would shut those
// out of the cascade. The cost is that a failed purge leaves rows behind. Those
// rows are inert for satellites keyed on the canonical user ID, which is never
// reused — only the login ID recycles. A known exception: flow/login/guard keys
// the throttle store on the raw login identifier, so login_throttle rows survive
// deletion and are inherited by the next account with the same login ID; a new
// user starts with the old one's failure count (an availability effect, not a
// credential).
//
// Satisfying it requires no import of this package: the method is matched
// structurally, so every satellite store already provides it.
type Purger interface {
	PurgeUser(userID string) error
}

// SessionRevoker ends every session of a user. *session.Service satisfies it;
// like Purger it is matched structurally, so a satellite needs no import of
// this package.
//
// It is deliberately narrower than the session service's full API: this package
// has no business listing sessions, only invalidating them.
type SessionRevoker interface {
	RevokeAll(userID string) (int, error)
}

// Hasher hashes a plaintext password. *password.Service satisfies it. It is
// declared here, at the consumer, so this package carries no dependency on a
// hashing algorithm — only Registrar ever needs one.
type Hasher interface {
	Hash(plaintext string) (string, error)
}

// ErrLoginIDTaken reports that the login identifier is already in use. It is a
// distinct error because "username taken" is a conflict a transport renders, not
// an internal failure — register.Flow already models it as ErrUserExists.
var ErrLoginIDTaken = errors.New("user: login ID is already taken")

// ErrPlaintextPassword reports a Draft carrying a plaintext password handed to
// the Service instead of to a Registrar. It is reported rather than papered over:
// the alternative is this package choosing a cost.
var ErrPlaintextPassword = errors.New("user: Draft.Password is set; hash it with service/password or use user.Registrar")

// ErrAmbiguousPassword reports a Draft carrying both a plaintext password and a
// hash, where honouring either one silently would be a guess.
var ErrAmbiguousPassword = errors.New("user: Draft has both Password and PasswordHash set; supply exactly one")

// ErrSessionRevocationFailed reports that a credential change was written but
// the sessions it should have invalidated could not be revoked.
//
// It is returned rather than logged and swallowed because the leftover is a live
// credential, not an inert row: a caller has to be able to retry, or to tell the
// user that their password changed but their other devices are still signed in.
// The credential change itself is committed — this error never means "nothing
// happened".
var ErrSessionRevocationFailed = errors.New("user: sessions could not be revoked after a credential change")
