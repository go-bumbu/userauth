package password

import (
	"errors"
	"fmt"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/internal/hashutil"
	"golang.org/x/crypto/bcrypt"
)

// ErrUnusableHash reports a stored hash that cannot be checked at all: empty,
// truncated, or in an algorithm this build does not know. It wraps
// userauth.ErrUnknownAlgorithm so a caller that only knows the root vocabulary
// still recognises it.
//
// It exists so that "wrong password" and "this row is corrupt" are different
// answers. Before this service they were the same one, and an operator had no
// way to find out which of the two their users were hitting.
var ErrUnusableHash = fmt.Errorf("password: stored hash cannot be checked: %w", userauth.ErrUnknownAlgorithm)

// HashUpgrader replaces a user's stored password hash with a stronger one for
// the same password. This service uses it for exactly one purpose: upgrading a
// hash it has just verified.
//
// It is deliberately not named for storing a password. *user.Service satisfies
// it with UpgradePasswordHash, which fires no credential-change hook — a cost
// migration is not a password change, and wiring this to the method that is one
// would sign every user out on the login that upgrades them.
//
// It is declared here, at the consumer, so that service/user and
// service/password never import each other.
type HashUpgrader interface {
	UpgradePasswordHash(userID, hash string) error
}

// Verify reports whether plaintext matches the user's stored hash, and upgrades
// that hash when it is cheaper than the configured cost.
//
// It takes the whole user rather than a bare hash so the upgrade has an ID to
// write against; both callers in this library (flow/login and auth/basicauth)
// already hold one.
//
// A mismatch is (false, nil). Everything else is an error: a stored hash that is
// empty, truncated or in an unknown format returns ErrUnusableHash, and it is
// the caller who decides whether that counts as a failed login (both callers in
// this library do, and log it). Input longer than bcrypt accepts is a mismatch,
// not an error — that is the person typing, not the database.
func (s *Service) Verify(user userauth.User, plaintext string) (bool, error) {
	if user.HashPw == "" {
		return false, fmt.Errorf("user %q has no stored password hash: %w", user.ID, ErrUnusableHash)
	}
	ok, err := hashutil.VerifyPassword(plaintext, user.HashPw)
	if err != nil {
		if errors.Is(err, bcrypt.ErrPasswordTooLong) {
			return false, nil
		}
		return false, fmt.Errorf("user %q: %w", user.ID, ErrUnusableHash)
	}
	if !ok {
		return false, nil
	}
	s.upgrade(user, plaintext)
	return true, nil
}

// upgrade re-hashes a password that has just verified against a hash cheaper
// than the configured cost, and persists it. It is how raising Cost migrates the
// active population: bcrypt needs the plaintext, and a successful login is the
// only moment the library has one.
//
// It never fails a verification. A user who typed the right password is let in
// even if the upgrade could not be written — refusing them because a cost
// migration hiccupped would turn a nicety into an outage — so the failure is
// logged instead of returned.
func (s *Service) upgrade(user userauth.User, plaintext string) {
	if s.rehash == nil {
		return
	}
	cost, err := bcrypt.Cost([]byte(user.HashPw))
	if err != nil {
		// unreachable for a hash that just verified through bcrypt; if it ever
		// is reached there is no cost to compare against, so leave it alone
		return
	}
	if cost >= s.cost {
		// only ever raise the cost: lowering Opts.Cost must not weaken the
		// hashes of users who log in afterwards
		return
	}
	hashed, err := s.Hash(plaintext)
	if err != nil {
		s.logger.Warn("password: could not re-hash a weak stored password",
			"user", user.ID, "stored_cost", cost, "configured_cost", s.cost, "error", err)
		return
	}
	if err := s.rehash.UpgradePasswordHash(user.ID, hashed); err != nil {
		s.logger.Warn("password: could not store the upgraded password hash",
			"user", user.ID, "stored_cost", cost, "configured_cost", s.cost, "error", err)
		return
	}
	s.logger.Info("password: upgraded a stored password hash on login",
		"user", user.ID, "from_cost", cost, "to_cost", s.cost)
}
