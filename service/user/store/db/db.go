// Package db provides a GORM-backed user.Store over the user_models and
// user_groups tables, owning both models and their auto-migration.
//
// It is pure persistence: it never mints an identity, validates a login
// identifier, hashes a password, or applies a default. Those are service/user's,
// which is the difference between this package and the userstore/userdb it
// replaces.
//
// Open GORM with Config{TranslateError: true} where you can. The store pre-checks
// login-ID collisions inside its write transactions, so the ordinary case reports
// user.ErrLoginIDTaken either way; translation is what lets it also recognise a
// collision that two concurrent writers race into, instead of surfacing a driver
// error. The unique index protects the data regardless.
package db

import (
	"errors"
	"strings"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/service/user"
	"gorm.io/gorm"
)

// Store is a GORM-backed user.Store.
type Store struct {
	db *gorm.DB
}

var _ user.Store = (*Store)(nil)

// New creates a Store and auto-migrates the user_models and user_groups tables.
func New(gdb *gorm.DB) (*Store, error) {
	if gdb == nil {
		return nil, errors.New("userdb: a gorm handle is required")
	}
	if err := gdb.AutoMigrate(&userModel{}, &groupModel{}); err != nil {
		return nil, err
	}
	return &Store{db: gdb}, nil
}

// asNotFound maps GORM's record-not-found to the root vocabulary and passes
// everything else through.
func asNotFound(err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return userauth.ErrUserNotFound
	}
	return err
}

// asLoginIDTaken recognises a unique-constraint violation on the login ID.
//
// gorm.ErrDuplicatedKey only appears when the consumer opened GORM with
// TranslateError; without it the driver's own message is all there is, so the
// message is matched as a fallback. The fallback is best-effort by nature — the
// pre-check inside each write transaction is what makes the ordinary path exact.
func asLoginIDTaken(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return user.ErrLoginIDTaken
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "login_id") &&
		(strings.Contains(msg, "unique") || strings.Contains(msg, "duplicate")) {
		return user.ErrLoginIDTaken
	}
	return err
}
