package user

import (
	"errors"
	"fmt"

	"github.com/go-bumbu/userauth"
)

// Registrar answers the root registration vocabulary, so a consumer that only
// knows userauth.UserRegistrar keeps working.
var _ userauth.UserRegistrar = Registrar{}

// Registrar adds plaintext-password convenience on top of the identity service:
// it hashes with the password service and delegates. It exists so that exactly one
// type in the library turns a plaintext password into a hash, and it is not the
// one that owns the user record.
//
// Wire it after both services: user.NewService, then
// password.NewService(Opts{Rehash: users}), then Registrar{Users: users,
// Password: passwords}.
type Registrar struct {
	Users    *Service
	Password Hasher
}

func (r Registrar) check() error {
	if r.Users == nil || r.Password == nil {
		return errors.New("user: Registrar needs both Users and Password")
	}
	return nil
}

// Create implements userauth.UserRegistrar: it creates an account from a login ID
// and a plaintext password, applying the service's login-ID format and its
// default enabled state.
func (r Registrar) Create(loginID string, pw string) error {
	_, err := r.CreateUser(Draft{LoginID: loginID, Password: pw})
	return err
}

// CreateUser is Service.CreateUser for a draft whose password is plaintext: the
// password is hashed here and the draft is forwarded with the hash. A draft that
// already carries a hash is forwarded unchanged, so one call site can handle both.
func (r Registrar) CreateUser(d Draft) (userauth.User, error) {
	if err := r.check(); err != nil {
		return userauth.User{}, err
	}
	hashed, err := r.hash(d)
	if err != nil {
		return userauth.User{}, err
	}
	return r.Users.CreateUser(hashed)
}

// Bootstrap is Service.Bootstrap for drafts whose passwords are plaintext.
//
// It short-circuits on an empty check before hashing, so a startup that runs it
// against a populated store does not pay for one bcrypt hash per draft every
// time. The store's atomic InsertIfEmpty remains the authority on whether the
// seed happens — this check is an optimisation, not the guarantee.
func (r Registrar) Bootstrap(drafts ...Draft) (bool, error) {
	if err := r.check(); err != nil {
		return false, err
	}
	if len(drafts) == 0 {
		return false, errors.New("user: bootstrap needs at least one draft")
	}
	empty, err := r.Users.IsEmpty()
	if err != nil {
		return false, err
	}
	if !empty {
		return false, nil
	}
	hashed := make([]Draft, 0, len(drafts))
	for _, d := range drafts {
		h, err := r.hash(d)
		if err != nil {
			return false, err
		}
		hashed = append(hashed, h)
	}
	return r.Users.Bootstrap(hashed...)
}

// hash returns the draft with Password moved into PasswordHash. A draft with
// neither is left alone so the service reports the missing password itself, and a
// draft with both is rejected here rather than guessing which one wins.
func (r Registrar) hash(d Draft) (Draft, error) {
	if d.Password == "" {
		return d, nil
	}
	if d.PasswordHash != "" {
		return Draft{}, ErrAmbiguousPassword
	}
	hash, err := r.Password.Hash(d.Password)
	if err != nil {
		return Draft{}, fmt.Errorf("user: hash password for %q: %w", d.LoginID, err)
	}
	d.Password = ""
	d.PasswordHash = hash
	return d, nil
}
