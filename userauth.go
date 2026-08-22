package userauth

import (
	"errors"
	"time"
)

type User struct {
	ID                   string // stable canonical identity (e.g. a UUID); never changes for the lifetime of the account
	LoginID              string // current login identifier (username or email); mutable, used only to find the user at login
	HashPw               string // hashed passwd in one of the supported algorithms
	Enabled              bool   // flag if user is enabled
	PrimaryEmail         string // primary email address
	PrimaryEmailVerified bool   // whether primary email has been verified
	BackupEmail          string // backup email address
	BackupEmailVerified  bool   // whether backup email has been verified
}

// UserGetter looks up users. GetUserByLogin is the login entry point (the
// identifier the user typed); GetUser is the canonical lookup used everywhere
// after that — sessions, verifiers and stores all key on User.ID.
type UserGetter interface {
	GetUser(id string) (User, error)
	GetUserByLogin(loginID string) (User, error)
}

// TOTPData is a user's authenticator-app state as a read-only store reports it.
// Stores that own an enrolment lifecycle do not use this: they persist through
// service/totp.Store and the service owns generation, confirmation, and
// encryption at rest.
type TOTPData struct {
	Enabled bool
	Secret  string // the shared secret for TOTP generation
}

// SecondFactor is a kind of second factor that can be required at login.
type SecondFactor string

const (
	SecondFactorTOTP  SecondFactor = "totp"
	SecondFactorEmail SecondFactor = "email"
	SecondFactorSMS   SecondFactor = "sms"
)

// ErrUserNotFound is thrown when a user is not found
var ErrUserNotFound = errors.New("user not found")

// ErrUserDisabled is thrown when a user is not enabled
var ErrUserDisabled = errors.New("user is not enabled")

// Session is a server-side session record as consumers see it, returned by a
// session registry and by auth/cookieauth. The ID is safe to render and to log:
// it is the digest of the session identifier, not the value in the cookie.
//
// It lives in the root because auth/cookieauth and service/session both need it
// and neither may import the other.
type Session struct {
	ID                string
	UserID            string
	CreatedAt         time.Time
	LastSeenAt        time.Time
	IdleExpiresAt     time.Time // moves forward on activity when Renew is set
	AbsoluteExpiresAt time.Time // never moves; forces re-login
	Renew             bool
}
