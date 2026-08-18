package userauth

import (
	"errors"
	"fmt"
	"net/mail"
	"strconv"
	"strings"
	"time"
)

// UsernameFormat is the policy for allowed login identifier format (e.g. email-only or plain).
type UsernameFormat int8

const (
	UsernameFormatAny   UsernameFormat = 0 // any value
	UsernameFormatEmail UsernameFormat = 1 // must be valid email
	UsernameFormatPlain UsernameFormat = 2 // must not be email
)

// String returns the API string for the format ("any", "email", "plain").
func (f UsernameFormat) String() string {
	switch f {
	case UsernameFormatEmail:
		return "email"
	case UsernameFormatPlain:
		return "plain"
	default:
		return "any"
	}
}

// ParseUsernameFormat parses config string into UsernameFormat. Accepts "any", "email", "plain" (case-insensitive) or "0", "1", "2".
func ParseUsernameFormat(s string) UsernameFormat {
	s = strings.TrimSpace(strings.ToLower(s))
	switch s {
	case "email", "1":
		return UsernameFormatEmail
	case "plain", "2":
		return UsernameFormatPlain
	case "any", "0", "":
		return UsernameFormatAny
	default:
		if n, err := strconv.ParseInt(s, 10, 8); err == nil && n >= 0 && n <= 2 {
			return UsernameFormat(n)
		}
		return UsernameFormatAny
	}
}

// ValidateLoginID returns an error if loginID does not conform to the format (e.g. email-only or must not be email).
func ValidateLoginID(loginID string, format UsernameFormat) error {
	switch format {
	case UsernameFormatEmail:
		_, err := mail.ParseAddress(loginID)
		if err != nil {
			return fmt.Errorf("username must be a valid email address")
		}
	case UsernameFormatPlain:
		if strings.Contains(loginID, "@") {
			return fmt.Errorf("username must not be an email address")
		}
	default:
		// Any or unknown: no restriction
	}
	return nil
}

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

// SecondFactorProvider returns the list of second factors enabled for a user.
// loginflow policies use this to decide whether a second factor is required.
type SecondFactorProvider interface {
	AvailableSecondFactors(userID string) ([]SecondFactor, error)
}

// TOTPGetter is the read-only interface for TOTP 2FA (authenticator app),
// implemented by stores whose secrets are provisioned out of band (e.g.
// userstore/staticusers). Wrap one in totp.FromGetter to use it as a login
// factor; stores with an enrolment lifecycle go through service/totp instead.
type TOTPGetter interface {
	GetTOTP(userID string) (TOTPData, error)
}

// RecoveryCodeVerifier verifies a recovery code at login, consuming it on
// success. Separate from TOTP: recovery codes can back any primary factor.
// *recoverycodes.Service implements it.
type RecoveryCodeVerifier interface {
	VerifyRecoveryCode(userID, code string) (bool, error)
}

// UserRegistrar can create new users. When the user store implements this, registration (e.g. POST /register) can be offered.
type UserRegistrar interface {
	Create(id string, pw string) error
}

// UserUpdater can update user fields (email, enabled state). Stores that support
// user profile management implement this.
type UserUpdater interface {
	SetPrimaryEmail(userID, email string) error
	SetPrimaryEmailVerified(userID string, verified bool) error
	SetEnabled(userID string, enabled bool) error
}

// The write side of TOTP and recovery codes is not a store interface: enrolment
// and code issuance are policy (secret generation, confirmation, hashing, how
// many codes a user gets), so they live in service/totp and
// service/recoverycodes, each with its own persistence interface.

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
