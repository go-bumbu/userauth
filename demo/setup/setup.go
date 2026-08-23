// Package setup is the demo's composition root and the reference wiring for
// the library's full GORM setup: the identity service and the password
// service, the user store and every satellite store, over one database
// handle, with the user-delete cascade and the second-factor provider already
// connected.
//
// It is example code, meant to be copied: a real application wires the same
// pieces itself, keeping only what it uses. No service depends on the others,
// which is what lets a caller create two tables instead of nine — what you
// never construct never creates a table.
package setup

import (
	"fmt"
	"log/slog"

	changedb "github.com/go-bumbu/userauth/flow/emailchange/store/db"
	"github.com/go-bumbu/userauth/service/password"
	patdb "github.com/go-bumbu/userauth/service/pat/store/db"
	recoverydb "github.com/go-bumbu/userauth/service/recoverycodes/store/db"
	"github.com/go-bumbu/userauth/service/secondfactor"
	flagsdb "github.com/go-bumbu/userauth/service/secondfactor/store/db"
	"github.com/go-bumbu/userauth/service/session"
	sessiondb "github.com/go-bumbu/userauth/service/session/store/db"
	totpdb "github.com/go-bumbu/userauth/service/totp/store/db"
	"github.com/go-bumbu/userauth/service/user"
	userdb "github.com/go-bumbu/userauth/service/user/store/db"
	codedb "github.com/go-bumbu/userauth/service/verificationcode/store/db"
	"gorm.io/gorm"
)

// Channel labels for the two verification-code stores New creates. They are part
// of the row key, so changing them orphans outstanding codes.
const (
	ChannelEmail = "email"
	ChannelSMS   = "sms"
)

// Opts configures New with the knobs the demo varies. The underlying services
// take more — password policy, login-ID format, list paging, extra purgers —
// which a real application sets on user.Opts and password.Opts directly.
type Opts struct {
	// Cost is the bcrypt cost for new password hashes (password.Opts.Cost): 0 uses
	// bcrypt's default, 12 is the recommendation for a new deployment.
	Cost int
	// DefaultEnabled makes accounts created without an explicit flag usable
	// immediately.
	DefaultEnabled bool
	// Session is the session-registry policy: the idle and absolute windows,
	// whether sessions renew, the last-seen write throttle and the per-user
	// cap. The zero value takes session's own defaults (1h idle, 24h absolute,
	// no renewal, a 2-minute write throttle, no cap). Logger defaults to
	// Opts.Logger if unset.
	Session session.Opts

	Logger *slog.Logger
}

// Stores is every store and service of the full setup, already wired together.
//
// The concrete store types are exposed rather than the service interfaces: a
// caller needs the concrete store to hand to a service constructor, and hiding it
// behind the interface would only force a type assertion back.
type Stores struct {
	// Users owns the identity lifecycle and answers userauth.UserGetter.
	Users *user.Service
	// Passwords owns hashing, policy, verification and rehash-on-login. It is
	// already wired to write upgraded hashes back through Users.
	Passwords *password.Service
	// Registrar creates accounts from plaintext passwords: it is the only thing
	// here that turns a password into a hash.
	Registrar user.Registrar

	// Sessions is the session registry: list, revoke, revoke-all. Hand it to
	// cookieauth.Cfg.Registry to run the registry flavour. It is already
	// registered as both a delete-cascade purger and a credential-change
	// revoker.
	Sessions *session.Service

	UserStore    *userdb.Store
	SessionStore *sessiondb.Store
	TOTP         *totpdb.Store
	Recovery     *recoverydb.Store
	PATs         *patdb.Store
	EmailCodes   *codedb.Store
	SMSCodes     *codedb.Store
	Flags        *flagsdb.Store
	EmailChanges *changedb.Store

	// Provider reports available second factors over the stores above: TOTP
	// from a confirmed enrolment, email and SMS from the stored flags.
	//
	// It wires email and SMS unconditionally, so a deployment that does not offer
	// every factor should build its own secondfactor.Provider and leave the unwired
	// factors nil — otherwise the first user whose email flag is set will be asked
	// for a factor no registered method can satisfy.
	Provider secondfactor.Provider
}

// New constructs every store and service over db, migrating each table, and
// registers the satellites as the user-delete cascade.
//
// The satellites are built first so the identity service can register them as
// purgers; the password service is built after it, because it writes upgraded
// hashes back through it.
func New(db *gorm.DB, opts Opts) (Stores, error) {
	totpStore, err := totpdb.New(db)
	if err != nil {
		return Stores{}, fmt.Errorf("create totp store: %w", err)
	}
	recoveryStore, err := recoverydb.New(db)
	if err != nil {
		return Stores{}, fmt.Errorf("create recovery code store: %w", err)
	}
	patStore, err := patdb.New(db)
	if err != nil {
		return Stores{}, fmt.Errorf("create pat store: %w", err)
	}
	emailCodes, err := codedb.New(db, ChannelEmail)
	if err != nil {
		return Stores{}, fmt.Errorf("create email code store: %w", err)
	}
	smsCodes, err := codedb.New(db, ChannelSMS)
	if err != nil {
		return Stores{}, fmt.Errorf("create sms code store: %w", err)
	}
	flagStore, err := flagsdb.New(db)
	if err != nil {
		return Stores{}, fmt.Errorf("create second factor flag store: %w", err)
	}
	emailChanges, err := changedb.New(db)
	if err != nil {
		return Stores{}, fmt.Errorf("create pending email change store: %w", err)
	}
	sessionStore, err := sessiondb.New(db)
	if err != nil {
		return Stores{}, fmt.Errorf("create session store: %w", err)
	}
	if opts.Session.Logger == nil {
		opts.Session.Logger = opts.Logger
	}
	sessions, err := session.NewService(sessionStore, opts.Session)
	if err != nil {
		return Stores{}, fmt.Errorf("create session service: %w", err)
	}
	userStore, err := userdb.New(db)
	if err != nil {
		return Stores{}, fmt.Errorf("create user store: %w", err)
	}

	// one code store purges every channel, so listing both would delete twice
	purgers := []user.Purger{
		totpStore, recoveryStore, patStore, emailCodes, flagStore, emailChanges, sessions,
	}

	users, err := user.NewService(userStore, user.Opts{
		DefaultEnabled:     opts.DefaultEnabled,
		OnDelete:           purgers,
		OnCredentialChange: []user.SessionRevoker{sessions},
		Logger:             opts.Logger,
	})
	if err != nil {
		return Stores{}, fmt.Errorf("create user service: %w", err)
	}

	passwords, err := password.NewService(password.Opts{
		Cost:   opts.Cost,
		Rehash: users,
		Logger: opts.Logger,
	})
	if err != nil {
		return Stores{}, fmt.Errorf("create password service: %w", err)
	}

	return Stores{
		Users:        users,
		Passwords:    passwords,
		Registrar:    user.Registrar{Users: users, Password: passwords},
		Sessions:     sessions,
		UserStore:    userStore,
		SessionStore: sessionStore,
		TOTP:         totpStore,
		Recovery:     recoveryStore,
		PATs:         patStore,
		EmailCodes:   emailCodes,
		SMSCodes:     smsCodes,
		Flags:        flagStore,
		EmailChanges: emailChanges,
		Provider: secondfactor.Provider{
			TOTP:  totpStore,
			Email: secondfactor.Flag{Store: flagStore, Factor: secondfactor.KindEmail},
			SMS:   secondfactor.Flag{Store: flagStore, Factor: secondfactor.KindSMS},
		},
	}, nil
}

// SeedAccounts are the demo logins Seed creates; the index page copy refers to
// them, so they must match what the templates advertise.
//
// Email is set only for the email-shaped logins, and is seeded already verified:
// login.CodeMethod delivers codes only to a verified primary address, so the
// email-code example would issue nothing without it.
var SeedAccounts = []struct{ ID, Pw, Email string }{
	{"admin", "admin", ""},
	{"demo", "demo", ""},
	{"admin@example.com", "admin", "admin@example.com"},
	{"demo@example.com", "demo", "demo@example.com"},
}

// Seed registers every SeedAccounts login through the registrar.
func Seed(s Stores) error {
	for _, a := range SeedAccounts {
		// The literal seed list is the trust decision: accounts with an address are seeded verified.
		if _, err := s.Registrar.CreateUser(user.Draft{
			LoginID:              a.ID,
			Password:             a.Pw,
			PrimaryEmail:         a.Email,
			PrimaryEmailVerified: a.Email != "",
		}); err != nil {
			return fmt.Errorf("seed user %s: %w", a.ID, err)
		}
	}
	return nil
}
