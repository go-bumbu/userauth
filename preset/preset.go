// Package preset wires the library's full GORM setup in one call: the identity
// service and the password service, the user store and every satellite store, over
// one database handle, with the user-delete cascade and the second-factor provider
// already connected.
//
// It lives at the top level because it is the one package that imports everything:
// no service may depend on the others, which is what lets a caller create two
// tables instead of nine, so the convenience constructor has to sit outside them
// all.
//
// Reach for it when you want the library's full feature set on a database. When you
// want a subset, construct the pieces you need directly and skip this package: what
// you never construct never creates a table.
package preset

import (
	"fmt"
	"log/slog"

	"github.com/go-bumbu/userauth"
	changedb "github.com/go-bumbu/userauth/flow/emailchange/store/db"
	patdb "github.com/go-bumbu/userauth/service/pat/store/db"
	"github.com/go-bumbu/userauth/service/password"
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

// Channel labels for the two verification-code stores Full creates. They are part
// of the row key, so changing them orphans outstanding codes.
const (
	ChannelEmail = "email"
	ChannelSMS   = "sms"
)

// Opts configures Full. The zero value is usable and matches every underlying
// default: bcrypt at its default cost, any login-ID format, accounts created
// disabled, and the default page sizes.
type Opts struct {
	// Cost is the bcrypt cost for new password hashes (password.Opts.Cost): 0 uses
	// bcrypt's default, 12 is the recommendation for a new deployment.
	Cost int
	// MinLength is the password policy's minimum length in characters
	// (password.Opts.MinLength); 0 means "non-empty only".
	MinLength int
	// Validators are extra password policy checks — a breach list, character
	// classes — run after the length check.
	Validators []password.Validator

	// UsernameFormat is the login-ID policy: email, plain, or any (the default).
	UsernameFormat userauth.UsernameFormat
	// DefaultEnabled makes accounts created without an explicit flag usable
	// immediately.
	DefaultEnabled bool
	// ListLimit and ListMax are the user listing's default and maximum page size;
	// 0 uses user.DefaultListLimit and user.DefaultListMax.
	ListLimit, ListMax int

	// OnDelete are extra purgers, for tables the consuming application owns. The
	// satellite stores Full creates are registered automatically.
	OnDelete []user.Purger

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
	// Users owns the identity lifecycle and answers userauth.UserGetter and
	// userauth.UserUpdater.
	Users *user.Service
	// Passwords owns hashing, policy, verification and rehash-on-login. It is
	// already wired to write upgraded hashes back through Users.
	Passwords *password.Service
	// Registrar creates accounts from plaintext passwords and answers
	// userauth.UserRegistrar. It is the only thing here that turns a password into
	// a hash.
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

	// Provider answers userauth.SecondFactorProvider over the stores above: TOTP
	// from a confirmed enrolment, email and SMS from the stored flags.
	//
	// It wires email and SMS unconditionally, so a deployment that does not offer
	// every factor should build its own secondfactor.Provider and leave the unwired
	// factors nil — otherwise the first user whose email flag is set will be asked
	// for a factor no registered method can satisfy.
	Provider secondfactor.Provider
}

// Full constructs every store and service over db, migrating each table, and
// registers the satellites as the user-delete cascade.
//
// The satellites are built first so the identity service can register them as
// purgers; the password service is built after it, because it writes upgraded
// hashes back through it.
func Full(db *gorm.DB, opts Opts) (Stores, error) {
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
	purgers := append([]user.Purger{
		totpStore, recoveryStore, patStore, emailCodes, flagStore, emailChanges, sessions,
	}, opts.OnDelete...)

	users, err := user.NewService(userStore, user.Opts{
		UsernameFormat:     opts.UsernameFormat,
		DefaultEnabled:     opts.DefaultEnabled,
		ListLimit:          opts.ListLimit,
		ListMax:            opts.ListMax,
		OnDelete:           purgers,
		OnCredentialChange: []user.SessionRevoker{sessions},
		Logger:             opts.Logger,
	})
	if err != nil {
		return Stores{}, fmt.Errorf("create user service: %w", err)
	}

	passwords, err := password.NewService(password.Opts{
		Cost:       opts.Cost,
		MinLength:  opts.MinLength,
		Validators: opts.Validators,
		Rehash:     users,
		Logger:     opts.Logger,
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
			Email: secondfactor.Flag{Store: flagStore, Factor: userauth.SecondFactorEmail},
			SMS:   secondfactor.Flag{Store: flagStore, Factor: userauth.SecondFactorSMS},
		},
	}, nil
}
