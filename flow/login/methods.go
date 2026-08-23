package login

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/service/password"
	totpsvc "github.com/go-bumbu/userauth/service/totp"
	"github.com/go-bumbu/userauth/service/verificationcode"
)

// Well-known method IDs. Policies and transports refer to methods by these
// strings; custom methods may introduce their own.
const (
	MethodPassword = "password"
	MethodTOTP     = "totp"
	MethodEmail    = "email"
	MethodSMS      = "sms"
	MethodRecovery = "recovery"
)

// Method verifies a single login factor.
//
// Verify must return (false, nil) for wrong input and reserve errors for
// internal failures — the engine maps errors to 5xx-shaped results, never to
// "try again".
type Method interface {
	ID() string
	Verify(userID, input string) (bool, error)
}

// Initiator is the optional issuance side of a deliverable factor: generate a
// code, persist it, deliver it. Methods that need a prior server action
// (email, SMS) implement it; password and TOTP do not.
type Initiator interface {
	Initiate(ctx context.Context, user userauth.User) error
}

// --- password ---

// PasswordVerifier checks a plaintext password against a user's stored hash.
// *password.Service implements it, and owns what a hash is worth: the algorithm,
// the cost, and the upgrade of a hash that is weaker than the deployment wants.
// The interface is declared here so this engine consumes a capability rather
// than a hashing algorithm.
type PasswordVerifier interface {
	Verify(user userauth.User, plaintext string) (bool, error)
}

// PasswordMethod verifies the stored password hash. It reuses the same user
// lookup as the engine; the engine has already established that the user
// exists and is enabled, and hands over the canonical user ID.
//
// Password is required. There is deliberately no fallback to a default cost:
// a method that hashes or verifies on its own is how the library ended up with
// two costs that could not be kept in step.
type PasswordMethod struct {
	Users    userauth.UserGetter
	Password PasswordVerifier
	// Logger reports stored hashes that cannot be checked at all. Those are an
	// operator problem that this method otherwise hides, because it reports them
	// to the engine as a failed login. Defaults to a discard handler.
	Logger *slog.Logger
}

func (m PasswordMethod) ID() string { return MethodPassword }

func (m PasswordMethod) Verify(userID, input string) (bool, error) {
	if m.Users == nil || m.Password == nil {
		return false, errors.New("login: PasswordMethod requires both Users and Password")
	}
	user, err := m.Users.GetUser(userID)
	if err != nil {
		if errors.Is(err, userauth.ErrUserNotFound) {
			return false, nil
		}
		return false, err
	}
	ok, err := m.Password.Verify(user, input)
	if err != nil {
		if errors.Is(err, password.ErrUnusableHash) {
			// a hash nobody can check is a credential this user cannot satisfy,
			// so the login fails rather than 500s — but it is a broken account
			// record, not a wrong password, and it has to be visible somewhere
			m.logger().Warn("login: stored password hash is unusable", "user", userID, "error", err)
			return false, nil
		}
		return false, err
	}
	return ok, nil
}

func (m PasswordMethod) logger() *slog.Logger {
	if m.Logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return m.Logger
}

// --- totp ---

// TOTPFactor is the authenticator-app factor this engine consumes; alias of
// service/totp.Verifier, implemented by *totp.Service.
type TOTPFactor = totpsvc.Verifier

// TOTPMethod verifies an authenticator-app code. Code validation and enrolment
// state live in service/totp; this type only adds the throttle.
//
// Throttle should always be set outside of tests: TOTP codes are 6 digits, so
// without verifier-side throttling the keyspace is brute-forceable within a
// code's validity window (RFC 6238 §5.2 requires the throttle).
type TOTPMethod struct {
	TOTP     TOTPFactor
	Throttle *Throttle
}

func (m TOTPMethod) ID() string { return MethodTOTP }

func (m TOTPMethod) Verify(userID, input string) (bool, error) {
	// the enrolment check happens inside the verifier, so a user without TOTP
	// costs no throttle budget
	enabled, err := m.TOTP.Enabled(userID)
	if err != nil {
		return false, err
	}
	if !enabled {
		return false, nil
	}
	return throttled(m.Throttle, userID, MethodTOTP, func() (bool, error) {
		return m.TOTP.Verify(userID, input)
	})
}

// --- recovery ---

// RecoveryCodeVerifier verifies a recovery code at login, consuming it on
// success. Separate from TOTP: recovery codes can back any primary factor.
type RecoveryCodeVerifier interface {
	VerifyRecoveryCode(userID, code string) (bool, error)
}

// RecoveryMethod verifies a single-use recovery code. Throttle should be set
// outside of tests: recovery codes are a small fixed set of short strings.
type RecoveryMethod struct {
	Codes    RecoveryCodeVerifier
	Throttle *Throttle
}

func (m RecoveryMethod) ID() string { return MethodRecovery }

func (m RecoveryMethod) Verify(userID, input string) (bool, error) {
	return throttled(m.Throttle, userID, MethodRecovery, func() (bool, error) {
		return m.Codes.VerifyRecoveryCode(userID, input)
	})
}

// throttled runs verify under the throttle: a delayed attempt is rejected as
// a credential failure without invoking the verifier, a wrong guess is
// recorded, and a correct one clears the failure state. A nil throttle runs
// the verifier directly.
func throttled(t *Throttle, userID, method string, verify func() (bool, error)) (bool, error) {
	if t == nil {
		return verify()
	}
	// the retry-after is deliberately dropped: a delayed attempt must look
	// exactly like a wrong credential
	allowed, _, err := t.Allow(userID, method)
	if err != nil {
		return false, err
	}
	if !allowed {
		return false, nil
	}
	ok, err := verify()
	if err != nil {
		return false, err
	}
	if !ok {
		if err := t.Fail(userID, method); err != nil {
			return false, err
		}
		return false, nil
	}
	if err := t.Success(userID, method); err != nil {
		return false, err
	}
	return true, nil
}

// --- delivered one-time codes (email, sms) ---

// CodeIssuer generates and persists a one-time code for a user.
// *verificationcode.Service satisfies this.
type CodeIssuer interface {
	Generate(userID string) (code string, expiresAt time.Time, err error)
}

// CodeMethod is a delivered one-time-code factor (email or SMS). It verifies
// via a verificationcode.CodeVerifier and initiates by generating a code and
// handing it to a Deliverer.
type CodeMethod struct {
	MethodID string // MethodEmail, MethodSMS, or a custom ID
	Verifier verificationcode.CodeVerifier
	Issuer   CodeIssuer
	Deliver  verificationcode.Deliverer
	// Recipient resolves the delivery address for a user (e.g. a phone number
	// for SMS). When nil, the user's verified primary email is used, and a user
	// without one gets no code. Returning "" means the same thing. To keep the
	// pre-2026-08-23 behaviour of delivering to the login ID, set this
	// explicitly: func(u userauth.User) string { return u.LoginID }.
	Recipient func(userauth.User) string
}

func (m CodeMethod) ID() string { return m.MethodID }

func (m CodeMethod) Verify(userID, input string) (bool, error) {
	return m.Verifier.Verify(userID, input)
}

// errNoRecipient reports that no usable delivery address could be resolved for
// the user: no verified primary email, and no Recipient hook that returned one.
//
// It stays unexported. The only consumer that branches on it is Flow.Initiate,
// which logs it at Debug — a user with no verified address is an expected state,
// not a failure — and still returns nil, so the client cannot distinguish it
// from any other silently-skipped case.
var errNoRecipient = errors.New("login: no verified delivery address for the user")

// Initiate generates, stores and delivers a fresh code. It implements
// Initiator; the engine only calls it for known, enabled users. The code is
// keyed by the canonical user ID; delivery goes to the resolved recipient.
//
// The recipient is resolved before the code is generated, deliberately: a fresh
// code replaces any live one and resets its attempt count, so a user with no
// deliverable address must not cost them the code they are already holding.
func (m CodeMethod) Initiate(ctx context.Context, user userauth.User) error {
	to, err := m.recipient(user)
	if err != nil {
		return err
	}
	code, expiresAt, err := m.Issuer.Generate(user.ID)
	if err != nil {
		return err
	}
	return m.Deliver.Deliver(ctx, to, code, expiresAt)
}

// recipient resolves the delivery address, or errNoRecipient.
//
// Only a *verified* primary email is used. An unverified address is one nobody
// has proven control of, so delivering a login or second-factor code to it would
// make the address a credential channel that any path able to set it could
// redirect. There is deliberately no LoginID fallback: see the migration note.
func (m CodeMethod) recipient(user userauth.User) (string, error) {
	if m.Recipient != nil {
		if to := m.Recipient(user); to != "" {
			return to, nil
		}
		return "", errNoRecipient
	}
	if user.PrimaryEmail != "" && user.PrimaryEmailVerified {
		return user.PrimaryEmail, nil
	}
	return "", errNoRecipient
}

// EmailCodeMethod wires a CodeMethod for the common email case, using the
// verification code service as both issuer and verifier.
func EmailCodeMethod(codes *verificationcode.Service, deliver verificationcode.Deliverer) CodeMethod {
	return CodeMethod{MethodID: MethodEmail, Verifier: codes, Issuer: codes, Deliver: deliver}
}
