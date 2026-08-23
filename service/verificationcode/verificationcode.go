// Package verificationcode owns one-time verification code policy: numeric
// code generation, SHA-256 hashing, expiry, and opinionated defaults.
// Persistence is delegated to a CodeStore (implementations under store/);
// sending the code to the user is delegated to a Deliverer (implementations
// under deliver/).
package verificationcode

import (
	"context"
	"errors"
	"time"

	"github.com/go-bumbu/userauth/internal/hashutil"
)

// Outcome is a ConsumeCode result. Only three cases exist because only two
// user actions exist: retry the same code (a typo) or request a new one.
// The zero value is NoCode on purpose: a store that errors can never be
// misread as having consumed a code.
type Outcome int

const (
	// NoCode: nothing usable — the code is absent, expired, or the wrong
	// guess just exhausted the attempt budget. The user's next step is to
	// request a new code.
	NoCode Outcome = iota
	// Mismatch: wrong hash; the code stays live (until maxAttempts), so the
	// user may retry.
	Mismatch
	// Consumed: the hash matched a live code, which is now deleted.
	Consumed
)

// CodeStore persists hashed one-time codes and consumes them atomically.
// Implementations are pure persistence: they never generate or hash codes,
// and they never decide the attempt limit — they only count.
type CodeStore interface {
	// StoreCode saves the hash for userID, replacing any previous code (and
	// its attempt count).
	StoreCode(userID, hash string, expiresAt time.Time) error
	// ConsumeCode atomically checks for a non-expired matching hash and, on
	// a match, deletes it (one-time use) and reports Consumed. A wrong hash
	// costs one attempt and reports Mismatch; when maxAttempts is reached the
	// code is deleted and the guess reports NoCode (the code is gone), so a
	// stored code can never be guessed by exhausting its keyspace. Absent and
	// expired codes report NoCode. The caller must ensure maxAttempts >= 1
	// (NewService clamps it, so no store receives less through the service).
	ConsumeCode(userID, hash string, maxAttempts int) (Outcome, error)
}

// CodeVerifier verifies a one-time code at login (email, SMS, …).
type CodeVerifier interface {
	Verify(userID, code string) (bool, error)
}

// Deliverer sends a verification code to a recipient. The interface is
// transport-agnostic: implementations decide how to format and deliver the
// message (email, SMS, file, Slack, etc.).
type Deliverer interface {
	Deliver(ctx context.Context, to string, code string, expiresAt time.Time) error
}

const (
	defaultCodeLength  = 6
	defaultCodeExpiry  = 10 * time.Minute
	defaultMaxAttempts = 5
)

// Service owns one-time code policy: generation, SHA-256 hashing, expiry,
// the wrong-guess attempt limit, and opinionated defaults. Persistence is
// delegated to a CodeStore.
type Service struct {
	store       CodeStore
	codeLen     int
	expiry      time.Duration
	maxAttempts int
}

// Opts configures a Service. Zero-valued fields fall back to the package
// defaults (length 6, 10-minute expiry, 5 attempts).
type Opts struct {
	CodeLength int
	Expiry     time.Duration
	// MaxAttempts bounds wrong guesses per issued code; when reached the
	// code is invalidated. Codes are short (10^CodeLength keyspace), so an
	// attempt cap is what makes them non-brute-forceable — it cannot be
	// disabled, only sized.
	MaxAttempts int
}

// NewService wires the service to a CodeStore and applies the opinionated
// defaults for any zero-valued option.
func NewService(store CodeStore, opts Opts) *Service {
	if opts.CodeLength <= 0 {
		opts.CodeLength = defaultCodeLength
	}
	if opts.Expiry <= 0 {
		opts.Expiry = defaultCodeExpiry
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = defaultMaxAttempts
	}
	return &Service{store: store, codeLen: opts.CodeLength, expiry: opts.Expiry, maxAttempts: opts.MaxAttempts}
}

// Generate creates a numeric code, hashes it (SHA-256), stores the hash, and
// returns the plaintext code and its expiry for the caller to deliver.
func (s *Service) Generate(userID string) (code string, expiresAt time.Time, err error) {
	code, err = hashutil.GenerateNumericCode(s.codeLen)
	if err != nil {
		return "", time.Time{}, err
	}
	expiresAt = time.Now().UTC().Add(s.expiry)
	if err = s.store.StoreCode(userID, hashutil.HashCodeSHA256(code), expiresAt); err != nil {
		return "", time.Time{}, err
	}
	return code, expiresAt, nil
}

// Verify hashes the submitted code and asks the store to consume a match.
// Wrong guesses count against the code's attempt limit; once exhausted the
// code is invalidated and the user must request a new one. It implements
// CodeVerifier.
//
// Every failure is one collapsed false: Verify is the login-facing flavour,
// where a uniform failure is what keeps transports enumeration-safe. Use
// Consume where the caller is already authenticated and must branch.
func (s *Service) Verify(userID, code string) (bool, error) {
	out, err := s.store.ConsumeCode(userID, hashutil.HashCodeSHA256(code), s.maxAttempts)
	return out == Consumed, err
}

// ErrCodeMismatch reports a wrong code that is still live: the user may have
// mistyped and can retry against the same code.
var ErrCodeMismatch = errors.New("verificationcode: code mismatch")

// ErrNoCode reports that no usable code exists: never issued, expired, or the
// attempt budget is exhausted. The one action left is requesting a new code.
// The cases are one answer on purpose — they differ in mechanism, not in what
// the user does next.
var ErrNoCode = errors.New("verificationcode: no usable code")

// Consume is the self-service flavour of Verify, for flows whose caller is
// already authenticated (email change, password reset): nil means the code
// was consumed; ErrCodeMismatch means "wrong code, retry"; ErrNoCode means
// "request a new one". Any other error is a store failure. Do not use it on a
// login path — there the distinction is an oracle, use Verify.
func (s *Service) Consume(userID, code string) error {
	out, err := s.store.ConsumeCode(userID, hashutil.HashCodeSHA256(code), s.maxAttempts)
	if err != nil {
		return err
	}
	switch out {
	case Consumed:
		return nil
	case Mismatch:
		return ErrCodeMismatch
	default:
		return ErrNoCode
	}
}
