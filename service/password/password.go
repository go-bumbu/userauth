// Package password owns password policy and crypto: which algorithm and cost a
// new hash gets, whether a plaintext password is acceptable, whether a plaintext
// matches a stored hash, and when a stored hash is too weak and should be
// replaced. Nothing else in the library picks a cost.
//
// It has no store. A password is a field of a user, so persistence belongs to
// whoever owns the user record; the only write this service performs is the
// optional in-place upgrade of a hash it has just verified (see HashUpgrader).
//
// Brute-force protection is deliberately not in this package: the backoff that
// makes a guessable password expensive to guess is shared with the other
// credential checks in service/throttle, applied by the login engine and by
// auth/basicauth.
package password

import (
	"fmt"
	"log/slog"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

// maxPasswordBytes is bcrypt's input limit. Longer input is rejected rather
// than truncated: silently ignoring everything past the 72nd byte makes two
// different passwords interchangeable.
const maxPasswordBytes = 72

// PolicyError is a rejected plaintext password. Msg is written for the end
// user, so transports can render it directly — it is the same shape as
// register.ValidationError, which is what the register flow turns it into.
type PolicyError struct {
	Msg string
}

func (e *PolicyError) Error() string { return e.Msg }

// Validator is an extra policy check on a plaintext password, run after the
// built-in length checks. This is where a breach-list lookup, a character-class
// rule or a dictionary goes; the library ships none. Return a *PolicyError so
// the message reaches the user.
//
// The method name matches register.PasswordValidator, so a Validator can also
// be handed straight to the register flow.
type Validator interface {
	ValidatePassword(pw string) error
}

// ValidatorFunc adapts a function to the Validator interface.
type ValidatorFunc func(pw string) error

// ValidatePassword implements Validator.
func (f ValidatorFunc) ValidatePassword(pw string) error { return f(pw) }

// Service owns password policy and crypto. Construct it with NewService.
type Service struct {
	cost       int
	minLength  int
	validators []Validator
	rehash     HashUpgrader
	logger     *slog.Logger
}

// Opts configures a Service. The zero value is usable and behaves like the
// library did before this service existed: bcrypt at its default cost, and no
// policy beyond "not empty".
type Opts struct {
	// Cost is the bcrypt cost for new hashes. 0 uses bcrypt.DefaultCost (10),
	// which is what the library hashed at before this service existed; 12 is
	// the recommended value for a new deployment. A value outside
	// bcrypt.MinCost..MaxCost is a construction error rather than a silent
	// clamp: a typo in a security setting nobody would notice is worse than a
	// refusal to start.
	Cost int

	// MinLength rejects short passwords, counted in characters rather than
	// bytes. 0 means "non-empty only", which is what register.Flow enforced by
	// default before this service existed, so raising it is a policy change an
	// operator makes deliberately.
	MinLength int

	// Validators run after the built-in checks, in order, and the first error
	// wins.
	Validators []Validator

	// Rehash persists an upgraded hash after a successful Verify whose stored
	// hash was cheaper than Cost. Optional: with no upgrader, Verify still
	// reports the upgrade through its result so a caller can persist it itself.
	// *user.Service satisfies it via UpgradePasswordHash — deliberately not via
	// SetPasswordHash, which means "the credential changed".
	Rehash HashUpgrader

	// Logger reports failed hash upgrades, which are otherwise invisible: they
	// do not fail the verification they belong to. Defaults to a discard
	// handler.
	Logger *slog.Logger
}

// NewService validates the options and applies the defaults.
func NewService(opts Opts) (*Service, error) {
	cost := opts.Cost
	if cost == 0 {
		cost = bcrypt.DefaultCost
	}
	if cost < bcrypt.MinCost || cost > bcrypt.MaxCost {
		return nil, fmt.Errorf("password: cost %d is outside the usable range %d..%d",
			opts.Cost, bcrypt.MinCost, bcrypt.MaxCost)
	}
	if opts.MinLength < 0 {
		return nil, fmt.Errorf("password: minimum length cannot be negative, got %d", opts.MinLength)
	}
	if opts.MinLength > maxPasswordBytes {
		return nil, fmt.Errorf("password: minimum length %d cannot exceed the %d bytes bcrypt accepts",
			opts.MinLength, maxPasswordBytes)
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Service{
		cost:       cost,
		minLength:  opts.MinLength,
		validators: opts.Validators,
		rehash:     opts.Rehash,
		logger:     logger,
	}, nil
}

// Hash returns the hash to store for a plaintext password.
//
// It does not run the policy: ValidatePassword is a separate call so a
// transport can reject a bad password with a message of its own before anything
// is hashed. What Hash does reject is input bcrypt cannot represent — empty, or
// longer than 72 bytes — and it reports those as a *PolicyError, because they
// are the caller's input rather than a failure of this service.
func (s *Service) Hash(plaintext string) (string, error) {
	if err := s.checkLimits(plaintext); err != nil {
		return "", err
	}
	hashed, err := bcrypt.GenerateFromPassword([]byte(plaintext), s.cost)
	if err != nil {
		return "", fmt.Errorf("password: hash: %w", err)
	}
	return string(hashed), nil
}

// ValidatePassword reports whether the plaintext is acceptable, returning a
// *PolicyError whose message is written for the end user. It implements
// Validator, and satisfies register.PasswordValidator implicitly so that policy
// and hashing can come from the same object.
func (s *Service) ValidatePassword(pw string) error {
	if err := s.checkLimits(pw); err != nil {
		return err
	}
	if s.minLength > 0 && utf8.RuneCountInString(pw) < s.minLength {
		return &PolicyError{Msg: fmt.Sprintf("password must be at least %d characters long", s.minLength)}
	}
	for _, v := range s.validators {
		if err := v.ValidatePassword(pw); err != nil {
			return err
		}
	}
	return nil
}

// checkLimits enforces what bcrypt itself can handle. Length is counted in
// bytes here and in characters in ValidatePassword on purpose: the limit is
// bcrypt's and is a byte count, while a minimum is a promise to the user about
// how much they had to type.
func (s *Service) checkLimits(pw string) error {
	if pw == "" {
		return &PolicyError{Msg: "password cannot be empty"}
	}
	if len(pw) > maxPasswordBytes {
		return &PolicyError{Msg: fmt.Sprintf("password must be at most %d bytes long", maxPasswordBytes)}
	}
	return nil
}

// Cost reports the bcrypt cost this service hashes at. Exposed so a consumer can
// log or display what it is configured for; nothing in the library branches on it.
func (s *Service) Cost() int { return s.cost }
