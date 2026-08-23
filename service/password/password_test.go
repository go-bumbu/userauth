package password_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/go-bumbu/userauth/service/password"
	"golang.org/x/crypto/bcrypt"
)

// goodInput is the plaintext used wherever the value itself does not matter.
const goodInput = "correct horse battery staple"

func TestNewService(t *testing.T) {
	tests := map[string]struct {
		opts     password.Opts
		wantErr  bool
		wantCost int
	}{
		"zero cost falls back to the bcrypt default": {
			opts:     password.Opts{},
			wantCost: bcrypt.DefaultCost,
		},
		"explicit cost is kept": {
			opts:     password.Opts{Cost: 6},
			wantCost: 6,
		},
		"cost below the bcrypt minimum is rejected": {
			opts:    password.Opts{Cost: 3},
			wantErr: true,
		},
		"cost above the bcrypt maximum is rejected": {
			opts:    password.Opts{Cost: 40},
			wantErr: true,
		},
		"negative minimum length is rejected": {
			opts:    password.Opts{Cost: 4, MinLength: -1},
			wantErr: true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			svc, err := password.NewService(tc.opts)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NewService(%+v): want error, got nil", tc.opts)
				}
				return
			}
			if err != nil {
				t.Fatalf("NewService(%+v): %v", tc.opts, err)
			}

			// the configured cost is only observable through a hash
			hash, err := svc.Hash(goodInput)
			if err != nil {
				t.Fatalf("Hash: %v", err)
			}
			gotCost, err := bcrypt.Cost([]byte(hash))
			if err != nil {
				t.Fatalf("bcrypt.Cost: %v", err)
			}
			if gotCost != tc.wantCost {
				t.Errorf("hash cost = %d, want %d", gotCost, tc.wantCost)
			}
		})
	}
}

func TestNewServiceWithoutALoggerDoesNotPanic(t *testing.T) {
	svc, err := password.NewService(password.Opts{Cost: bcrypt.MinCost, Rehash: &fakeSetter{err: errors.New("boom")}})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	// the rehash path is the only one that logs; a failing setter walks it
	user := userWithHash(t, goodInput, bcrypt.MinCost)
	if _, err := svc.Verify(user, goodInput); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestHash(t *testing.T) {
	svc := newService(t, password.Opts{Cost: 6})

	first, err := svc.Hash(goodInput)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	second, err := svc.Hash(goodInput)
	if err != nil {
		t.Fatalf("Hash again: %v", err)
	}
	if first == second {
		t.Error("two hashes of the same password are identical; the salt is not random")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(first), []byte(goodInput)); err != nil {
		t.Errorf("produced hash does not verify: %v", err)
	}
}

func TestHashRejectsWhatItCannotHash(t *testing.T) {
	svc := newService(t, password.Opts{Cost: bcrypt.MinCost})

	tests := map[string]string{
		"empty":                     "",
		"longer than bcrypt allows": strings.Repeat("a", 73),
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := svc.Hash(input)
			var policyErr *password.PolicyError
			if !errors.As(err, &policyErr) {
				t.Fatalf("Hash(%d bytes): err = %v, want *password.PolicyError", len(input), err)
			}
			if policyErr.Msg == "" {
				t.Error("PolicyError carries no message for the end user")
			}
		})
	}
}

func TestValidatePassword(t *testing.T) {
	tests := map[string]struct {
		opts    password.Opts
		input   string
		wantErr bool
	}{
		"empty is always rejected": {
			opts:    password.Opts{Cost: bcrypt.MinCost},
			input:   "",
			wantErr: true,
		},
		"no minimum accepts any non-empty password": {
			opts:  password.Opts{Cost: bcrypt.MinCost},
			input: "x",
		},
		"below the minimum is rejected": {
			opts:    password.Opts{Cost: bcrypt.MinCost, MinLength: 8},
			input:   "short",
			wantErr: true,
		},
		"at the minimum is accepted": {
			opts:  password.Opts{Cost: bcrypt.MinCost, MinLength: 8},
			input: "12345678",
		},
		"the minimum counts characters, not bytes": {
			opts:  password.Opts{Cost: bcrypt.MinCost, MinLength: 8},
			input: "ñññññññññ", // 9 characters, 18 bytes
		},
		"longer than bcrypt allows is rejected": {
			opts:    password.Opts{Cost: bcrypt.MinCost},
			input:   strings.Repeat("a", 73),
			wantErr: true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			err := newService(t, tc.opts).ValidatePassword(tc.input)
			if tc.wantErr {
				var policyErr *password.PolicyError
				if !errors.As(err, &policyErr) {
					t.Fatalf("ValidatePassword(%q): err = %v, want *password.PolicyError", tc.input, err)
				}
				return
			}
			if err != nil {
				t.Errorf("ValidatePassword(%q): %v", tc.input, err)
			}
		})
	}
}

func TestValidatePasswordRunsValidatorsInOrderAndTheFirstErrorWins(t *testing.T) {
	var ran []string
	svc := newService(t, password.Opts{
		Cost: bcrypt.MinCost,
		Validators: []password.Validator{
			password.ValidatorFunc(func(string) error {
				ran = append(ran, "first")
				return nil
			}),
			password.ValidatorFunc(func(string) error {
				ran = append(ran, "second")
				return &password.PolicyError{Msg: "this password is in a breach list"}
			}),
			password.ValidatorFunc(func(string) error {
				ran = append(ran, "third")
				return &password.PolicyError{Msg: "never reached"}
			}),
		},
	})

	err := svc.ValidatePassword(goodInput)
	if err == nil {
		t.Fatal("ValidatePassword: want the second validator's error, got nil")
	}
	if err.Error() != "this password is in a breach list" {
		t.Errorf("error = %q, want the second validator's message verbatim", err.Error())
	}
	if strings.Join(ran, ",") != "first,second" {
		t.Errorf("validators ran = %v, want [first second]: they must run in order and stop at the first error", ran)
	}
}

func TestValidatePasswordBuiltInChecksRunBeforeValidators(t *testing.T) {
	// a validator that talks to a breach API should never see a password the
	// service was always going to reject
	called := false
	svc := newService(t, password.Opts{
		Cost:      bcrypt.MinCost,
		MinLength: 8,
		Validators: []password.Validator{password.ValidatorFunc(func(string) error {
			called = true
			return nil
		})},
	})

	if err := svc.ValidatePassword("short"); err == nil {
		t.Fatal("ValidatePassword: want a length error, got nil")
	}
	if called {
		t.Error("validator ran for a password the length check already rejected")
	}
}

// ServiceSatisfiesTheRegisterValidator documents the seam that keeps hashing and
// policy in one object: flow/register declares this interface and *Service
// satisfies it implicitly.
func TestServiceSatisfiesTheRegisterValidatorShape(t *testing.T) {
	var v interface{ ValidatePassword(pw string) error } = newService(t, password.Opts{Cost: bcrypt.MinCost})
	if err := v.ValidatePassword(goodInput); err != nil {
		t.Errorf("ValidatePassword through the interface: %v", err)
	}
}

func newService(t *testing.T, opts password.Opts) *password.Service {
	t.Helper()
	svc, err := password.NewService(opts)
	if err != nil {
		t.Fatalf("NewService(%+v): %v", opts, err)
	}
	return svc
}
