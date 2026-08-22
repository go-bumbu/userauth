package userauth

import (
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestCheckHash(t *testing.T) {
	tcs := []struct {
		name string
		in   string
		hash string
	}{
		{
			name: "bcrypt",
			in:   "demo",
			hash: "$2y$10$ats.g6F4WE1rSeHFqjTIvOArZ7QwQet14gm.g89iRSR7VsrFZDSJq",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {

			got, err := VerifyPassword(tc.in, tc.hash)
			if err != nil {
				t.Fatal(err)
			}

			if diff := cmp.Diff(got, true); diff != "" {
				t.Errorf("expec hash to be valid")
			}
		})
	}
}
func TestCheckHashErrs(t *testing.T) {
	tcs := []struct {
		name string
		in   string
		hash string
		err  string
	}{
		{
			name: "plaintext",
			in:   "demo",
			hash: "demo",
			err:  "unknown crypto algorithm",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := VerifyPassword(tc.in, tc.hash)

			if diff := cmp.Diff(err.Error(), tc.err); diff != "" {
				t.Errorf("unexpected error: \n%s", diff)
			}
			if !errors.Is(err, ErrUnknownAlgorithm) {
				t.Errorf("expected error to match ErrUnknownAlgorithm")
			}
		})
	}
}

func TestHashPasswordRoundTrip(t *testing.T) {
	hash, err := HashPassword("demo")
	if err != nil {
		t.Fatal(err)
	}
	ok, err := VerifyPassword("demo", hash)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Errorf("expected hashed password to verify")
	}
	ok, err = VerifyPassword("wrong", hash)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Errorf("expected wrong password to not verify")
	}

	if got := MustHashPassword("demo"); got == "" {
		t.Errorf("expected MustHashPassword to return a hash")
	}
}
