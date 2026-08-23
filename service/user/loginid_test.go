package user_test

import (
	"testing"

	"github.com/go-bumbu/userauth/service/user"
	"github.com/google/go-cmp/cmp"
)

func TestLoginIDFormatString(t *testing.T) {
	tcs := []struct {
		name   string
		format user.LoginIDFormat
		want   string
	}{
		{name: "any", format: user.LoginIDAny, want: "any"},
		{name: "email", format: user.LoginIDEmail, want: "email"},
		{name: "plain", format: user.LoginIDPlain, want: "plain"},
		{name: "unknown value falls back to any", format: user.LoginIDFormat(42), want: "any"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if diff := cmp.Diff(tc.want, tc.format.String()); diff != "" {
				t.Errorf("String() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestParseLoginIDFormat(t *testing.T) {
	tcs := []struct {
		name  string
		input string
		want  user.LoginIDFormat
	}{
		{name: "email", input: "email", want: user.LoginIDEmail},
		{name: "email numeric", input: "1", want: user.LoginIDEmail},
		{name: "plain", input: "plain", want: user.LoginIDPlain},
		{name: "plain numeric", input: "2", want: user.LoginIDPlain},
		{name: "any", input: "any", want: user.LoginIDAny},
		{name: "any numeric", input: "0", want: user.LoginIDAny},
		{name: "empty string", input: "", want: user.LoginIDAny},
		{name: "case insensitive", input: "EMAIL", want: user.LoginIDEmail},
		{name: "mixed case", input: "Plain", want: user.LoginIDPlain},
		{name: "surrounding whitespace", input: "  email  ", want: user.LoginIDEmail},
		{name: "numeric with leading zero", input: "01", want: user.LoginIDEmail},
		{name: "numeric out of range", input: "5", want: user.LoginIDAny},
		{name: "negative numeric", input: "-1", want: user.LoginIDAny},
		{name: "unknown string falls back to any", input: "bogus", want: user.LoginIDAny},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got := user.ParseLoginIDFormat(tc.input); got != tc.want {
				t.Errorf("ParseLoginIDFormat(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestLoginIDFormatValidate(t *testing.T) {
	tcs := []struct {
		name    string
		format  user.LoginIDFormat
		loginID string
		wantErr bool
	}{
		{name: "any accepts a plain name", format: user.LoginIDAny, loginID: "bob", wantErr: false},
		{name: "any accepts an address", format: user.LoginIDAny, loginID: "bob@example.com", wantErr: false},
		{name: "email rejects a plain name", format: user.LoginIDEmail, loginID: "bob", wantErr: true},
		{name: "email accepts an address", format: user.LoginIDEmail, loginID: "bob@example.com", wantErr: false},
		{name: "email rejects a malformed address", format: user.LoginIDEmail, loginID: "bob@", wantErr: true},
		{name: "plain accepts a plain name", format: user.LoginIDPlain, loginID: "bob", wantErr: false},
		{name: "plain rejects an address", format: user.LoginIDPlain, loginID: "bob@example.com", wantErr: true},
		{name: "plain rejects anything with an @", format: user.LoginIDPlain, loginID: "bob@", wantErr: true},
		{name: "unknown value behaves like any", format: user.LoginIDFormat(42), loginID: "bob@", wantErr: false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.format.ValidateLoginID(tc.loginID)
			if tc.wantErr && err == nil {
				t.Errorf("ValidateLoginID(%q, %v): want an error, got nil", tc.loginID, tc.format)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("ValidateLoginID(%q, %v): %v", tc.loginID, tc.format, err)
			}
		})
	}
}
