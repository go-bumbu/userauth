package loginid

import (
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestFormatString(t *testing.T) {
	tcs := []struct {
		name   string
		format Format
		want   string
	}{
		{name: "any", format: Any, want: "any"},
		{name: "email", format: Email, want: "email"},
		{name: "plain", format: Plain, want: "plain"},
		{name: "unknown value falls back to any", format: Format(42), want: "any"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if diff := cmp.Diff(tc.want, tc.format.String()); diff != "" {
				t.Errorf("String() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestParseFormat(t *testing.T) {
	tcs := []struct {
		name  string
		input string
		want  Format
	}{
		{name: "email", input: "email", want: Email},
		{name: "email numeric", input: "1", want: Email},
		{name: "plain", input: "plain", want: Plain},
		{name: "plain numeric", input: "2", want: Plain},
		{name: "any", input: "any", want: Any},
		{name: "any numeric", input: "0", want: Any},
		{name: "empty string", input: "", want: Any},
		{name: "case insensitive", input: "EMAIL", want: Email},
		{name: "mixed case", input: "Plain", want: Plain},
		{name: "surrounding whitespace", input: "  email  ", want: Email},
		{name: "numeric with leading zero", input: "01", want: Email},
		{name: "numeric out of range", input: "5", want: Any},
		{name: "negative numeric", input: "-1", want: Any},
		{name: "unknown string falls back to any", input: "bogus", want: Any},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got := ParseFormat(tc.input); got != tc.want {
				t.Errorf("ParseFormat(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	tcs := []struct {
		name    string
		loginID string
		format  Format
		wantErr string
	}{
		{name: "any accepts email", loginID: "user@mail.com", format: Any},
		{name: "any accepts plain", loginID: "user", format: Any},
		{name: "any accepts empty", loginID: "", format: Any},
		{name: "unknown format has no restriction", loginID: "anything@x", format: Format(42)},
		{name: "email accepts valid address", loginID: "user@mail.com", format: Email},
		{
			name: "email rejects plain username", loginID: "user", format: Email,
			wantErr: "username must be a valid email address",
		},
		{
			name: "email rejects empty", loginID: "", format: Email,
			wantErr: "username must be a valid email address",
		},
		{name: "plain accepts username", loginID: "user", format: Plain},
		{
			name: "plain rejects email", loginID: "user@mail.com", format: Plain,
			wantErr: "username must not be an email address",
		},
		{
			name: "plain rejects any string containing at sign", loginID: "not-an-email@", format: Plain,
			wantErr: "username must not be an email address",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate(tc.loginID, tc.format)
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("expected no error, got %q", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error %q, got nil", tc.wantErr)
			}
			if diff := cmp.Diff(tc.wantErr, err.Error()); diff != "" {
				t.Errorf("error mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
