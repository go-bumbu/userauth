// Package loginid is the policy for login identifiers: what form a username may
// take (any, email-only, or non-email) and whether a given value conforms.
//
// It is a leaf that imports only the standard library, so every package that
// names or enforces the policy — service/user, flow/register, preset — depends
// on this and not on each other.
package loginid

import (
	"fmt"
	"net/mail"
	"strconv"
	"strings"
)

// Format is the policy for an allowed login identifier form.
type Format int8

const (
	Any   Format = 0 // any value
	Email Format = 1 // must be a valid email
	Plain Format = 2 // must not be an email
)

// String returns the API string for the format ("any", "email", "plain").
func (f Format) String() string {
	switch f {
	case Email:
		return "email"
	case Plain:
		return "plain"
	default:
		return "any"
	}
}

// ParseFormat parses a config string into a Format. It accepts "any", "email",
// "plain" (case-insensitive) or "0", "1", "2".
func ParseFormat(s string) Format {
	s = strings.TrimSpace(strings.ToLower(s))
	switch s {
	case "email", "1":
		return Email
	case "plain", "2":
		return Plain
	case "any", "0", "":
		return Any
	default:
		if n, err := strconv.ParseInt(s, 10, 8); err == nil && n >= 0 && n <= 2 {
			return Format(n)
		}
		return Any
	}
}

// Validate returns an error if loginID does not conform to the format.
func Validate(loginID string, format Format) error {
	switch format {
	case Email:
		if _, err := mail.ParseAddress(loginID); err != nil {
			return fmt.Errorf("username must be a valid email address")
		}
	case Plain:
		if strings.Contains(loginID, "@") {
			return fmt.Errorf("username must not be an email address")
		}
	default:
		// Any or unknown: no restriction
	}
	return nil
}
