package user

import (
	"fmt"
	"net/mail"
	"strconv"
	"strings"
)

// LoginIDFormat is the service's constraint on what form a login identifier
// may take. The service is the policy's single owner: it enforces the format
// when an account is created and when its login ID changes, and everything
// that wants to reject a bad login ID early (flow/register) asks through
// ValidateLoginID instead of naming the policy itself.
type LoginIDFormat int8

const (
	LoginIDAny   LoginIDFormat = 0 // any value
	LoginIDEmail LoginIDFormat = 1 // must be a valid email
	LoginIDPlain LoginIDFormat = 2 // must not be an email
)

// String returns the API string for the format ("any", "email", "plain").
func (f LoginIDFormat) String() string {
	switch f {
	case LoginIDEmail:
		return "email"
	case LoginIDPlain:
		return "plain"
	default:
		return "any"
	}
}

// ParseLoginIDFormat parses a config string into a LoginIDFormat. It accepts
// "any", "email", "plain" (case-insensitive) or "0", "1", "2".
func ParseLoginIDFormat(s string) LoginIDFormat {
	s = strings.TrimSpace(strings.ToLower(s))
	switch s {
	case "email", "1":
		return LoginIDEmail
	case "plain", "2":
		return LoginIDPlain
	case "any", "0", "":
		return LoginIDAny
	default:
		if n, err := strconv.ParseInt(s, 10, 8); err == nil && n >= 0 && n <= 2 {
			return LoginIDFormat(n)
		}
		return LoginIDAny
	}
}

// ValidateLoginID returns an error if loginID does not conform to the format.
// The message is written for the end user.
//
// The method name matches register.LoginIDValidator, so a format value can be
// handed straight to the register flow when a flow needs a stricter format
// than the service's — an email-verified registration can demand an
// email-shaped login ID while the same user service accepts any.
func (f LoginIDFormat) ValidateLoginID(loginID string) error {
	switch f {
	case LoginIDEmail:
		if _, err := mail.ParseAddress(loginID); err != nil {
			return fmt.Errorf("username must be a valid email address")
		}
	case LoginIDPlain:
		if strings.Contains(loginID, "@") {
			return fmt.Errorf("username must not be an email address")
		}
	default:
		// LoginIDAny or unknown: no restriction
	}
	return nil
}
