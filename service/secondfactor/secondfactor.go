// Package secondfactor reports which second factors a user has available,
// composed from one availability check per factor.
//
// Which factors a login can require then becomes a wiring decision rather than
// a property of the user store: a setup that wires only TOTP reports only TOTP,
// and never touches an email or SMS table it does not have. This replaces the
// user store answering for every factor kind it might one day support.
package secondfactor

import (
	"fmt"
)

// Kind is a kind of second factor that can be required at login.
type Kind string

const (
	KindTOTP  Kind = "totp"
	KindEmail Kind = "email"
	KindSMS   Kind = "sms"
)

// Availability reports whether a user has a factor ready to use at login.
// "Ready" means enrolled and confirmed: a pending TOTP enrolment is not
// available, because the user cannot produce codes for it yet.
type Availability interface {
	Available(userID string) (bool, error)
}

// Provider reports available second factors by asking each wired
// Availability. A nil field means the factor is not wired at all and is never
// probed. The order is fixed (TOTP, email, SMS) so login policies see a stable
// factor list.
//
// **An all-nil Provider reports no factors** and is indistinguishable from a
// wiring mistake, so a password-only setup should pass a nil provider when
// constructing the login policy, not an empty Provider{}. Reserve Provider for
// when at least one factor is wired.
type Provider struct {
	TOTP  Availability
	Email Availability
	SMS   Availability
}

// AvailableSecondFactors reports the user's available factors. A failing
// check is returned as an error rather than swallowed as "not available":
// silently dropping a required factor would weaken the login.
func (p Provider) AvailableSecondFactors(userID string) ([]Kind, error) {
	checks := []struct {
		kind  Kind
		check Availability
	}{
		{KindTOTP, p.TOTP},
		{KindEmail, p.Email},
		{KindSMS, p.SMS},
	}

	var out []Kind
	for _, c := range checks {
		if c.check == nil {
			continue
		}
		ok, err := c.check.Available(userID)
		if err != nil {
			return nil, fmt.Errorf("check %s availability: %w", c.kind, err)
		}
		if ok {
			out = append(out, c.kind)
		}
	}
	return out, nil
}
