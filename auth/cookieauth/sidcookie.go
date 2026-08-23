package cookieauth

import (
	"net/http"
	"time"
)

// Session-identifier cookies are signed and optionally encrypted by m.codec
// (a *securecookie.SecureCookie), which defaults to a 30-day timestamp validity
// for the HMAC. A registry configured with an absolute window longer than 30 days
// would silently stop decoding its own cookies after that ceiling. This matches
// NewCookieStore's behaviour, so parity holds.

// sidCookie builds the session-identifier cookie. Its attributes match what
// NewCookieStore sets, so both flavours behave the same in a browser; expires
// is the session's absolute deadline, after which the client can stop sending
// it unprompted.
func (m *Manager) sidCookie(value string, expires time.Time) *http.Cookie {
	maxAge := int(time.Until(expires).Seconds())
	if maxAge < 0 {
		maxAge = -1 // deletion cookie
	} else if maxAge == 0 {
		// MaxAge: 0 means "session cookie" (no Max-Age attribute sent), not a
		// cookie that expires immediately. Clamp live cookies to minimum 1 second.
		// Reachable only with absurd sub-second AbsoluteTimeout.
		maxAge = 1
	}
	// G124 is correct that SameSite=None is the weakest setting; it is set
	// deliberately, to match the attributes NewCookieStore already applies
	// (cookiestore.go:42) so both flavours behave identically in a browser.
	// Tightening it is a change to both flavours, tracked in TODO.md, not
	// something to decide here.
	//nolint:gosec // G124: SameSite=None is deliberate parity with NewCookieStore; see TODO.md
	return &http.Cookie{
		Name:     m.cookieName,
		Value:    value,
		Path:     "/",
		Domain:   "", // same-host only (the default)
		Expires:  expires,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteNoneMode,
	}
}

// writeSID encodes and sets the session-identifier cookie.
func (m *Manager) writeSID(w http.ResponseWriter, sessionID string, expires time.Time) error {
	encoded, err := m.codec.Encode(m.cookieName, sessionID)
	if err != nil {
		return err
	}
	http.SetCookie(w, m.sidCookie(encoded, expires))
	return nil
}

// clearSID expires the session-identifier cookie.
func (m *Manager) clearSID(w http.ResponseWriter) {
	//nolint:gosec // G124: SameSite=None is deliberate parity with NewCookieStore; see TODO.md
	http.SetCookie(w, &http.Cookie{
		Name:     m.cookieName,
		Value:    "",
		Path:     "/",
		Domain:   "",
		Expires:  time.Unix(1, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteNoneMode,
	})
}

// readSID returns the session identifier the client presented. An absent or
// undecodable cookie returns an empty string and no error: neither is a server
// problem, and both mean "not logged in".
func (m *Manager) readSID(r *http.Request) string {
	c, err := r.Cookie(m.cookieName)
	if err != nil {
		return ""
	}
	var sessionID string
	if err := m.codec.Decode(m.cookieName, c.Value, &sessionID); err != nil {
		m.logger.Debug("session read: discarding undecodable session-id cookie",
			"cookie", m.cookieName, "error", err)
		return ""
	}
	return sessionID
}
