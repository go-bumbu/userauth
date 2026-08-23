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

// sidCookie is the only place in the package that builds a session-identifier
// cookie, live or deletion. Its attributes mirror what the stateless flavour's
// store applies (see cookieattrs.go), so both flavours behave the same in a
// browser — and since a browser only replaces a cookie when the replacement
// agrees on name, path and domain, one builder is what makes logout reliably
// clear the cookie login set.
//
// Expires is the session's absolute deadline, after which the client can stop
// sending the cookie unprompted; an expiry in the past yields the deletion
// cookie.
//
// G124 cannot see through resolveSameSite to prove the attribute is safe. What
// it returns is SameSite=Lax unless an explicit Cfg.SameSite weakens it, and
// that field documents the CSRF obligation which comes with doing so.
//
//nolint:gosec // G124: SameSite is Cfg-configurable and defaults to Lax; see cookieattrs.go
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
	return &http.Cookie{
		Name:     m.cookieName,
		Value:    value,
		Path:     "/",
		Domain:   "", // same-host only (the default)
		Expires:  expires,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: resolveSameSite(m.sameSite),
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

// clearSID expires the session-identifier cookie. It goes through sidCookie
// with a long-past expiry so the deletion cookie is attribute-for-attribute the
// one login set, which is what a browser requires to overwrite it.
func (m *Manager) clearSID(w http.ResponseWriter) {
	http.SetCookie(w, m.sidCookie("", time.Unix(1, 0)))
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
