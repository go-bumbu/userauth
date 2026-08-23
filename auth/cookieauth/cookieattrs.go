package cookieauth

import (
	"fmt"
	"net/http"

	"github.com/gorilla/sessions"
)

// This file is the single source of truth for the attributes of every session
// cookie this package issues: the two convenience store constructors
// (NewCookieStore, NewFsStore) for the stateless flavour, and the
// session-identifier cookie the Manager builds by hand for the registry
// flavour. Both have to behave identically in a browser, which only holds if
// there is one place that says what "identically" means.
//
// SameSite=Lax is the default, and it is a security decision rather than a
// preference: this library ships no CSRF protection, and its own logout and
// session-revocation endpoints are state-changing requests with no body to
// validate. A cookie that travels on cross-site POSTs therefore lets any site
// act on a visitor's session — logging them out everywhere, at minimum. Lax
// still sends the cookie on top-level cross-site navigation, so following a
// link into the application keeps the user logged in.
//
// A deliberate cross-site deployment can opt back into
// http.SameSiteNoneMode (Cfg.SameSite, or the Store's own Options), and owns
// the CSRF protection that choice requires.
const defaultSameSite = http.SameSiteLaxMode

// defaultStoreMaxAge is the cookie lifetime the store constructors apply: the
// callers pass it to the store's MaxAge, so it bounds the securecookie timestamp
// validity as well as the browser's Max-Age. The registry flavour sets Max-Age
// per session instead, from the record's absolute deadline, but is subject to
// the same 30-day codec ceiling (see sidcookie.go).
const defaultStoreMaxAge = 86400 * 30

// storeOptions returns the cookie policy for a stateless-flavour session store.
// The caller may still adjust the returned Options: these are defaults, not a
// cage.
func storeOptions() *sessions.Options {
	return &sessions.Options{
		Path:     "/",
		MaxAge:   defaultStoreMaxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: defaultSameSite,
	}
}

// resolveSameSite maps the zero value onto the package default. http.SameSite
// has no "unset" constant — its zero value is not SameSiteDefaultMode and makes
// net/http omit the attribute entirely — so zero is what an unconfigured Cfg
// looks like, and it must mean Lax rather than "no policy".
func resolveSameSite(s http.SameSite) http.SameSite {
	if s == 0 {
		return defaultSameSite
	}
	return s
}

// checkSameSite rejects a value net/http would silently drop, which would
// downgrade the cookie to no SameSite attribute at all.
func checkSameSite(s http.SameSite) error {
	switch s {
	case 0, http.SameSiteDefaultMode, http.SameSiteLaxMode, http.SameSiteStrictMode, http.SameSiteNoneMode:
		return nil
	}
	return fmt.Errorf("cookieauth: SameSite value %d is not one of http.SameSite{Default,Lax,Strict,None}Mode", s)
}
