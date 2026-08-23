package cookieauth_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-bumbu/userauth/auth/cookieauth"
	"github.com/go-bumbu/userauth/service/session"
	sessionmem "github.com/go-bumbu/userauth/service/session/store/memory"
	"github.com/google/go-cmp/cmp"
	"github.com/gorilla/securecookie"
	"github.com/gorilla/sessions"
)

// attrs is the browser-visible part of a session cookie: the security policy,
// without the value or the lifetime. Both flavours and both store constructors
// must agree on it.
type attrs struct {
	Path     string
	HttpOnly bool
	Secure   bool
	SameSite http.SameSite
}

// wantAttrs is the policy this package issues. SameSite=Lax is the point of
// these tests: the library ships no CSRF helpers, and its own logout and
// session-revocation endpoints are bodyless POSTs, so a cookie that travels on
// cross-site POSTs lets any site log a victim out everywhere.
var wantAttrs = attrs{
	Path:     "/",
	HttpOnly: true,
	Secure:   true,
	SameSite: http.SameSiteLaxMode,
}

func cookieAttrs(c *http.Cookie) attrs {
	return attrs{Path: c.Path, HttpOnly: c.HttpOnly, Secure: c.Secure, SameSite: c.SameSite}
}

func optionAttrs(o *sessions.Options) attrs {
	return attrs{Path: o.Path, HttpOnly: o.HttpOnly, Secure: o.Secure, SameSite: o.SameSite}
}

// newSameSiteManager builds a registry-flavour Manager with an explicit
// SameSite, so the override can be exercised end to end.
func newSameSiteManager(t *testing.T, sameSite http.SameSite) *cookieauth.Manager {
	t.Helper()
	svc, err := session.NewService(sessionmem.New(), session.Opts{})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	mgr, err := cookieauth.New(cookieauth.Cfg{
		Registry: svc,
		HashKey:  securecookie.GenerateRandomKey(64),
		BlockKey: securecookie.GenerateRandomKey(32),
		SameSite: sameSite,
	})
	if err != nil {
		t.Fatalf("cookieauth.New: %v", err)
	}
	return mgr
}

// TestStoreConstructorsApplyTheCookiePolicy pins the attributes of the two
// convenience store constructors. NewFsStore is the one that used to inherit
// gorilla's bare defaults, i.e. no HttpOnly, no Secure and no SameSite at all.
func TestStoreConstructorsApplyTheCookiePolicy(t *testing.T) {
	hashKey := securecookie.GenerateRandomKey(64)
	blockKey := securecookie.GenerateRandomKey(32)

	t.Run("NewCookieStore", func(t *testing.T) {
		store, err := cookieauth.NewCookieStore(hashKey, blockKey)
		if err != nil {
			t.Fatalf("NewCookieStore: %v", err)
		}
		if diff := cmp.Diff(wantAttrs, optionAttrs(store.Options)); diff != "" {
			t.Errorf("cookie policy mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("NewFsStore", func(t *testing.T) {
		store, err := cookieauth.NewFsStore(t.TempDir(), hashKey, blockKey)
		if err != nil {
			t.Fatalf("NewFsStore: %v", err)
		}
		if diff := cmp.Diff(wantAttrs, optionAttrs(store.Options)); diff != "" {
			t.Errorf("cookie policy mismatch (-want +got):\n%s", diff)
		}
	})
}

// TestBothFlavoursIssueTheSameCookiePolicy pins the parity the package claims:
// the registry flavour builds its session-identifier cookie by hand, and it has
// to end up indistinguishable from the stateless flavour's store-issued one.
func TestBothFlavoursIssueTheSameCookiePolicy(t *testing.T) {
	registry := cookieAttrs(login(t, newSameSiteManager(t, 0), "user1", false)[0])
	stateless := cookieAttrs(login(t, newManager(t, cookieauth.Cfg{}), "user1", false)[0])

	if diff := cmp.Diff(wantAttrs, registry); diff != "" {
		t.Errorf("registry flavour cookie policy mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(wantAttrs, stateless); diff != "" {
		t.Errorf("stateless flavour cookie policy mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(registry, stateless); diff != "" {
		t.Errorf("the two flavours disagree (-registry +stateless):\n%s", diff)
	}
}

// TestLogoutCookieMatchesTheLoginCookie matters mechanically, not just for
// tidiness: a browser only overwrites a cookie when the deletion cookie carries
// the same name, path and domain, so a mismatch leaves the session cookie in
// place after logout.
func TestLogoutCookieMatchesTheLoginCookie(t *testing.T) {
	mgr := newSameSiteManager(t, 0)
	loginCookies := login(t, mgr, "user1", false)

	r := httptest.NewRequest(http.MethodPost, "/logout", nil)
	for _, c := range loginCookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	if err := mgr.LogoutUser(r, w); err != nil {
		t.Fatalf("LogoutUser: %v", err)
	}
	res := w.Result()
	defer func() { _ = res.Body.Close() }()
	got := res.Cookies()
	if len(got) == 0 {
		t.Fatal("LogoutUser set no cookie")
	}

	if diff := cmp.Diff(cookieAttrs(loginCookies[0]), cookieAttrs(got[0])); diff != "" {
		t.Errorf("deletion cookie will not overwrite the session cookie (-login +logout):\n%s", diff)
	}
	if got[0].MaxAge != -1 {
		t.Errorf("deletion cookie MaxAge = %d, want -1", got[0].MaxAge)
	}
}

// TestCfgSameSiteOverridesTheDefault covers the registry flavour's only knob
// for the cookie attributes: the stateless flavour can already reach them
// through its Store's Options, this is the equivalent seam.
func TestCfgSameSiteOverridesTheDefault(t *testing.T) {
	tcs := []struct {
		name string
		cfg  http.SameSite
		want http.SameSite
	}{
		{name: "zero value defaults to Lax", cfg: 0, want: http.SameSiteLaxMode},
		{name: "explicit Lax", cfg: http.SameSiteLaxMode, want: http.SameSiteLaxMode},
		{name: "Strict", cfg: http.SameSiteStrictMode, want: http.SameSiteStrictMode},
		{name: "None for a deliberate cross-site deployment", cfg: http.SameSiteNoneMode, want: http.SameSiteNoneMode},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			mgr := newSameSiteManager(t, tc.cfg)
			c := login(t, mgr, "user1", false)[0]
			if c.SameSite != tc.want {
				t.Errorf("login cookie SameSite = %v, want %v", c.SameSite, tc.want)
			}
			if !c.Secure {
				// SameSite=None is ignored by browsers without Secure, and the
				// other modes have no reason to drop it either.
				t.Error("login cookie is not Secure")
			}

			// The deletion cookie has to carry the override too, or it will not
			// overwrite the cookie the override produced.
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/logout", nil)
			r.AddCookie(c)
			if err := mgr.LogoutUser(r, w); err != nil {
				t.Fatalf("LogoutUser: %v", err)
			}
			res := w.Result()
			defer func() { _ = res.Body.Close() }()
			deletion := res.Cookies()
			if len(deletion) == 0 {
				t.Fatal("LogoutUser set no cookie")
			}
			if deletion[0].SameSite != tc.want {
				t.Errorf("deletion cookie SameSite = %v, want %v", deletion[0].SameSite, tc.want)
			}
		})
	}
}

// TestNewRejectsSameSiteWithoutRegistry keeps the flavour boundary honest: in
// the stateless flavour the cookie attributes belong to the Store, so a
// SameSite set here would be silently ignored.
func TestNewRejectsSameSiteWithoutRegistry(t *testing.T) {
	store, err := cookieauth.NewCookieStore(securecookie.GenerateRandomKey(64), securecookie.GenerateRandomKey(32))
	if err != nil {
		t.Fatalf("NewCookieStore: %v", err)
	}
	_, err = cookieauth.New(cookieauth.Cfg{Store: store, SameSite: http.SameSiteStrictMode})
	if err == nil {
		t.Fatal("expected an error when SameSite is set in the stateless flavour")
	}
	if !strings.Contains(err.Error(), "SameSite") {
		t.Errorf("error should name the offending field, got: %v", err)
	}
}

// TestNewRejectsInvalidSameSite guards against a garbage value silently
// producing a cookie with no SameSite attribute at all.
func TestNewRejectsInvalidSameSite(t *testing.T) {
	svc, err := session.NewService(sessionmem.New(), session.Opts{})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	_, err = cookieauth.New(cookieauth.Cfg{
		Registry: svc,
		HashKey:  securecookie.GenerateRandomKey(64),
		SameSite: http.SameSite(99),
	})
	if err == nil {
		t.Fatal("expected an error for an out-of-range SameSite value")
	}
	if !strings.Contains(err.Error(), "SameSite") {
		t.Errorf("error should name the offending field, got: %v", err)
	}
}
