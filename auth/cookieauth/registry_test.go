package cookieauth_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-bumbu/userauth/auth/cookieauth"
	"github.com/go-bumbu/userauth/service/session"
	sessionmem "github.com/go-bumbu/userauth/service/session/store/memory"
	"github.com/gorilla/securecookie"
)

func newRegistryManager(t *testing.T, opts session.Opts) (*cookieauth.Manager, *session.Service) {
	t.Helper()
	svc, err := session.NewService(sessionmem.New(), opts)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	mgr, err := cookieauth.New(cookieauth.Cfg{
		Registry: svc,
		HashKey:  securecookie.GenerateRandomKey(64),
		BlockKey: securecookie.GenerateRandomKey(32),
	})
	if err != nil {
		t.Fatalf("cookieauth.New: %v", err)
	}
	return mgr, svc
}

// login runs LoginUser and returns the cookies it set.
func login(t *testing.T, mgr *cookieauth.Manager, userID string, renew bool) []*http.Cookie {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/login", nil)
	w := httptest.NewRecorder()
	if err := mgr.LoginUser(r, w, userID, renew); err != nil {
		t.Fatalf("LoginUser: %v", err)
	}
	res := w.Result()
	defer func() { _ = res.Body.Close() }()
	cookies := res.Cookies()
	if len(cookies) == 0 {
		t.Fatal("LoginUser set no cookie")
	}
	return cookies
}

// authenticate replays cookies through HandleAuth.
func authenticate(t *testing.T, mgr *cookieauth.Manager, cookies []*http.Cookie) (bool, *http.Request) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/private", nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	ok, _ := mgr.HandleAuth(w, r)
	return ok, r
}

func TestRegistryFlavourLoginAuthenticates(t *testing.T) {
	mgr, svc := newRegistryManager(t, session.Opts{AllowRenew: true})
	cookies := login(t, mgr, "user1", true)

	ok, r := authenticate(t, mgr, cookies)
	if !ok {
		t.Fatal("HandleAuth should allow access after LoginUser")
	}
	ud, err := cookieauth.CtxGetUserData(r)
	if err != nil {
		t.Fatalf("CtxGetUserData: %v", err)
	}
	if ud.UserId != "user1" {
		t.Errorf("UserId = %q, want user1", ud.UserId)
	}
	if !ud.IsAuthenticated {
		t.Error("IsAuthenticated should be true")
	}
	if ud.SessionID == "" {
		t.Fatal("SessionID should be set in the registry flavour")
	}

	list, err := svc.List("user1")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("registry holds %d sessions, want 1", len(list))
	}
	if list[0].ID != ud.SessionID {
		t.Error("UserData.SessionID should be the record ID the registry listed")
	}
}

// TestRegistryFlavourCookieCarriesNoUserData is the point of the flavour: the
// cookie is a handle, not a claim.
func TestRegistryFlavourCookieCarriesNoUserData(t *testing.T) {
	mgr, _ := newRegistryManager(t, session.Opts{})
	cookies := login(t, mgr, "user1", false)
	for _, c := range cookies {
		if len(c.Value) == 0 {
			t.Error("cookie value is empty")
		}
		if strings.Contains(c.Value, "user1") {
			t.Errorf("cookie %q leaks the user ID", c.Name)
		}
	}
}

func TestRegistryFlavourRevocationTakesEffectImmediately(t *testing.T) {
	mgr, svc := newRegistryManager(t, session.Opts{})
	cookies := login(t, mgr, "user1", false)
	if ok, _ := authenticate(t, mgr, cookies); !ok {
		t.Fatal("should authenticate before revocation")
	}

	list, err := svc.List("user1")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if err := svc.Revoke("user1", list[0].ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if ok, _ := authenticate(t, mgr, cookies); ok {
		t.Error("a revoked session must not authenticate — this is what the stateless flavour cannot do")
	}
}

func TestRegistryFlavourRevokeAllExceptKeepsTheCurrentSession(t *testing.T) {
	mgr, svc := newRegistryManager(t, session.Opts{})
	first := login(t, mgr, "user1", false)
	second := login(t, mgr, "user1", false)

	_, r := authenticate(t, mgr, second)
	ud, err := cookieauth.CtxGetUserData(r)
	if err != nil {
		t.Fatalf("CtxGetUserData: %v", err)
	}
	n, err := svc.RevokeAllExcept("user1", ud.SessionID)
	if err != nil {
		t.Fatalf("RevokeAllExcept: %v", err)
	}
	if n != 1 {
		t.Errorf("revoked %d, want 1", n)
	}
	if ok, _ := authenticate(t, mgr, second); !ok {
		t.Error("the current session should survive")
	}
	if ok, _ := authenticate(t, mgr, first); ok {
		t.Error("the other session should be gone")
	}
}

func TestRegistryFlavourLogoutDeletesTheRecordAndExpiresTheCookie(t *testing.T) {
	mgr, svc := newRegistryManager(t, session.Opts{})
	cookies := login(t, mgr, "user1", false)

	r := httptest.NewRequest(http.MethodPost, "/logout", nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	if err := mgr.LogoutUser(r, w); err != nil {
		t.Fatalf("LogoutUser: %v", err)
	}

	list, err := svc.List("user1")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 0 {
		t.Errorf("%d session records survived logout", len(list))
	}
	res := w.Result()
	defer func() { _ = res.Body.Close() }()
	var cleared bool
	for _, c := range res.Cookies() {
		if c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("logout should expire the session cookie")
	}
	if ok, _ := authenticate(t, mgr, cookies); ok {
		t.Error("the old cookie must not authenticate after logout")
	}
}

func TestRegistryFlavourGarbageCookieIsNotAnError(t *testing.T) {
	mgr, _ := newRegistryManager(t, session.Opts{})
	r := httptest.NewRequest(http.MethodGet, "/private", nil)
	//nolint:gosec // G124: malformed test cookie to verify error handling; security attributes not needed
	r.AddCookie(&http.Cookie{Name: cookieauth.DefaultCookieName, Value: "not-a-valid-cookie"})
	w := httptest.NewRecorder()
	ok, _ := mgr.HandleAuth(w, r)
	if ok {
		t.Error("a garbage cookie must not authenticate")
	}
	if w.Result().StatusCode == http.StatusInternalServerError {
		t.Error("a garbage cookie is not a server error")
	}
}

func TestRegistryFlavourNoCookieIsNotAnError(t *testing.T) {
	mgr, _ := newRegistryManager(t, session.Opts{})
	r := httptest.NewRequest(http.MethodGet, "/private", nil)
	w := httptest.NewRecorder()
	ok, _ := mgr.HandleAuth(w, r)
	if ok {
		t.Error("no cookie must not authenticate")
	}
	if w.Result().StatusCode == http.StatusInternalServerError {
		t.Error("a missing cookie is not a server error")
	}
}

func TestRegistryFlavourGetSessDataMatchesTheRecord(t *testing.T) {
	mgr, svc := newRegistryManager(t, session.Opts{AllowRenew: true})
	cookies := login(t, mgr, "user1", true)

	r := httptest.NewRequest(http.MethodGet, "/private", nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	data, err := mgr.GetSessData(r)
	if err != nil {
		t.Fatalf("GetSessData: %v", err)
	}
	list, err := svc.List("user1")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	rec := list[0]
	if !data.IsAuthenticated {
		t.Error("IsAuthenticated should be true")
	}
	if !data.Expiration.Equal(rec.IdleExpiresAt) {
		t.Errorf("Expiration = %v, want the idle deadline %v", data.Expiration, rec.IdleExpiresAt)
	}
	if !data.ForceReAuth.Equal(rec.AbsoluteExpiresAt) {
		t.Errorf("ForceReAuth = %v, want the absolute deadline %v", data.ForceReAuth, rec.AbsoluteExpiresAt)
	}
	if !data.RenewExpiration {
		t.Error("RenewExpiration should reflect the record's Renew flag")
	}
}

// TestStatelessFlavourLeavesSessionIDEmpty pins the degradation as explicit:
// no registry, no session ID, and a consumer can tell.
func TestStatelessFlavourLeavesSessionIDEmpty(t *testing.T) {
	store, err := cookieauth.NewCookieStore(
		securecookie.GenerateRandomKey(64), securecookie.GenerateRandomKey(32))
	if err != nil {
		t.Fatalf("NewCookieStore: %v", err)
	}
	mgr, err := cookieauth.New(cookieauth.Cfg{Store: store})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	cookies := login(t, mgr, "user1", false)
	_, r := authenticate(t, mgr, cookies)
	ud, err := cookieauth.CtxGetUserData(r)
	if err != nil {
		t.Fatalf("CtxGetUserData: %v", err)
	}
	if ud.SessionID != "" {
		t.Errorf("SessionID = %q, want empty in the stateless flavour", ud.SessionID)
	}
}

func TestRegistryFlavourMiddlewareRejects401WithoutSession(t *testing.T) {
	mgr, _ := newRegistryManager(t, session.Opts{})

	handler := mgr.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	r := httptest.NewRequest(http.MethodGet, "/private", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)

	if w.Result().StatusCode != http.StatusUnauthorized {
		t.Errorf("Middleware without a session should return 401, got %d", w.Result().StatusCode)
	}
}

// TestCrossFlavourSharedBehaviour runs the core scenario through both flavours
// to prove they behave identically where they should: login → authenticate →
// logout → authenticate-fails.
func TestCrossFlavourSharedBehaviour(t *testing.T) {
	tests := []struct {
		name      string
		makeManager func(t *testing.T) *cookieauth.Manager
	}{
		{
			name: "stateless",
			makeManager: func(t *testing.T) *cookieauth.Manager {
				t.Helper()
				store, err := cookieauth.NewCookieStore(
					securecookie.GenerateRandomKey(64), securecookie.GenerateRandomKey(32))
				if err != nil {
					t.Fatalf("NewCookieStore: %v", err)
				}
				mgr, err := cookieauth.New(cookieauth.Cfg{Store: store})
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				return mgr
			},
		},
		{
			name: "registry",
			makeManager: func(t *testing.T) *cookieauth.Manager {
				t.Helper()
				mgr, _ := newRegistryManager(t, session.Opts{})
				return mgr
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := tt.makeManager(t)

			// Login
			cookies := login(t, mgr, "user1", false)

			// Authenticate succeeds
			ok, r := authenticate(t, mgr, cookies)
			if !ok {
				t.Fatal("should authenticate after login")
			}
			ud, err := cookieauth.CtxGetUserData(r)
			if err != nil {
				t.Fatalf("CtxGetUserData: %v", err)
			}
			if ud.UserId != "user1" {
				t.Errorf("UserId = %q, want user1", ud.UserId)
			}
			if !ud.IsAuthenticated {
				t.Error("IsAuthenticated should be true")
			}

			// Logout
			logoutReq := httptest.NewRequest(http.MethodPost, "/logout", nil)
			for _, c := range cookies {
				logoutReq.AddCookie(c)
			}
			logoutRec := httptest.NewRecorder()
			if err := mgr.LogoutUser(logoutReq, logoutRec); err != nil {
				t.Fatalf("LogoutUser: %v", err)
			}

			// Authenticate fails after logout
			// In the stateless flavour, logout writes a new cookie with IsAuthenticated: false
			// In the registry flavour, logout deletes the record and expires the cookie
			// Either way, authenticate should fail
			logoutCookies := logoutRec.Result().Cookies()
			if len(logoutCookies) > 0 {
				// stateless flavour writes a new cookie; use it
				if ok, _ := authenticate(t, mgr, logoutCookies); ok {
					t.Error("should not authenticate after logout")
				}
			} else {
				// registry flavour expires the cookie; the old one should fail too
				if ok, _ := authenticate(t, mgr, cookies); ok {
					t.Error("should not authenticate after logout")
				}
			}
		})
	}
}
