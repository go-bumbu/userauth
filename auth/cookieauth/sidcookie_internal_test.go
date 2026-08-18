package cookieauth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/service/session"
	sessionmem "github.com/go-bumbu/userauth/service/session/store/memory"
	"github.com/gorilla/securecookie"
)

// TestRegistryCookieCarriesOnlySessionID is the internal test that actually
// pins "the point of the flavour": the cookie's payload is EXACTLY the session
// identifier — not a struct, not a superset, and containing neither the user ID
// nor the record's digest ID.
func TestRegistryCookieCarriesOnlySessionID(t *testing.T) {
	svc, err := session.NewService(sessionmem.New(), session.Opts{})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	mgr, err := New(Cfg{
		Registry: svc,
		HashKey:  securecookie.GenerateRandomKey(64),
		BlockKey: securecookie.GenerateRandomKey(32),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/login", nil)
	w := httptest.NewRecorder()
	if err := mgr.LoginUser(r, w, "user1", false); err != nil {
		t.Fatalf("LoginUser: %v", err)
	}

	res := w.Result()
	defer func() { _ = res.Body.Close() }()
	cookies := res.Cookies()
	if len(cookies) == 0 {
		t.Fatal("LoginUser set no cookie")
	}

	var decoded string
	if err := mgr.codec.Decode(mgr.cookieName, cookies[0].Value, &decoded); err != nil {
		t.Fatalf("codec.Decode: %v", err)
	}

	// The decoded payload must be a working session identifier: hand it back
	// to the registry and it has to resolve to this user's live session. That
	// is the property the flavour rests on, and it is assertable even though
	// the literal value is opaque to the test.
	sess, ok, err := svc.Access(decoded)
	if err != nil {
		t.Fatalf("Access(decoded): %v", err)
	}
	if !ok {
		t.Fatal("the decoded cookie payload is not a live session identifier")
	}
	if sess.UserID != "user1" {
		t.Errorf("decoded identifier resolves to user %q, want user1", sess.UserID)
	}

	// The decoded payload is the session identifier that Create returned — a
	// bearer credential, not a claim structure.
	list, err := svc.List("user1")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("registry holds %d sessions, want 1", len(list))
	}

	// The cookie carries neither the user ID nor the record's digest ID — those
	// are only in the registry.
	if decoded == "user1" {
		t.Error("cookie leaks the user ID")
	}
	if decoded == list[0].ID {
		t.Error("cookie leaks the record's digest ID (should carry the identifier, not the digest)")
	}
	if decoded == "" {
		t.Error("cookie carries empty identifier")
	}
}

// TestGetReturnsErrorInRegistryFlavour ensures that calling the exported Get
// method in the registry flavour returns an error rather than panicking on the
// nil store.
func TestGetReturnsErrorInRegistryFlavour(t *testing.T) {
	svc, err := session.NewService(sessionmem.New(), session.Opts{})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	mgr, err := New(Cfg{
		Registry: svc,
		HashKey:  securecookie.GenerateRandomKey(64),
		BlockKey: securecookie.GenerateRandomKey(32),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/", nil)
	_, err = mgr.Get(r, "test")
	if err == nil {
		t.Fatal("Get should return an error in the registry flavour")
	}
	if err.Error() != "cookieauth: Get is a stateless-flavour method; registry flavour uses the Registry interface (Create, Access, Destroy)" {
		t.Errorf("unexpected error message: %v", err)
	}
}

// errorRegistry is a stub that returns errors on demand for testing error branches.
type errorRegistry struct {
	createErr bool
	accessErr bool
}

func (e *errorRegistry) Create(userID string, renew bool) (string, userauth.Session, error) {
	if e.createErr {
		return "", userauth.Session{}, errors.New("registry create failed")
	}
	return "session-id", userauth.Session{ID: "digest-id", UserID: userID}, nil
}

func (e *errorRegistry) Access(sessionID string) (userauth.Session, bool, error) {
	if e.accessErr {
		return userauth.Session{}, false, errors.New("registry access failed")
	}
	return userauth.Session{}, false, nil
}

func (e *errorRegistry) Destroy(sessionID string) error {
	return nil
}

// TestAccessErrorFailsClosed verifies that a registry I/O error during Access
// yields "not authenticated" rather than a 500.
func TestAccessErrorFailsClosed(t *testing.T) {
	mgr, err := New(Cfg{
		Registry: &errorRegistry{accessErr: true},
		HashKey:  securecookie.GenerateRandomKey(64),
		BlockKey: securecookie.GenerateRandomKey(32),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Log a user in with a working registry first, then swap in the error one
	workingReg := &errorRegistry{accessErr: false}
	mgr.registry = workingReg
	r := httptest.NewRequest(http.MethodGet, "/login", nil)
	w := httptest.NewRecorder()
	if err := mgr.LoginUser(r, w, "user1", false); err != nil {
		t.Fatalf("LoginUser: %v", err)
	}
	cookies := w.Result().Cookies()

	// Now swap in the error registry and attempt auth
	mgr.registry = &errorRegistry{accessErr: true}
	r = httptest.NewRequest(http.MethodGet, "/private", nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w = httptest.NewRecorder()
	ok, _ := mgr.HandleAuth(w, r)
	if ok {
		t.Error("HandleAuth should deny access when Access returns an error")
	}
	if w.Result().StatusCode == http.StatusInternalServerError {
		t.Error("registry I/O error must not cause a 500")
	}
}

// TestCreateErrorSurfacesFromLoginUser verifies that a registry Create error
// is returned from LoginUser rather than being swallowed.
func TestCreateErrorSurfacesFromLoginUser(t *testing.T) {
	mgr, err := New(Cfg{
		Registry: &errorRegistry{createErr: true},
		HashKey:  securecookie.GenerateRandomKey(64),
		BlockKey: securecookie.GenerateRandomKey(32),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/login", nil)
	w := httptest.NewRecorder()
	err = mgr.LoginUser(r, w, "user1", false)
	if err == nil {
		t.Fatal("LoginUser should return an error when Create fails")
	}
	if err.Error() != "registry create failed" {
		t.Errorf("unexpected error: %v", err)
	}
}
