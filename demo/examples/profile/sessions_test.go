package profile

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/go-bumbu/userauth/demo/internal/demotest"
)

// sessionIDRe pulls the record IDs out of the rendered table. They are SHA-256
// hex digests, so the pattern is unambiguous.
var sessionIDRe = regexp.MustCompile(`data-session-id="([0-9a-f]{64})"`)

// getPage issues an authenticated GET and returns the recorder.
func getPage(handler http.Handler, path string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w
}

// authenticated reports whether the cookie jar still gets into the profile page.
// requireAuth redirects unauthenticated requests to /profile/login with a 303.
func authenticated(handler http.Handler, cookies []*http.Cookie) bool {
	return getPage(handler, "/", cookies).Code == http.StatusOK
}

// sessionIDs returns the record IDs the sessions page rendered for this jar.
func sessionIDs(t *testing.T, handler http.Handler, cookies []*http.Cookie) []string {
	t.Helper()
	w := getPage(handler, "/sessions", cookies)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /sessions: want 200, got %d", w.Code)
	}
	matches := sessionIDRe.FindAllStringSubmatch(w.Body.String(), -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, m[1])
	}
	return out
}

func TestSessionsPageListsEverySessionAndMarksTheCurrentOne(t *testing.T) {
	handler, _, _ := newProfileHandler(t)
	first := loginUser(handler, "demo@example.com", "demo")
	second := loginUser(handler, "demo@example.com", "demo")

	ids := sessionIDs(t, handler, second)
	if len(ids) != 2 {
		t.Fatalf("page listed %d sessions, want 2", len(ids))
	}
	if ids[0] == ids[1] {
		t.Error("two logins should produce two distinct session records")
	}

	body := getPage(handler, "/sessions", second).Body.String()
	if n := strings.Count(body, "(this device)"); n != 1 {
		t.Errorf("page marked %d sessions as current, want exactly 1", n)
	}
	// the cookie's own value must never reach the page
	for _, c := range first {
		if c.Value != "" && strings.Contains(body, c.Value) {
			t.Error("the page rendered a cookie value; only record IDs are safe to show")
		}
	}
}

func TestSessionsPageRevokesOneSession(t *testing.T) {
	handler, _, _ := newProfileHandler(t)
	first := loginUser(handler, "demo@example.com", "demo")
	second := loginUser(handler, "demo@example.com", "demo")

	// find the ID that is NOT the caller's own, from the caller's own page
	body := getPage(handler, "/sessions", second).Body.String()
	ids := sessionIDs(t, handler, second)
	var other string
	for _, id := range ids {
		if !strings.Contains(body, `data-session-id="`+id+`" data-current="true"`) {
			other = id
			break
		}
	}
	if other == "" {
		t.Fatal("could not find the other session's ID on the page")
	}

	w := demotest.PostForm(handler, "/sessions/revoke", url.Values{"session_id": {other}}, second)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("revoke: want 303, got %d", w.Code)
	}
	if !authenticated(handler, second) {
		t.Error("the caller's own session should survive revoking another one")
	}
	if authenticated(handler, first) {
		t.Error("the revoked session must no longer authenticate")
	}
}

// TestSessionsPageCannotRevokeAnotherUsersSession pins the ownership check where
// it matters: the ID travels in a form field, so a hostile caller will try one.
func TestSessionsPageCannotRevokeAnotherUsersSession(t *testing.T) {
	handler, _, _ := newProfileHandler(t)
	victim := loginUser(handler, "demo@example.com", "demo")
	attacker := loginUser(handler, "admin@example.com", "admin")

	victimIDs := sessionIDs(t, handler, victim)
	if len(victimIDs) != 1 {
		t.Fatalf("victim has %d sessions, want 1", len(victimIDs))
	}

	w := demotest.PostForm(handler, "/sessions/revoke",
		url.Values{"session_id": {victimIDs[0]}}, attacker)
	if w.Code != http.StatusNotFound {
		t.Errorf("cross-user revoke: want 404, got %d", w.Code)
	}
	if !authenticated(handler, victim) {
		t.Error("another user revoked this session")
	}
}

// TestRevokeOthersKeepsTheCurrentSession covers the "log out my other devices"
// button — the one place RevokeAllExcept is used.
func TestRevokeOthersKeepsTheCurrentSession(t *testing.T) {
	handler, _, _ := newProfileHandler(t)
	first := loginUser(handler, "demo@example.com", "demo")
	second := loginUser(handler, "demo@example.com", "demo")
	third := loginUser(handler, "demo@example.com", "demo")

	w := demotest.PostForm(handler, "/sessions/revoke-others", url.Values{}, third)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("revoke-others: want 303, got %d", w.Code)
	}
	if !authenticated(handler, third) {
		t.Error("the current session must survive revoke-others")
	}
	for i, jar := range [][]*http.Cookie{first, second} {
		if authenticated(handler, jar) {
			t.Errorf("session %d survived revoke-others", i)
		}
	}
	if ids := sessionIDs(t, handler, third); len(ids) != 1 {
		t.Errorf("page lists %d sessions after revoke-others, want 1", len(ids))
	}
}

// TestChangePasswordRotatesTheSession is the demo-side consequence of
// user.Opts.OnCredentialChange: SetPasswordHash revokes every session including
// the caller's, so the handler must issue a fresh one or the user is signed out
// by changing their own password. Rotating on a credential change is the
// behaviour you want anyway.
func TestChangePasswordRotatesTheSession(t *testing.T) {
	handler, _, _ := newProfileHandler(t)
	other := loginUser(handler, "demo@example.com", "demo")
	current := loginUser(handler, "demo@example.com", "demo")

	w := demotest.PostForm(handler, "/change-password", url.Values{
		"current_password": {"demo"},
		"new_password":     {"a-longer-new-password"},
		"confirm_password": {"a-longer-new-password"},
	}, current)
	if w.Code != http.StatusOK {
		t.Fatalf("change-password: want 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Password updated successfully") {
		t.Fatalf("expected the success banner, got: %s", w.Body.String())
	}

	rotated := w.Result().Cookies()
	if len(rotated) == 0 {
		t.Fatal("change-password issued no new session cookie; the caller is now signed out")
	}
	if !authenticated(handler, rotated) {
		t.Error("the rotated session should authenticate")
	}
	if authenticated(handler, other) {
		t.Error("a password change must invalidate the user's other sessions")
	}
}
