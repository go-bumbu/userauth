package cookieauth

import (
	"net/http/httptest"
	"testing"
)

// TestClearSIDProducesDeletionCookie verifies that clearSID sets MaxAge: -1
// to ensure the browser deletes the cookie immediately.
func TestClearSIDProducesDeletionCookie(t *testing.T) {
	m := &Manager{cookieName: DefaultCookieName}
	w := httptest.NewRecorder()
	m.clearSID(w)

	cookies := w.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("clearSID set no cookie")
	}

	c := cookies[0]
	if c.MaxAge >= 0 {
		t.Errorf("deletion cookie MaxAge = %d, want negative (deletion)", c.MaxAge)
	}
	if c.MaxAge != -1 {
		t.Errorf("deletion cookie MaxAge = %d, want exactly -1", c.MaxAge)
	}
}
