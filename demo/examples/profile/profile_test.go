package profile

import (
	"net/url"
	"testing"

	"github.com/go-bumbu/userauth/demo/internal/demotest"
)

func TestChangeEmailRequiresTheCurrentPassword(t *testing.T) {
	// Arrange: a logged-in session for a seeded account, using the same helper
	// the other tests in this package use.
	handler, users, _ := newProfileHandler(t)
	cookies := loginUser(handler, "demo@example.com", "demo")
	userID := canonicalID(t, users, "demo@example.com")

	form := url.Values{"email": {"attacker@evil.example"}}
	resp := demotest.PostForm(handler, "/change-email", form, cookies)

	if resp.Code >= 500 {
		t.Fatalf("unexpected server error: %d", resp.Code)
	}
	// The address must not have moved without the password.
	u, err := users.GetUser(userID)
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if u.PrimaryEmail == "attacker@evil.example" {
		t.Error("email changed with no password: the primary email is a credential channel")
	}
}

func TestChangeEmailRejectsAWrongPassword(t *testing.T) {
	handler, users, _ := newProfileHandler(t)
	cookies := loginUser(handler, "demo@example.com", "demo")
	userID := canonicalID(t, users, "demo@example.com")

	form := url.Values{
		"email":            {"attacker@evil.example"},
		"current_password": {"not-the-password"},
	}
	demotest.PostForm(handler, "/change-email", form, cookies)

	u, err := users.GetUser(userID)
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if u.PrimaryEmail == "attacker@evil.example" {
		t.Error("email changed with a wrong password")
	}
}

func TestChangeEmailSucceedsWithTheCurrentPassword(t *testing.T) {
	handler, users, _ := newProfileHandler(t)
	cookies := loginUser(handler, "demo@example.com", "demo")
	userID := canonicalID(t, users, "demo@example.com")

	form := url.Values{
		"email":            {"new@example.com"},
		"current_password": {"demo"},
	}
	demotest.PostForm(handler, "/change-email", form, cookies)

	u, err := users.GetUser(userID)
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if u.PrimaryEmail != "new@example.com" {
		t.Errorf("PrimaryEmail = %q, want %q", u.PrimaryEmail, "new@example.com")
	}
	// SetPrimaryEmail clears the flag by design: the new address is unproven,
	// and until it is verified it receives no login codes.
	if u.PrimaryEmailVerified {
		t.Error("a newly set address must not be marked verified")
	}
}
