package cookieauth_test

import (
	"strings"
	"testing"
	"time"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/auth/cookieauth"
	"github.com/gorilla/securecookie"
	"github.com/gorilla/sessions"
)

// stubRegistry is enough to construct a Manager; Task 6 exercises behaviour.
type stubRegistry struct{}

func (stubRegistry) Create(userID string, renew bool) (string, userauth.Session, error) {
	return "sid", userauth.Session{ID: "digest", UserID: userID}, nil
}
func (stubRegistry) Access(string) (userauth.Session, bool, error) {
	return userauth.Session{}, false, nil
}
func (stubRegistry) Destroy(string) error { return nil }

func testKeys(t *testing.T) (hashKey, blockKey []byte) {
	t.Helper()
	return securecookie.GenerateRandomKey(64), securecookie.GenerateRandomKey(32)
}

func TestNewRejectsBothFlavours(t *testing.T) {
	hashKey, blockKey := testKeys(t)
	_, err := cookieauth.New(cookieauth.Cfg{
		Store:    sessions.NewCookieStore(hashKey),
		Registry: stubRegistry{},
		HashKey:  hashKey,
		BlockKey: blockKey,
	})
	if err == nil {
		t.Fatal("a Cfg with both Store and Registry should fail")
	}
	if !strings.Contains(err.Error(), "Registry") {
		t.Errorf("error should name the conflict, got %q", err)
	}
}

// TestNewRejectsNeitherFlavour overlaps with TestNew's "nil store" subtest at
// manager_test.go:83 on purpose: that one asserts the *message*, and this one
// the behaviour, so the message constraint below cannot be lost silently.
func TestNewRejectsNeitherFlavour(t *testing.T) {
	if _, err := cookieauth.New(cookieauth.Cfg{}); err == nil {
		t.Fatal("a Cfg with neither Store nor Registry should fail")
	}
}

// TestNewRejectsRegistryWithWindowFields pins the reason the registry flavour
// does not accept them: those windows are session.Opts, and silently ignoring a
// value an operator set is how a security setting drifts unnoticed.
func TestNewRejectsRegistryWithWindowFields(t *testing.T) {
	hashKey, blockKey := testKeys(t)
	for _, tc := range []struct {
		name string
		mut  func(*cookieauth.Cfg)
	}{
		{"SessionDur", func(c *cookieauth.Cfg) { c.SessionDur = time.Hour }},
		{"MaxSessionDur", func(c *cookieauth.Cfg) { c.MaxSessionDur = time.Hour }},
		{"MinWriteSpace", func(c *cookieauth.Cfg) { c.MinWriteSpace = time.Minute }},
		{"AllowRenew", func(c *cookieauth.Cfg) { c.AllowRenew = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := cookieauth.Cfg{Registry: stubRegistry{}, HashKey: hashKey, BlockKey: blockKey}
			tc.mut(&cfg)
			_, err := cookieauth.New(cfg)
			if err == nil {
				t.Fatalf("Registry with %s set should fail", tc.name)
			}
			if !strings.Contains(err.Error(), tc.name) {
				t.Errorf("error should name %s, got %q", tc.name, err)
			}
		})
	}
}

func TestNewRejectsBadRegistryKeys(t *testing.T) {
	for _, tc := range []struct {
		name              string
		hashKey, blockKey []byte
	}{
		{"no hash key", nil, securecookie.GenerateRandomKey(32)},
		{"short hash key", make([]byte, 16), securecookie.GenerateRandomKey(32)},
		{"bad block key", securecookie.GenerateRandomKey(64), make([]byte, 7)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := cookieauth.New(cookieauth.Cfg{
				Registry: stubRegistry{}, HashKey: tc.hashKey, BlockKey: tc.blockKey,
			})
			if err == nil {
				t.Error("want a construction error")
			}
		})
	}
}

func TestNewAcceptsRegistryWithoutABlockKey(t *testing.T) {
	hashKey, _ := testKeys(t)
	_, err := cookieauth.New(cookieauth.Cfg{Registry: stubRegistry{}, HashKey: hashKey})
	if err != nil {
		t.Errorf("a signed-only session-ID cookie is fine: %v", err)
	}
}

func TestNewRejectsKeysWithoutARegistry(t *testing.T) {
	hashKey, blockKey := testKeys(t)
	_, err := cookieauth.New(cookieauth.Cfg{
		Store:    sessions.NewCookieStore(hashKey),
		HashKey:  hashKey,
		BlockKey: blockKey,
	})
	if err == nil {
		t.Error("keys belong to the registry flavour; with a Store they are ignored, which must not be silent")
	}
}
