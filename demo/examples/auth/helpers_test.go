package auth

import (
	"io"
	"log/slog"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/demo/web"
	"golang.org/x/crypto/bcrypt"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func testWeb() *web.Renderer { return web.New() }

func mustHash(pw string) string {
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		panic(err)
	}
	return string(h)
}

// fakeUsers is a read-only UserGetter over a static account list — the auth
// examples' stand-in for a user store. ID == LoginID.
type fakeUsers struct{ users []userauth.User }

func (f fakeUsers) GetUser(id string) (userauth.User, error) {
	for _, u := range f.users {
		if u.ID == id {
			return u, nil
		}
	}
	return userauth.User{}, userauth.ErrUserNotFound
}

func (f fakeUsers) GetUserByLogin(loginID string) (userauth.User, error) { return f.GetUser(loginID) }

// staticDemoUsers returns the admin/demo credentials used by the auth examples.
func staticDemoUsers() userauth.UserGetter {
	return fakeUsers{users: []userauth.User{
		{ID: "admin", LoginID: "admin", HashPw: mustHash("admin"), Enabled: true},
		{ID: "demo", LoginID: "demo", HashPw: mustHash("demo"), Enabled: true},
	}}
}
