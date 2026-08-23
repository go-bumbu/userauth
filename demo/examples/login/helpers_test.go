package login

import (
	"io"
	"log/slog"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/demo/web"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func testWeb() *web.Renderer { return web.New() }

// emailUsers is the demo's email accounts as a read-only UserGetter fixture for
// the passwordless-email login test.
type emailUsers struct{}

func (emailUsers) GetUser(id string) (userauth.User, error) {
	switch id {
	case "admin@example.com", "demo@example.com":
		return userauth.User{
			ID:                   id,
			LoginID:              id,
			PrimaryEmail:         id,
			PrimaryEmailVerified: true,
			Enabled:              true,
		}, nil
	}
	return userauth.User{}, userauth.ErrUserNotFound
}

func (emailUsers) GetUserByLogin(loginID string) (userauth.User, error) {
	return emailUsers{}.GetUser(loginID)
}
