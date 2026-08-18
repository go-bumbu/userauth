// Package demotest holds helpers shared by the demo example tests: a silent
// logger, the template renderer, form posting, and a seeded in-memory user DB.
package demotest

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"

	"github.com/go-bumbu/userauth/demo/internal/passwords"
	"github.com/go-bumbu/userauth/demo/web"
	"github.com/go-bumbu/userauth/preset"
	"github.com/go-bumbu/userauth/service/password"
	"github.com/go-bumbu/userauth/service/session"
	"github.com/go-bumbu/userauth/service/user"
	usermemory "github.com/go-bumbu/userauth/service/user/store/memory"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// Logger returns a logger that discards all output.
func Logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// Web returns the demo template renderer.
func Web() *web.Renderer { return web.New() }

// PostForm posts a urlencoded form to handler, attaching cookies.
func PostForm(handler http.Handler, path string, form url.Values, cookies []*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w
}

// SeedAccounts are the users NewUserStore creates.
var SeedAccounts = []struct{ ID, Pw string }{
	{"admin", "admin"},
	{"demo", "demo"},
	{"admin@example.com", "admin"},
	{"demo@example.com", "demo"},
}

// NewStores returns the full in-memory SQLite setup seeded with SeedAccounts.
func NewStores() (preset.Stores, error) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{TranslateError: true})
	if err != nil {
		return preset.Stores{}, fmt.Errorf("open in-memory sqlite: %w", err)
	}
	s, err := preset.Full(db, preset.Opts{
		Cost:           passwords.Cost,
		DefaultEnabled: true,
		Session: session.Opts{
			AllowRenew: true,
		},
	})
	if err != nil {
		return preset.Stores{}, fmt.Errorf("create db stores: %w", err)
	}
	for _, a := range SeedAccounts {
		if err := s.Registrar.Create(a.ID, a.Pw); err != nil {
			return preset.Stores{}, fmt.Errorf("seed user %s: %w", a.ID, err)
		}
	}
	return s, nil
}

// NewMemoryUsers returns the identity service over the in-memory user store,
// seeded with SeedAccounts, plus its registrar. There is no database here: the
// memory store exists so a lifecycle can be exercised without SQLite, and an
// example that only manages users has no reason to create eight tables.
func NewMemoryUsers() (*user.Service, user.Registrar, error) {
	svc, err := user.NewService(usermemory.New(), user.Opts{DefaultEnabled: true})
	if err != nil {
		return nil, user.Registrar{}, fmt.Errorf("create user service: %w", err)
	}
	pw, err := password.NewService(password.Opts{Cost: passwords.Cost, Rehash: svc})
	if err != nil {
		return nil, user.Registrar{}, fmt.Errorf("create password service: %w", err)
	}
	reg := user.Registrar{Users: svc, Password: pw}
	for _, a := range SeedAccounts {
		if err := reg.Create(a.ID, a.Pw); err != nil {
			return nil, user.Registrar{}, fmt.Errorf("seed user %s: %w", a.ID, err)
		}
	}
	return svc, reg, nil
}
