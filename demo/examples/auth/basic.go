// Package auth holds the demo examples for authentication methods: handlers
// that authenticate each request (basic auth, trusted header, cookie session)
// as opposed to login flows that establish a session.
package auth

import (
	"fmt"
	"log/slog"
	"net/http"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/auth/basicauth"
	"github.com/go-bumbu/userauth/demo/internal/passwords"
	"github.com/go-bumbu/userauth/demo/web"
	"github.com/gorilla/mux"
)

// Basic demonstrates HTTP Basic authentication in two modes: "enforce"
// sends a WWW-Authenticate challenge so the browser pops up a credentials
// prompt, while "silent" returns 401 without prompting.
func Basic(log *slog.Logger, users userauth.UserGetter, rnd *web.Renderer) http.Handler {
	r := mux.NewRouter()

	enforceAuth := mustBasicAuth(log, users, true)
	r.Handle("/enforce", enforceAuth.Middleware(rnd.ProtectedPage("basicauth enforce mode - browser prompts for credentials when not authenticated"))).Methods(http.MethodGet)

	silentAuth := mustBasicAuth(log, users, false)
	r.Handle("/silent", silentAuth.Middleware(rnd.ProtectedPage("basicauth silent mode - returns 401 without prompting the browser"))).Methods(http.MethodGet)

	return r
}

// mustBasicAuth wires a basic-auth handler over the demo's password service. The
// demo's user stores are read-only, so no rehash store is passed: there is
// nowhere to write an upgraded hash. A misconfiguration here is a programming
// error, so it panics like the rest of the demo wiring.
func mustBasicAuth(log *slog.Logger, users userauth.UserGetter, enforce bool) *basicauth.AuthHandler {
	h, err := basicauth.New(basicauth.Cfg{
		Users:    users,
		Password: passwords.New(log, nil),
		Enforce:  enforce,
		Logger:   log,
	})
	if err != nil {
		panic(fmt.Errorf("demo: basic auth: %w", err))
	}
	return h
}
