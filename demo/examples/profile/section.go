package profile

import (
	"html/template"
	"log/slog"
	"net/http"

	"github.com/go-bumbu/userauth/demo/examples"
	"github.com/go-bumbu/userauth/demo/internal/mfa"
	"github.com/go-bumbu/userauth/demo/web"
	"github.com/go-bumbu/userauth/service/password"
	patdb "github.com/go-bumbu/userauth/service/pat/store/db"
	"github.com/go-bumbu/userauth/service/session"
	"github.com/go-bumbu/userauth/service/user"
	"github.com/gorilla/mux"
)

// Section describes the profile self-service example for the demo index and
// mounts it on the router. Self-service needs the identity and password
// services, the session registry (list/revoke from the profile page), and the
// PAT store its token service runs on.
func Section(log *slog.Logger, users *user.Service, pw *password.Service, sessions *session.Service, pats *patdb.Store, mfaSvc mfa.Services, rnd *web.Renderer) examples.Section {
	return examples.Section{
		ID:    "profile",
		Title: "Profile",
		Info: []template.HTML{
			"An authenticated self-service area backed by the database user store " +
				"(in-memory SQLite — data resets on every server restart).",
		},
		Examples: []examples.Example{
			{
				Title: "My Profile",
				Info: []template.HTML{
					"Logged-in users can view their account details, change their password, and update their email. " +
						"Pre-populated accounts: <code>admin@example.com</code> / <code>admin</code> and " +
						"<code>demo@example.com</code> / <code>demo</code> — or register your own on the Registration tab. " +
						"Accounts can also enable a TOTP authenticator as a second factor (with one-time recovery codes). " +
						"Users can also create personal access tokens for API access (Profile → personal access tokens).",
				},
				Links: []examples.Link{
					{Href: "/profile/", Text: "/profile/", Desc: "view and edit your profile (redirects to login if not authenticated)"},
					{Href: "/profile/login", Text: "/profile/login", Desc: "login with a database account (asks for TOTP when enrolled)"},
					{Href: "/profile/logout", Text: "/profile/logout", Desc: "logout"},
					{Href: "/profile/pat", Text: "/profile/pat", Desc: "create and revoke personal access tokens"},
				},
				Mount: func(r *mux.Router) {
					r.PathPrefix("/profile/").Handler(http.StripPrefix("/profile", New(log, users, pw, sessions, pats, mfaSvc, rnd)))
				},
			},
		},
	}
}
