// Package profile holds the demo example for an authenticated self-service
// area backed by the given GORM stores: cookie-session password login with an
// optional TOTP second factor and recovery codes, plus password, email, and
// two-factor management.
package profile

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/auth/cookieauth"
	"github.com/go-bumbu/userauth/demo/internal/mfa"
	"github.com/go-bumbu/userauth/demo/web"
	"github.com/go-bumbu/userauth/flow/login"
	flowmemory "github.com/go-bumbu/userauth/flow/login/attemptstore/memory"
	"github.com/go-bumbu/userauth/flow/pat/handlers"
	"github.com/go-bumbu/userauth/service/password"
	patsvc "github.com/go-bumbu/userauth/service/pat"
	patdb "github.com/go-bumbu/userauth/service/pat/store/db"
	"github.com/go-bumbu/userauth/service/session"
	"github.com/go-bumbu/userauth/service/user"
	"github.com/gorilla/mux"
	"github.com/gorilla/securecookie"
)

// app holds the dependencies shared by the profile handlers.
type app struct {
	log      *slog.Logger
	users    *user.Service
	pw       *password.Service
	mfa      mfa.Services
	rnd      *web.Renderer
	sessMgr  *cookieauth.Manager
	flow     *login.Flow
	pats     *patsvc.Service
	sessions *session.Service
}

// New demonstrates an authenticated self-service area backed by the given GORM
// stores: cookie-session password login with an optional TOTP second factor and
// recovery codes, plus password, email, and two-factor management.
func New(log *slog.Logger, users *user.Service, pw *password.Service, sessions *session.Service, patStore *patdb.Store, mfaSvc mfa.Services, rnd *web.Renderer) http.Handler {
	sessMgr, err := cookieauth.New(cookieauth.Cfg{
		Registry:   sessions,
		CookieName: "_profile_auth",
		HashKey:    securecookie.GenerateRandomKey(64),
		BlockKey:   securecookie.GenerateRandomKey(32),
		Logger:     log,
	})
	if err != nil {
		panic("profile: error instantiating session manager")
	}
	// password first; when the user has TOTP enabled, either an authenticator
	// code or a recovery code completes the login. A PolicyFunc is used
	// because the requirement is dynamic (per-user enrolment) and offers an
	// alternative (recovery) that is not a second factor in its own right.
	policy := login.PolicyFunc(func(user userauth.User, satisfied []string) (bool, []string, error) {
		if !slices.Contains(satisfied, login.MethodPassword) {
			return false, []string{login.MethodPassword}, nil
		}
		totpOn, err := mfaSvc.TOTP.Enabled(user.ID)
		if err != nil {
			return false, nil, err
		}
		if !totpOn ||
			slices.Contains(satisfied, login.MethodTOTP) ||
			slices.Contains(satisfied, login.MethodRecovery) {
			return true, nil, nil
		}
		return false, []string{login.MethodTOTP, login.MethodRecovery}, nil
	})

	pats, err := patsvc.NewService(patStore, users, patsvc.Opts{Logger: log})
	if err != nil {
		panic(fmt.Errorf("profile: error creating PAT service: %v", err))
	}

	a := &app{
		log:      log,
		users:    users,
		pw:       pw,
		mfa:      mfaSvc,
		rnd:      rnd,
		sessMgr:  sessMgr,
		sessions: sessions,
		flow: &login.Flow{
			Users: users,
			Methods: []login.Method{
				login.PasswordMethod{Users: users, Password: pw, Logger: log},
				login.TOTPMethod{TOTP: mfaSvc.TOTP},
				login.RecoveryMethod{Codes: mfaSvc.Recovery},
			},
			Policy:   policy,
			Attempts: flowmemory.New(),
			Session:  sessMgr,
			Logger:   log,
		},
		pats: pats,
	}

	r := mux.NewRouter()
	r.Path("/login").Methods(http.MethodGet).HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		a.rnd.Render(w, req, "profile_login.tmpl.html", nil)
	})
	r.Path("/login").Methods(http.MethodPost).HandlerFunc(a.loginPost)
	r.Path("/login/2fa").Methods(http.MethodPost).HandlerFunc(a.verify2FA)
	r.Path("/logout").Handler(cookieauth.LogoutHandler(a.sessMgr, "/"))
	r.Path("/").Methods(http.MethodGet).Handler(a.requireAuth(http.HandlerFunc(a.view)))
	r.Path("/change-password").Methods(http.MethodPost).Handler(a.requireAuth(http.HandlerFunc(a.changePassword)))
	r.Path("/change-email").Methods(http.MethodPost).Handler(a.requireAuth(http.HandlerFunc(a.changeEmail)))
	r.Path("/totp/setup").Methods(http.MethodPost).Handler(a.requireAuth(http.HandlerFunc(a.totpSetup)))
	r.Path("/totp/qr.png").Methods(http.MethodGet).Handler(a.requireAuth(http.HandlerFunc(a.totpQR)))
	r.Path("/totp/confirm").Methods(http.MethodPost).Handler(a.requireAuth(http.HandlerFunc(a.totpConfirm)))
	r.Path("/totp/disable").Methods(http.MethodPost).Handler(a.requireAuth(http.HandlerFunc(a.totpDisable)))
	r.Path("/pat").Methods(http.MethodGet).Handler(a.requireAuth(http.HandlerFunc(a.patView)))
	r.Path("/pat/create").Methods(http.MethodPost).Handler(a.requireAuth(http.HandlerFunc(a.patCreate)))
	r.Path("/pat/revoke").Methods(http.MethodPost).Handler(a.requireAuth(http.HandlerFunc(a.patRevoke)))
	r.Path("/sessions").Methods(http.MethodGet).Handler(a.requireAuth(http.HandlerFunc(a.sessionsView)))
	r.Path("/sessions/revoke").Methods(http.MethodPost).Handler(a.requireAuth(http.HandlerFunc(a.sessionsRevoke)))
	r.Path("/sessions/revoke-others").Methods(http.MethodPost).Handler(a.requireAuth(http.HandlerFunc(a.sessionsRevokeOthers)))
	// JSON API for the same operations, e.g. for curl; same session auth
	patAPI := handlers.New(handlers.Cfg{Service: pats, Logger: log})
	r.Path("/pat/api").Methods(http.MethodPost).Handler(a.requireAuth(patAPI.CreateHandler()))
	r.Path("/pat/api").Methods(http.MethodGet).Handler(a.requireAuth(patAPI.ListHandler()))
	r.PathPrefix("/pat/api/").Methods(http.MethodDelete).Handler(a.requireAuth(patAPI.DeleteHandler()))
	return r
}

// requireAuth wraps a handler so unauthenticated requests are redirected to the login page.
func (a *app) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ok, _ := a.sessMgr.HandleAuth(w, r); ok {
			next.ServeHTTP(w, r)
			return
		}
		http.Redirect(w, r, "/profile/login", http.StatusSeeOther)
	})
}

// view renders the profile page.
func (a *app) view(w http.ResponseWriter, r *http.Request) {
	a.viewWithMsg(w, r, "", "")
}

// viewWithMsg renders the profile page with an optional success or error banner.
func (a *app) viewWithMsg(w http.ResponseWriter, r *http.Request, success, errMsg string) {
	ud, err := cookieauth.CtxGetUserData(r)
	if err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	user, err := a.users.GetUser(ud.UserId)
	if err != nil {
		http.Error(w, "user not found", http.StatusInternalServerError)
		return
	}
	totpEnabled, _ := a.mfa.TOTP.Enabled(user.ID)
	recoveryCount, _ := a.mfa.Recovery.Remaining(user.ID)
	a.rnd.Render(w, r, "profile.tmpl.html", map[string]any{
		"UserID":        user.LoginID,
		"Email":         user.PrimaryEmail,
		"Enabled":       user.Enabled,
		"Success":       success,
		"Error":         errMsg,
		"TOTPEnabled":   totpEnabled,
		"RecoveryCount": recoveryCount,
	})
}

// changePassword verifies the current password and replaces the stored hash.
// Both halves go through the password service: it owns the cost, so the new hash
// matches what login expects to find, and it owns the policy, so a rejected
// password comes back with a message written for the user.
func (a *app) changePassword(w http.ResponseWriter, r *http.Request) {
	ud, err := cookieauth.CtxGetUserData(r)
	if err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}

	current := r.FormValue("current_password")
	newPw := r.FormValue("new_password")
	confirm := r.FormValue("confirm_password")

	if strings.TrimSpace(current) == "" || strings.TrimSpace(newPw) == "" {
		a.viewWithMsg(w, r, "", "Current and new passwords are required.")
		return
	}
	if newPw != confirm {
		a.viewWithMsg(w, r, "", "New passwords do not match.")
		return
	}

	user, err := a.users.GetUser(ud.UserId)
	if err != nil {
		a.viewWithMsg(w, r, "", "Could not load user.")
		return
	}
	if ok, err := a.pw.Verify(user, current); err != nil || !ok {
		if err != nil {
			// an unusable stored hash is not the user's fault, but they cannot
			// prove ownership of the account either
			a.log.Warn("profile: could not verify the current password", "user", user.ID, "error", err)
		}
		a.viewWithMsg(w, r, "", "Current password is incorrect.")
		return
	}

	if err := a.pw.ValidatePassword(newPw); err != nil {
		var policyErr *password.PolicyError
		if errors.As(err, &policyErr) {
			a.viewWithMsg(w, r, "", policyErr.Msg)
			return
		}
		a.viewWithMsg(w, r, "", "Could not change password.")
		return
	}

	hashed, err := a.pw.Hash(newPw)
	if err != nil {
		a.viewWithMsg(w, r, "", "Could not hash password.")
		return
	}
	if err := a.users.SetPasswordHash(ud.UserId, hashed); err != nil {
		a.viewWithMsg(w, r, "", "Could not update password: "+err.Error())
		return
	}
	// SetPasswordHash revoked every session of this user, this one included.
	// Issuing a fresh one is session rotation on a credential change, which is
	// the behaviour you want: the other devices stay signed out.
	if err := a.sessMgr.LoginUser(r, w, ud.UserId, true); err != nil {
		a.log.Warn("profile: could not rotate the session after a password change",
			"user", ud.UserId, "error", err)
	}
	a.viewWithMsg(w, r, "Password updated successfully.", "")
}

// changeEmail updates the user's primary email (which clears its verified flag
// in the store).
//
// The current password is required. The primary email is a credential-delivery
// channel — login.CodeMethod resolves it to send login and second-factor codes —
// so moving it is a credential change, and possession of the session is not
// sufficient authority: a stolen cookie would otherwise be enough to redirect
// the channel permanently. This mirrors changePassword above.
func (a *app) changeEmail(w http.ResponseWriter, r *http.Request) {
	ud, err := cookieauth.CtxGetUserData(r)
	if err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}

	email := strings.TrimSpace(r.FormValue("email"))
	if email == "" {
		a.viewWithMsg(w, r, "", "Email address is required.")
		return
	}
	current := r.FormValue("current_password")
	if current == "" {
		a.viewWithMsg(w, r, "", "Your current password is required to change your email address.")
		return
	}

	usr, err := a.users.GetUser(ud.UserId)
	if err != nil {
		a.viewWithMsg(w, r, "", "Could not load user.")
		return
	}
	if ok, err := a.pw.Verify(usr, current); err != nil || !ok {
		if err != nil {
			// an unusable stored hash is not the user's fault, but they cannot
			// prove ownership of the account either
			a.log.Warn("profile: could not verify the current password", "user", usr.ID, "error", err)
		}
		a.viewWithMsg(w, r, "", "Current password is incorrect.")
		return
	}

	if err := a.users.SetPrimaryEmail(ud.UserId, email); err != nil {
		a.viewWithMsg(w, r, "", "Could not update email: "+err.Error())
		return
	}
	a.viewWithMsg(w, r, "Email updated. It is unverified until you confirm it, and will not receive login codes until then.", "")
}
