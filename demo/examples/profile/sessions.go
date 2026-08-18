package profile

import (
	"errors"
	"net/http"
	"time"

	"github.com/go-bumbu/userauth/auth/cookieauth"
	"github.com/go-bumbu/userauth/service/session"
)

// sessionRow is one rendered session. ID is the record's digest — safe to put in
// a page and in a form field, unlike the value in the cookie.
type sessionRow struct {
	ID       string
	Current  bool
	Started  string
	LastSeen string
	Expires  string
	Renews   bool
}

// sessionsView lists the caller's active sessions.
func (a *app) sessionsView(w http.ResponseWriter, r *http.Request) {
	ud, err := cookieauth.CtxGetUserData(r)
	if err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	list, err := a.sessions.List(ud.UserId)
	if err != nil {
		a.viewWithMsg(w, r, "", "Could not list sessions: "+err.Error())
		return
	}
	rows := make([]sessionRow, 0, len(list))
	for _, s := range list {
		rows = append(rows, sessionRow{
			ID:       s.ID,
			Current:  s.ID == ud.SessionID,
			Started:  s.CreatedAt.Format(time.RFC1123),
			LastSeen: s.LastSeenAt.Format(time.RFC1123),
			Expires:  s.IdleExpiresAt.Format(time.RFC1123),
			Renews:   s.Renew,
		})
	}
	a.rnd.Render(w, r, "profile_sessions.tmpl.html", map[string]any{
		"Sessions": rows,
	})
}

// sessionsRevoke ends one of the caller's sessions.
//
// The service checks ownership, and reports a session belonging to somebody else
// exactly as it reports one that does not exist — so this form cannot be used to
// discover whose sessions are live.
func (a *app) sessionsRevoke(w http.ResponseWriter, r *http.Request) {
	ud, err := cookieauth.CtxGetUserData(r)
	if err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	err = a.sessions.Revoke(ud.UserId, r.FormValue("session_id"))
	switch {
	case err == nil:
	case errors.Is(err, session.ErrSessionNotFound):
		http.Error(w, "session not found", http.StatusNotFound)
		return
	default:
		a.viewWithMsg(w, r, "", "Could not revoke session: "+err.Error())
		return
	}
	http.Redirect(w, r, "/profile/sessions", http.StatusSeeOther)
}

// sessionsRevokeOthers is the "log out my other devices" button: everything but
// the session making the request.
func (a *app) sessionsRevokeOthers(w http.ResponseWriter, r *http.Request) {
	ud, err := cookieauth.CtxGetUserData(r)
	if err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	n, err := a.sessions.RevokeAllExcept(ud.UserId, ud.SessionID)
	if err != nil {
		a.viewWithMsg(w, r, "", "Could not revoke sessions: "+err.Error())
		return
	}
	a.log.Info("profile: revoked other sessions", "user", ud.UserId, "sessions", n)
	http.Redirect(w, r, "/profile/sessions", http.StatusSeeOther)
}
