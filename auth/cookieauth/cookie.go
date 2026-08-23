package cookieauth

import (
	"encoding/gob"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/auth/chain"
	"github.com/gorilla/securecookie"
	"github.com/gorilla/sessions"
)

func init() {
	gob.Register(SessionData{})
}

// Cfg configures the session manager.
type Cfg struct {
	// Store handles sessions at the backend (e.g. cookie or filesystem).
	Store sessions.Store

	// Registry makes this the registry flavour: the cookie carries only a
	// session identifier and a server-side registry owns the record, so
	// sessions can be listed and revoked. Mutually exclusive with Store.
	//
	// The three time windows and AllowRenew below belong to the registry's own
	// options in that flavour; setting them here as well is a construction
	// error rather than a silently ignored value.
	Registry Registry

	// HashKey signs the session-identifier cookie and is required in the
	// registry flavour (32 or 64 bytes). BlockKey additionally encrypts it and
	// is optional (16, 24 or 32 bytes): a session identifier is opaque, and a
	// signed one reveals nothing worth hiding. Both are ignored — and rejected
	// — in the stateless flavour, whose keys belong to its Store.
	HashKey, BlockKey []byte

	// SessionDur is the rolling window session duration, renewed on subsequent requests.
	// Default is 1h.
	SessionDur time.Duration
	AllowRenew bool
	// MaxSessionDur forces re-login after this period. Default is 24h.
	MaxSessionDur time.Duration
	// MinWriteSpace is the minimum time between session store writes.
	MinWriteSpace time.Duration
	// CookieName is the session cookie name. Defaults to DefaultCookieName.
	CookieName string

	// SameSite sets the SameSite attribute of the session-identifier cookie.
	// The zero value defaults to http.SameSiteLaxMode.
	//
	// It belongs to the registry flavour, which builds that cookie itself; in
	// the stateless flavour the cookie is the Store's, so set it on the Store's
	// own Options and leave this unset.
	//
	// Set http.SameSiteNoneMode only for a deliberate cross-site deployment: it
	// makes the cookie travel on cross-site POSTs, and this library ships no
	// CSRF protection, so that protection becomes yours to add.
	SameSite http.SameSite

	Logger *slog.Logger
}

// Manager manages session storage and validation. It implements chain.AuthHandler.
type Manager struct {
	store         sessions.Store
	registry      Registry
	codec         *securecookie.SecureCookie
	sessionDur    time.Duration
	allowRenew    bool
	minWriteSpace time.Duration
	maxSessionDur time.Duration
	cookieName    string
	sameSite      http.SameSite
	logger        *slog.Logger
}

const (
	DefaultCookieName = "_c_auth"
	sessionDataKey    = "data"
	SessionMngrName   = "sessionAuth"
)

// New creates a new session Manager.
func New(cfg Cfg) (*Manager, error) {
	if cfg.Store != nil && cfg.Registry != nil {
		return nil, fmt.Errorf("cookieauth: set either Store or Registry, not both: " +
			"the stateless flavour keeps the session in the cookie, the registry flavour keeps it server-side")
	}
	if cfg.Store == nil && cfg.Registry == nil {
		// the wording is constrained: manager_test.go:89 asserts this message
		// contains "store cannot be nil", and that test must not be edited
		return nil, fmt.Errorf("cookieauth: session store cannot be nil: " +
			"set either Store (stateless flavour) or Registry (registry flavour)")
	}
	if cfg.Registry != nil {
		if err := checkRegistryCfg(cfg); err != nil {
			return nil, err
		}
	} else if len(cfg.HashKey) > 0 || len(cfg.BlockKey) > 0 {
		return nil, fmt.Errorf("cookieauth: HashKey and BlockKey belong to the Registry flavour; " +
			"the Store flavour's keys are the Store's own")
	} else if cfg.SameSite != 0 {
		return nil, fmt.Errorf("cookieauth: SameSite belongs to the Registry flavour; " +
			"the Store flavour's cookie is the Store's, so set store.Options.SameSite instead")
	}
	if cfg.SessionDur == 0 {
		cfg.SessionDur = time.Hour
	}
	if cfg.MaxSessionDur == 0 {
		cfg.MaxSessionDur = time.Hour * 24
	}
	if cfg.MinWriteSpace == 0 {
		cfg.MinWriteSpace = time.Minute * 2
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.CookieName == "" {
		cfg.CookieName = DefaultCookieName
	}

	m := Manager{
		sessionDur:    cfg.SessionDur,
		allowRenew:    cfg.AllowRenew,
		minWriteSpace: cfg.MinWriteSpace,
		maxSessionDur: cfg.MaxSessionDur,
		cookieName:    cfg.CookieName,
		sameSite:      resolveSameSite(cfg.SameSite),
		store:         cfg.Store,
		registry:      cfg.Registry,
		logger:        cfg.Logger.With("auth-handler", SessionMngrName),
	}
	if cfg.Registry != nil {
		m.codec = securecookie.New(cfg.HashKey, cfg.BlockKey)
	}
	return &m, nil
}

// checkRegistryCfg validates the registry flavour's own fields. The window
// checks are the point: in this flavour the deadlines belong to the registry's
// options, so a value set here is a misconfiguration the operator must see.
func checkRegistryCfg(cfg Cfg) error {
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"SessionDur", cfg.SessionDur != 0},
		{"MaxSessionDur", cfg.MaxSessionDur != 0},
		{"MinWriteSpace", cfg.MinWriteSpace != 0},
		{"AllowRenew", cfg.AllowRenew},
	} {
		if f.set {
			return fmt.Errorf("cookieauth: %s is not configurable in the Registry flavour; "+
				"set it on the registry's own options (session.Opts) instead", f.name)
		}
	}
	if l := len(cfg.HashKey); l != 32 && l != 64 {
		return fmt.Errorf("cookieauth: HashKey length should be 32 or 64 bytes, got %d", l)
	}
	if l := len(cfg.BlockKey); l != 0 && l != 16 && l != 24 && l != 32 {
		return fmt.Errorf("cookieauth: BlockKey length should be 16, 24 or 32 bytes, got %d", l)
	}
	return checkSameSite(cfg.SameSite)
}

// Name implements chain.AuthHandler.
func (m *Manager) Name() string {
	return SessionMngrName
}

// HandleAuth implements chain.AuthHandler. It validates whether the request has a valid session.
func (m *Manager) HandleAuth(w http.ResponseWriter, r *http.Request) (allowAccess, stopEvaluation bool) {
	data, session, err := m.read(r)
	if err != nil {
		m.logger.Debug("session auth: error reading session", "error", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return false, false
	}
	if data.IsAuthenticated {
		m.logger.Debug("session auth: user authenticated", "user", data.UserId)
		CtxSetUserData(r, data)
		err = m.updateExpiry(data, session, r, w)
		if err != nil {
			m.logger.Debug("session auth: error updating session expiry", "user", data.UserId, "error", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return false, false
		}
		return true, false
	}
	m.logger.Debug("session auth: user not authenticated",
		"user", data.UserId,
		"expiration", data.Expiration,
		"forceReAuth", data.ForceReAuth,
	)
	return false, false
}

// Middleware returns a session-only middleware that allows access when the user has a valid session.
func (m *Manager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ok, _ := m.HandleAuth(w, r); ok {
			next.ServeHTTP(w, r)
			return
		}
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
	})
}

// Verify chain.AuthHandler at compile time.
var _ chain.AuthHandler = (*Manager)(nil)

// LoginUser stores the user as logged-in in the session store.
func (m *Manager) LoginUser(r *http.Request, w http.ResponseWriter, userID string, sessionRenew bool) error {
	if m.registry != nil {
		sessionID, sess, err := m.registry.Create(userID, sessionRenew)
		if err != nil {
			m.logger.Debug("login user: registry create failed", "user", userID, "error", err)
			return err
		}
		m.logger.Debug("login user: created session record",
			"user", userID, "session", sess.ID, "renewExpiration", sess.Renew)
		return m.writeSID(w, sessionID, sess.AbsoluteExpiresAt)
	}
	if !m.allowRenew {
		sessionRenew = false
	}
	authData := SessionData{
		UserData: UserData{
			UserId:          userID,
			IsAuthenticated: true,
		},
		RenewExpiration: sessionRenew,
		Expiration:      time.Now().Add(m.sessionDur),
		ForceReAuth:     time.Now().Add(m.maxSessionDur),
	}
	session, err := m.Get(r, m.cookieName)
	if err != nil {
		m.logger.Debug("login user: error getting session", "user", userID, "error", err)
		return err
	}
	m.logger.Debug("login user: creating session",
		"user", userID,
		"sessionDur", m.sessionDur,
		"maxSessionDur", m.maxSessionDur,
		"renewExpiration", sessionRenew,
	)
	return m.write(r, w, session, authData)
}

// Get returns the session from the store, or a new session on cookie decode errors.
// It is a stateless-flavour method; a registry-flavour caller wants the registry's
// own API (Create, Access, Destroy, plus List/Revoke on the *session.Service itself).
func (m *Manager) Get(r *http.Request, name string) (*sessions.Session, error) {
	if m.registry != nil {
		return nil, fmt.Errorf("cookieauth: Get is a stateless-flavour method; " +
			"registry flavour uses the Registry interface (Create, Access, Destroy)")
	}
	session, err := m.store.Get(r, name)
	if err != nil {
		var multiErr securecookie.MultiError
		if errors.As(err, &multiErr) {
			// securecookie wraps all decode failures (bad MAC, expired,
			// gob type mismatch, etc.) as MultiError. The underlying
			// store always returns a fresh session alongside the error,
			// so it is safe to discard the error and use the empty session.
			return session, nil
		}
		return nil, err
	}
	return session, nil
}

// LogoutUser clears the session.
func (m *Manager) LogoutUser(r *http.Request, w http.ResponseWriter) error {
	if m.registry != nil {
		// clear the cookie even if the record is already gone: a cookie whose
		// record no longer exists costs a registry lookup on every request
		defer m.clearSID(w)
		if sessionID := m.readSID(r); sessionID != "" {
			return m.registry.Destroy(sessionID)
		}
		return nil
	}
	authData := SessionData{
		UserData: UserData{IsAuthenticated: false},
	}
	session, err := m.Get(r, m.cookieName)
	if err != nil {
		return err
	}
	return m.write(r, w, session, authData)
}

// TouchSession renews the rolling session expiry if the session is authenticated and enough
// time has passed since the last write. In the stateless flavour the throttle is MinWriteSpace;
// in the registry flavour the call reduces to one Access and the throttle is the registry's own
// (session.Opts.TouchInterval). Use this in custom handlers that don't use HandleAuth/Middleware
// but still need session renewal.
func (m *Manager) TouchSession(r *http.Request, w http.ResponseWriter) error {
	data, session, err := m.read(r)
	if err != nil || !data.IsAuthenticated {
		return err
	}
	return m.updateExpiry(data, session, r, w)
}

func (m *Manager) updateExpiry(data SessionData, session *sessions.Session, r *http.Request, w http.ResponseWriter) error {
	if m.registry != nil {
		// Access already renewed and touched, subject to the registry's own
		// throttle; there is nothing here to write.
		return nil
	}
	if data.LastUpdate.Add(m.minWriteSpace).After(time.Now()) {
		return nil
	}
	if data.RenewExpiration {
		data.Expiration = time.Now().Add(m.sessionDur)
	}
	return m.write(r, w, session, data)
}

func (m *Manager) write(r *http.Request, w http.ResponseWriter, session *sessions.Session, data SessionData) error {
	data.LastUpdate = time.Now()
	session.Values[sessionDataKey] = data
	return session.Save(r, w)
}

// GetSessData returns session data from the request. In the registry flavour
// this has a side effect: it calls Access, which validates the session, renews
// the idle deadline (when Renew is set), and records the last-seen time.
func (m *Manager) GetSessData(r *http.Request) (SessionData, error) {
	data, _, err := m.read(r)
	return data, err
}

// read returns the session state for the request. In the registry flavour the
// registry is authoritative and the returned *sessions.Session is nil: there is
// no gorilla session to save.
func (m *Manager) read(r *http.Request) (SessionData, *sessions.Session, error) {
	if m.registry != nil {
		return m.readRegistry(r), nil, nil
	}
	session, err := m.Get(r, m.cookieName)
	if err != nil {
		// Cookie is corrupt or contains types from an old build;
		// treat it as "no session" rather than returning a 500.
		m.logger.Debug("session read: discarding undecodable cookie", "cookie", m.cookieName, "error", err)
		if session == nil {
			return SessionData{}, nil, nil
		}
		session.Values = nil
		return SessionData{}, session, nil
	}
	key := session.Values[sessionDataKey]
	if key == nil {
		m.logger.Debug("session read: no session data found in store", "cookie", m.cookieName, "isNew", session.IsNew)
		return SessionData{}, session, nil
	}
	authData := key.(SessionData)
	preVerify := authData.IsAuthenticated
	authData.Verify()
	if preVerify && !authData.IsAuthenticated {
		m.logger.Debug("session read: session expired after verify",
			"user", authData.UserId,
			"expiration", authData.Expiration,
			"forceReAuth", authData.ForceReAuth,
		)
	}
	return authData, session, nil
}

// readRegistry validates the presented identifier against the registry. Every
// failure mode — no cookie, undecodable cookie, unknown, expired or revoked
// session — is the zero SessionData, because all of them mean "not logged in".
func (m *Manager) readRegistry(r *http.Request) SessionData {
	sessionID := m.readSID(r)
	if sessionID == "" {
		return SessionData{}
	}
	sess, ok, err := m.registry.Access(sessionID)
	if err != nil {
		m.logger.Warn("session read: registry access failed", "error", err)
		return SessionData{}
	}
	if !ok {
		return SessionData{}
	}
	return toSessionData(sess)
}

// toSessionData maps a registry record onto the shape every consumer of
// GetSessData and CtxGetUserData already reads.
func toSessionData(sess userauth.Session) SessionData {
	return SessionData{
		UserData: UserData{
			UserId:          sess.UserID,
			SessionID:       sess.ID,
			IsAuthenticated: true,
		},
		Expiration:      sess.IdleExpiresAt,
		RenewExpiration: sess.Renew,
		ForceReAuth:     sess.AbsoluteExpiresAt,
		LastUpdate:      sess.LastSeenAt,
	}
}

// UserData holds identity and auth state for the current request.
type UserData struct {
	UserId string
	// DeviceID is reserved for a consumer-supplied device identifier; the
	// library does not populate it yet.
	DeviceID string
	// SessionID identifies the server-side session record in the registry
	// flavour, and is safe to render and to log — it is not the value in the
	// cookie. It is empty in the stateless flavour, which has no record.
	//
	// It is what a sessions page compares against session.Service.List to mark
	// the caller's own session, and what RevokeAllExcept takes.
	SessionID       string
	IsAuthenticated bool
}

// SessionData is the value stored in the session.
type SessionData struct {
	UserData
	Expiration      time.Time
	RenewExpiration bool
	ForceReAuth     time.Time
	LastUpdate      time.Time
}

// Verify updates IsAuthenticated based on expiration and force-reauth times.
func (d *SessionData) Verify() {
	if d.Expiration.Before(time.Now()) {
		d.IsAuthenticated = false
	}
	if d.ForceReAuth.Before(time.Now()) {
		d.IsAuthenticated = false
	}
}
