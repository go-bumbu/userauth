package basicauth

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/service/password"
	"github.com/go-bumbu/userauth/service/throttle"
	throttlememory "github.com/go-bumbu/userauth/service/throttle/store/memory"
)

// AuthHandler verifies if basic auth information is present in the request and allows to log-in if credentials match.
// If Enforce is set to true, the handler will signal the authenticator to stop evaluating any other authenticator
// but prompt the browser to ask for basicauth credentials.
// If Enforce is ste to false, the handler will only verify for existing basic auth headers, but eventually if
// the provided ones do not match a 401 is returned and the user is never promoted to provide credentials.
type AuthHandler struct {
	users    userauth.UserGetter
	password PasswordVerifier
	message  string
	enforce  bool
	throttle *throttle.Backoff
	logger   *slog.Logger
}

const DefaultAuthMsg = "Authenticate"

// PasswordVerifier checks a plaintext password against a user's stored hash.
// *password.Service implements it, and owns the algorithm, the cost and the
// upgrade of hashes that are weaker than the deployment wants. The interface is
// declared here so this handler consumes a capability rather than a hashing
// algorithm — verifying on its own is how basicauth and the login engine came to
// hash at two different costs.
type PasswordVerifier interface {
	Verify(user userauth.User, plaintext string) (bool, error)
}

// Cfg configures an AuthHandler. Users and Password are required.
type Cfg struct {
	// Users resolves the submitted username.
	Users userauth.UserGetter
	// Password verifies the submitted password. Required: there is no fallback
	// to a default cost.
	Password PasswordVerifier
	// Message is the realm the browser shows in its credentials prompt; empty
	// uses DefaultAuthMsg. It is only sent when Enforce is true.
	Message string
	// Enforce makes this handler the one that challenges: it stops the
	// authenticator chain and asks the browser for credentials. With Enforce
	// false the handler only checks credentials that are already present and
	// lets the chain continue.
	Enforce bool
	// Throttle slows down repeated failures, keyed by the submitted username —
	// existing or not — so wrong passwords, unknown users and disabled users all
	// slow down identically. Nil gets an in-memory backoff with the package
	// defaults: per-instance state, lost on restart, so multi-instance
	// deployments should pass one backed by service/throttle/store/db (the store
	// may be shared with a login flow's throttle; entries are namespaced with
	// the basicauth method key). It cannot be disabled — basic auth sends a
	// password on every request, which is the easiest credential in the library
	// to grind against.
	Throttle *throttle.Backoff
	Logger   *slog.Logger
}

// New creates a basic-auth handler.
func New(cfg Cfg) (*AuthHandler, error) {
	if cfg.Users == nil {
		return nil, errors.New("basicauth: Users is required")
	}
	if cfg.Password == nil {
		return nil, errors.New("basicauth: Password is required")
	}
	if cfg.Message == "" {
		cfg.Message = DefaultAuthMsg
	}
	if cfg.Throttle == nil {
		cfg.Throttle = &throttle.Backoff{Store: throttlememory.New()}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}

	return &AuthHandler{
		users:    cfg.Users,
		password: cfg.Password,
		message:  cfg.Message,
		enforce:  cfg.Enforce,
		throttle: cfg.Throttle,
		logger:   cfg.Logger.With("auth-handler", basicAuthName),
	}, nil
}

const basicAuthName = "basicauth"

func (auth *AuthHandler) Name() string {
	return basicAuthName
}

func (auth *AuthHandler) HandleAuth(w http.ResponseWriter, r *http.Request) (loggedIn, stopEvaluation bool) {
	l, s, _ := auth.handleAuth(w, r)
	return l, s
}

func (auth *AuthHandler) handleAuth(w http.ResponseWriter, r *http.Request) (loggedIn, stopEvaluation bool, username string) {

	stopEvaluation = false
	if auth.enforce {
		stopEvaluation = true
	}

	username, pw, ok := r.BasicAuth()
	loggedIn = false
	if ok {
		var err error
		loggedIn, err = auth.verify(username, pw)
		if err != nil {
			http.Error(w, fmt.Sprintf("Error while checking user login: %v", err), http.StatusInternalServerError)
			return
		}
	}
	if auth.enforce {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm="%s", charset="UTF-8"`, auth.message))
	}
	return
}

// throttleKey namespaces this handler's entries in a shared throttle store.
const throttleKey = "basicauth"

// verify checks the credentials against the user store under the backoff
// throttle. Unknown user, disabled user, wrong password, a malformed stored
// hash and a throttled request are all credential failures (false, nil); an
// error is an internal store failure.
func (auth *AuthHandler) verify(username, plaintext string) (bool, error) {
	if auth.throttle != nil {
		// the retry-after is deliberately dropped: a throttled request must
		// stay indistinguishable from wrong credentials
		allowed, _, err := auth.throttle.Allow(username, throttleKey)
		if err != nil {
			return false, err
		}
		if !allowed {
			auth.logger.Debug("throttled", "username", username)
			return false, nil
		}
	}
	ok, err := auth.checkCredentials(username, plaintext)
	if err != nil || auth.throttle == nil {
		return ok, err
	}
	if !ok {
		if err := auth.throttle.Fail(username, throttleKey); err != nil {
			return false, err
		}
		return false, nil
	}
	if err := auth.throttle.Success(username, throttleKey); err != nil {
		return false, err
	}
	return true, nil
}

// checkCredentials is the throttle-free credential check. Unknown user,
// disabled user, wrong password and a stored hash nobody can check are all
// credential failures (false, nil); an error is an internal store failure.
func (auth *AuthHandler) checkCredentials(username, plaintext string) (bool, error) {
	user, err := auth.users.GetUserByLogin(username)
	if err != nil {
		if errors.Is(err, userauth.ErrUserNotFound) || errors.Is(err, userauth.ErrUserDisabled) {
			return false, nil
		}
		return false, err
	}
	if !user.Enabled {
		return false, nil
	}
	ok, err := auth.password.Verify(user, plaintext)
	if err != nil {
		if errors.Is(err, password.ErrUnusableHash) {
			// a hash nobody can check is a credential this user cannot satisfy,
			// so the request is unauthorized rather than a 500 — but it is a
			// broken account record, not a wrong password, and hiding it
			// entirely is how it stays broken
			auth.logger.Warn("stored password hash is unusable", "username", username, "error", err)
			return false, nil
		}
		return false, err
	}
	return ok, nil
}

func (auth *AuthHandler) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		canLogin, _, userName := auth.handleAuth(w, r)
		if canLogin {
			auth.logger.Debug("login successful", "username", userName)
			next.ServeHTTP(w, r)
			return
		} else {
			auth.logger.Debug("login unsuccessful", "username", userName)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

	})
}
