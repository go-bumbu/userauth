package basicauth_test

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/auth/basicauth"
	"github.com/go-bumbu/userauth/internal/hashutil"
	"github.com/go-bumbu/userauth/service/password"
	"github.com/go-bumbu/userauth/service/throttle"
	throttlememory "github.com/go-bumbu/userauth/service/throttle/store/memory"
	"golang.org/x/crypto/bcrypt"
)

type dummyUser struct {
	user string
	pass string
}

func (st dummyUser) GetUser(id string) (userauth.User, error) {
	if st.user == "" {
		st.user = "admin"
	}
	if st.pass == "" {
		st.pass = hashutil.MustHashPassword("admin")
	}
	return userauth.User{
		ID:      st.user,
		LoginID: st.user,
		HashPw:  st.pass,
		Enabled: true,
	}, nil
}

func (st dummyUser) GetUserByLogin(loginID string) (userauth.User, error) {
	return st.GetUser(loginID)
}

// mustHandler builds a handler for a test, defaulting the password verifier so
// each test only names the fields it cares about.
func mustHandler(t *testing.T, cfg basicauth.Cfg) *basicauth.AuthHandler {
	t.Helper()
	if cfg.Password == nil {
		cfg.Password = mustPasswordService()
	}
	h, err := basicauth.New(cfg)
	if err != nil {
		t.Fatalf("basicauth.New: %v", err)
	}
	return h
}

// mustPasswordService verifies at bcrypt's minimum cost; the fixtures hash
// through hashutil at the default, which verifies just the same.
func mustPasswordService() *password.Service {
	svc, err := password.NewService(password.Opts{Cost: bcrypt.MinCost})
	if err != nil {
		panic(err)
	}
	return svc
}

func dummyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		//w.WriteHeader(statusCode)
		_, _ = fmt.Fprint(w, "protected")
	})
}

func TestBasicAuthResponseCode(t *testing.T) {

	tcs := []struct {
		name               string
		request            func() *http.Request
		expectedStatusCode int
	}{
		{
			name: "expect 401 without auth info",
			request: func() *http.Request {
				req := httptest.NewRequest(http.MethodGet, "/bla", nil)
				return req
			},
			expectedStatusCode: http.StatusUnauthorized,
		},
		{
			name: "expect 401 on wrong auth credentials",
			request: func() *http.Request {
				req := httptest.NewRequest(http.MethodGet, "/bla", nil)
				req.SetBasicAuth("admin", "wrong")
				return req
			},
			expectedStatusCode: http.StatusUnauthorized,
		},
		{
			name: "expect 200 on correct credentials",
			request: func() *http.Request {
				req := httptest.NewRequest(http.MethodGet, "/bla", nil)
				req.SetBasicAuth("admin", "admin")
				return req
			},
			expectedStatusCode: http.StatusOK,
		},
	}

	dummy := dummyHandler()

	basicAuth := mustHandler(t, basicauth.Cfg{Users: dummyUser{}, Enforce: true})

	handler := basicAuth.Middleware(dummy)

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {

			mux := http.NewServeMux()
			mux.Handle("GET /", handler)

			respRec := httptest.NewRecorder()
			mux.ServeHTTP(respRec, tc.request())
			resp := respRec.Result()

			if resp.StatusCode != tc.expectedStatusCode {
				t.Errorf("got unexpected response code expected: %d, got: %d", tc.expectedStatusCode, resp.StatusCode)
			}
		})
	}
}

// fakeUserStore returns a fixed user or error, allowing to exercise all verify branches.
type fakeUserStore struct {
	user userauth.User
	err  error
}

func (st fakeUserStore) GetUser(_ string) (userauth.User, error) {
	return st.user, st.err
}

func (st fakeUserStore) GetUserByLogin(loginID string) (userauth.User, error) {
	return st.GetUser(loginID)
}

func TestThrottle(t *testing.T) {
	newThrottled := func() *basicauth.AuthHandler {
		return mustHandler(t, basicauth.Cfg{
			Users: dummyUser{},
			Throttle: &throttle.Backoff{
				Store:        throttlememory.New(),
				FreeFailures: 1,
				BaseDelay:    time.Hour, // effectively "until the test ends"
			},
		})
	}

	t.Run("wrong passwords throttle even the correct one", func(t *testing.T) {
		auth := newThrottled()
		for i := 0; i < 2; i++ {
			if loggedIn, _ := auth.HandleAuth(httptest.NewRecorder(), basicAuthReq("admin", "wrong")); loggedIn {
				t.Fatal("wrong password must not log in")
			}
		}
		if loggedIn, _ := auth.HandleAuth(httptest.NewRecorder(), basicAuthReq("admin", "admin")); loggedIn {
			t.Fatal("throttled request must be a credential failure, even with correct credentials")
		}
	})

	t.Run("unknown usernames throttle like existing ones", func(t *testing.T) {
		auth := mustHandler(t, basicauth.Cfg{
			Users: fakeUserStore{err: userauth.ErrUserNotFound},
			Throttle: &throttle.Backoff{
				Store:        throttlememory.New(),
				FreeFailures: 1,
				BaseDelay:    time.Hour,
			},
		})
		respRec := httptest.NewRecorder()
		for i := 0; i < 3; i++ {
			if loggedIn, _ := auth.HandleAuth(respRec, basicAuthReq("ghost", "guess")); loggedIn {
				t.Fatal("unknown user must not log in")
			}
		}
		// throttled requests stay plain credential failures: no 5xx, no signal
		if respRec.Result().StatusCode == http.StatusInternalServerError {
			t.Fatal("throttling must not surface as an internal error")
		}
	})

	t.Run("success resets the count", func(t *testing.T) {
		// budget of 2: one failure leaves the account usable
		auth := mustHandler(t, basicauth.Cfg{
			Users: dummyUser{},
			Throttle: &throttle.Backoff{
				Store:        throttlememory.New(),
				FreeFailures: 2,
				BaseDelay:    time.Hour,
			},
		})
		if loggedIn, _ := auth.HandleAuth(httptest.NewRecorder(), basicAuthReq("admin", "wrong")); loggedIn {
			t.Fatal("wrong password must not log in")
		}
		if loggedIn, _ := auth.HandleAuth(httptest.NewRecorder(), basicAuthReq("admin", "admin")); !loggedIn {
			t.Fatal("one failure is within the free budget; correct login should pass")
		}
		// the reset gives a fresh free failure
		if loggedIn, _ := auth.HandleAuth(httptest.NewRecorder(), basicAuthReq("admin", "wrong")); loggedIn {
			t.Fatal("wrong password must not log in")
		}
		if loggedIn, _ := auth.HandleAuth(httptest.NewRecorder(), basicAuthReq("admin", "admin")); !loggedIn {
			t.Fatal("correct login after reset should pass")
		}
	})

	t.Run("usernames throttle independently", func(t *testing.T) {
		auth := newThrottled()
		for i := 0; i < 2; i++ {
			_, _ = auth.HandleAuth(httptest.NewRecorder(), basicAuthReq("admin", "wrong"))
		}
		// "admin" is throttled now, a different username is not (dummyUser
		// treats every username as admin/admin, so "other" can still log in)
		if loggedIn, _ := auth.HandleAuth(httptest.NewRecorder(), basicAuthReq("other", "admin")); !loggedIn {
			t.Fatal("failures for one username must not throttle another")
		}
	})
}

func TestNewRequiresItsDependencies(t *testing.T) {
	tests := map[string]basicauth.Cfg{
		"without a user store": {Password: mustPasswordService()},
		"without a verifier":   {Users: dummyUser{}},
	}
	for name, cfg := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := basicauth.New(cfg); err == nil {
				t.Error("basicauth.New: want an error naming the missing dependency, got nil")
			}
		})
	}
}

// TestCorruptHashDeniesAccessAndLogs pins the same trade-off the login engine
// makes: an account whose stored hash cannot be checked is unauthorized rather
// than a 500, but the operator gets a log line instead of silence.
func TestCorruptHashDeniesAccessAndLogs(t *testing.T) {
	logs := &strings.Builder{}
	auth := mustHandler(t, basicauth.Cfg{
		Users:  dummyUser{user: "admin", pass: "this is not a hash"},
		Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn})),
	})

	respRec := httptest.NewRecorder()
	loggedIn, _ := auth.HandleAuth(respRec, basicAuthReq("admin", "admin"))
	if loggedIn {
		t.Error("a user with an unusable stored hash must not log in")
	}
	if respRec.Result().StatusCode == http.StatusInternalServerError {
		t.Error("an unusable stored hash must not surface as an internal error")
	}
	if !strings.Contains(logs.String(), "unusable") {
		t.Errorf("nothing logged about the unusable hash, got %q", logs.String())
	}
}

func TestName(t *testing.T) {
	basicAuth := mustHandler(t, basicauth.Cfg{Users: dummyUser{}})
	if got := basicAuth.Name(); got != "basicauth" {
		t.Errorf("expected handler name %q, got: %q", "basicauth", got)
	}
}

func basicAuthReq(user, pass string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/bla", nil)
	req.SetBasicAuth(user, pass)
	return req
}

func TestHandleAuth(t *testing.T) {
	enabledUser := userauth.User{
		ID: "admin", LoginID: "admin",
		HashPw:  hashutil.MustHashPassword("admin"),
		Enabled: true,
	}

	tcs := []struct {
		name           string
		store          userauth.UserGetter
		enforce        bool
		request        *http.Request
		wantLoggedIn   bool
		wantStop       bool
		wantStatusCode int
		wantAuthHeader bool
	}{
		{
			name:           "correct credentials, not enforced",
			store:          fakeUserStore{user: enabledUser},
			request:        basicAuthReq("admin", "admin"),
			wantLoggedIn:   true,
			wantStatusCode: http.StatusOK,
		},
		{
			name:           "correct credentials, enforced sets WWW-Authenticate and stops evaluation",
			store:          fakeUserStore{user: enabledUser},
			enforce:        true,
			request:        basicAuthReq("admin", "admin"),
			wantLoggedIn:   true,
			wantStop:       true,
			wantStatusCode: http.StatusOK,
			wantAuthHeader: true,
		},
		{
			name:           "no auth header, not enforced",
			store:          fakeUserStore{user: enabledUser},
			request:        httptest.NewRequest(http.MethodGet, "/bla", nil),
			wantStatusCode: http.StatusOK,
		},
		{
			name:           "user not found is a credential failure",
			store:          fakeUserStore{err: userauth.ErrUserNotFound},
			request:        basicAuthReq("admin", "admin"),
			wantStatusCode: http.StatusOK,
		},
		{
			name:           "disabled user error is a credential failure",
			store:          fakeUserStore{err: userauth.ErrUserDisabled},
			request:        basicAuthReq("admin", "admin"),
			wantStatusCode: http.StatusOK,
		},
		{
			name: "disabled user flag is a credential failure",
			store: fakeUserStore{user: userauth.User{
				ID: "admin", LoginID: "admin",
				HashPw:  hashutil.MustHashPassword("admin"),
				Enabled: false,
			}},
			request:        basicAuthReq("admin", "admin"),
			wantStatusCode: http.StatusOK,
		},
		{
			name: "malformed stored hash is a credential failure",
			store: fakeUserStore{user: userauth.User{ //nolint:gosec // not a credential, malformed-hash fixture
				ID: "admin", LoginID: "admin",
				HashPw:  "not-a-valid-hash",
				Enabled: true,
			}},
			request:        basicAuthReq("admin", "admin"),
			wantStatusCode: http.StatusOK,
		},
		{
			name:           "internal store error returns 500",
			store:          fakeUserStore{err: errors.New("db is down")},
			request:        basicAuthReq("admin", "admin"),
			wantStatusCode: http.StatusInternalServerError,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			basicAuth := mustHandler(t, basicauth.Cfg{Users: tc.store, Enforce: tc.enforce})
			respRec := httptest.NewRecorder()

			loggedIn, stop := basicAuth.HandleAuth(respRec, tc.request)

			if loggedIn != tc.wantLoggedIn {
				t.Errorf("expected loggedIn: %v, got: %v", tc.wantLoggedIn, loggedIn)
			}
			if stop != tc.wantStop {
				t.Errorf("expected stopEvaluation: %v, got: %v", tc.wantStop, stop)
			}

			resp := respRec.Result()
			if resp.StatusCode != tc.wantStatusCode {
				t.Errorf("expected status code: %d, got: %d", tc.wantStatusCode, resp.StatusCode)
			}
			gotHeader := resp.Header.Get("WWW-Authenticate") != ""
			if gotHeader != tc.wantAuthHeader {
				t.Errorf("expected WWW-Authenticate header presence: %v, got: %v", tc.wantAuthHeader, gotHeader)
			}
		})
	}
}
