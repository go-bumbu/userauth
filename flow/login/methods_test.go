package login_test

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/flow/login"
	"github.com/go-bumbu/userauth/service/password"
	"github.com/go-bumbu/userauth/userstore/staticusers"
	"golang.org/x/crypto/bcrypt"
)

// TestPasswordMethodCorruptHashIsAFailedLoginNotAnError pins the one place where
// this engine deliberately discards the distinction service/password now makes:
// a broken account record must not turn a login attempt into a 500, but it must
// not disappear either.
func TestPasswordMethodCorruptHashIsAFailedLoginNotAnError(t *testing.T) {
	users := &staticusers.Users{Users: []staticusers.User{
		{Id: "broken", HashPw: "this is not a hash", Enabled: true},
	}}
	logs := &strings.Builder{}
	method := login.PasswordMethod{
		Users:    users,
		Password: newPasswordService(t),
		Logger:   slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn})),
	}

	ok, err := method.Verify("broken", "anything")
	if err != nil {
		t.Fatalf("Verify: err = %v, want nil — a corrupt hash is a failed login", err)
	}
	if ok {
		t.Error("Verify reported success against an unusable hash")
	}
	if !strings.Contains(logs.String(), "unusable") {
		t.Errorf("nothing logged about the unusable hash, got %q", logs.String())
	}
}

func TestPasswordMethodRequiresPassword(t *testing.T) {
	users := &staticusers.Users{Users: []staticusers.User{
		{Id: "bob", HashPw: userauth.MustHashPassword("secret"), Enabled: true},
	}}

	tests := map[string]login.PasswordMethod{
		"without a verifier":   {Users: users},
		"without a user store": {Password: newPasswordService(t)},
	}
	for name, method := range tests {
		t.Run(name, func(t *testing.T) {
			ok, err := method.Verify("bob", "secret")
			if err == nil {
				t.Fatal("Verify: want an error naming the missing dependency, got nil")
			}
			if ok {
				t.Error("Verify reported success without a verifier")
			}
		})
	}
}

func TestPasswordMethodVerifiesThroughTheService(t *testing.T) {
	users := &staticusers.Users{Users: []staticusers.User{
		{Id: "bob", HashPw: userauth.MustHashPassword("secret"), Enabled: true},
	}}
	method := login.PasswordMethod{Users: users, Password: newPasswordService(t)}

	if ok, err := method.Verify("bob", "secret"); err != nil || !ok {
		t.Errorf("Verify with the right password = (%t, %v), want (true, nil)", ok, err)
	}
	if ok, err := method.Verify("bob", "wrong"); err != nil || ok {
		t.Errorf("Verify with a wrong password = (%t, %v), want (false, nil)", ok, err)
	}
	// an unknown user is a credential failure, as before: the engine has already
	// resolved the user, so this only happens in a race with a deletion
	if ok, err := method.Verify("nobody", "secret"); err != nil || ok {
		t.Errorf("Verify for an unknown user = (%t, %v), want (false, nil)", ok, err)
	}
}

func newPasswordService(t *testing.T) *password.Service {
	t.Helper()
	svc, err := password.NewService(password.Opts{Cost: bcrypt.MinCost})
	if err != nil {
		t.Fatalf("password.NewService: %v", err)
	}
	return svc
}

// mustPasswordService is the same for Example functions, which have no *testing.T.
func mustPasswordService() *password.Service {
	svc, err := password.NewService(password.Opts{Cost: bcrypt.MinCost})
	if err != nil {
		panic(err)
	}
	return svc
}
