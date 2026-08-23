package login_test

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/flow/login"
	"github.com/go-bumbu/userauth/internal/hashutil"
	"github.com/go-bumbu/userauth/service/password"
	"github.com/google/go-cmp/cmp"
	"golang.org/x/crypto/bcrypt"
)

// TestPasswordMethodCorruptHashIsAFailedLoginNotAnError pins the one place where
// this engine deliberately discards the distinction service/password now makes:
// a broken account record must not turn a login attempt into a 500, but it must
// not disappear either.
func TestPasswordMethodCorruptHashIsAFailedLoginNotAnError(t *testing.T) {
	users := &fakeUsers{Users: []fakeUser{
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
	users := &fakeUsers{Users: []fakeUser{
		{Id: "bob", HashPw: hashutil.MustHashPassword("secret"), Enabled: true},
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
	users := &fakeUsers{Users: []fakeUser{
		{Id: "bob", HashPw: hashutil.MustHashPassword("secret"), Enabled: true},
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

type recordingIssuer struct {
	calls int
}

func (r *recordingIssuer) Generate(userID string) (string, time.Time, error) {
	r.calls++
	return "123456", time.Now().Add(10 * time.Minute), nil
}

type recordingDeliverer struct {
	to []string
}

func (d *recordingDeliverer) Deliver(_ context.Context, to, code string, _ time.Time) error {
	d.to = append(d.to, to)
	return nil
}

func TestCodeMethodInitiateRequiresAVerifiedPrimaryEmail(t *testing.T) {
	tcs := []struct {
		name      string
		user      userauth.User
		wantErr   bool
		wantTo    string
		wantCodes int
	}{
		{
			name:      "verified primary email is used",
			user:      userauth.User{ID: "u1", LoginID: "u1@example.com", PrimaryEmail: "u1@example.com", PrimaryEmailVerified: true},
			wantTo:    "u1@example.com",
			wantCodes: 1,
		},
		{
			name:    "unverified primary email is not a recipient",
			user:    userauth.User{ID: "u2", LoginID: "u2@example.com", PrimaryEmail: "u2@example.com"},
			wantErr: true,
		},
		{
			name:    "login id is no longer a fallback",
			user:    userauth.User{ID: "u3", LoginID: "u3@example.com"},
			wantErr: true,
		},
		{
			name:    "no address at all",
			user:    userauth.User{ID: "u4", LoginID: "u4"},
			wantErr: true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			issuer := &recordingIssuer{}
			deliverer := &recordingDeliverer{}
			m := login.CodeMethod{
				MethodID: login.MethodEmail,
				Issuer:   issuer,
				Deliver:  deliverer,
			}

			err := m.Initiate(context.Background(), tc.user)

			if tc.wantErr {
				if err == nil {
					t.Fatal("expected an error, got nil")
				}
				// A user with no verified address must not consume a code: a
				// fresh code replaces any live one and resets its attempt count.
				if issuer.calls != 0 {
					t.Errorf("generated %d codes, want 0", issuer.calls)
				}
				if len(deliverer.to) != 0 {
					t.Errorf("delivered to %v, want no delivery", deliverer.to)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if issuer.calls != tc.wantCodes {
				t.Errorf("generated %d codes, want %d", issuer.calls, tc.wantCodes)
			}
			if diff := cmp.Diff([]string{tc.wantTo}, deliverer.to); diff != "" {
				t.Errorf("delivery recipients mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCodeMethodRecipientHookOverridesTheDefault(t *testing.T) {
	issuer := &recordingIssuer{}
	deliverer := &recordingDeliverer{}
	m := login.CodeMethod{
		MethodID: login.MethodEmail,
		Issuer:   issuer,
		Deliver:  deliverer,
		// the documented one-line restoration of the old LoginID behaviour
		Recipient: func(u userauth.User) string { return u.LoginID },
	}

	err := m.Initiate(context.Background(), userauth.User{ID: "u1", LoginID: "u1@example.com"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if diff := cmp.Diff([]string{"u1@example.com"}, deliverer.to); diff != "" {
		t.Errorf("delivery recipients mismatch (-want +got):\n%s", diff)
	}
}

func TestCodeMethodRecipientHookReturningEmptyIsNoRecipient(t *testing.T) {
	issuer := &recordingIssuer{}
	deliverer := &recordingDeliverer{}
	m := login.CodeMethod{
		MethodID:  login.MethodEmail,
		Issuer:    issuer,
		Deliver:   deliverer,
		Recipient: func(userauth.User) string { return "" },
	}

	if err := m.Initiate(context.Background(), userauth.User{ID: "u1", PrimaryEmail: "x@y.z", PrimaryEmailVerified: true}); err == nil {
		t.Fatal("expected an error, got nil")
	}
	if issuer.calls != 0 {
		t.Errorf("generated %d codes, want 0", issuer.calls)
	}
}
