package user_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/go-bumbu/userauth/service/user"
)

// spyRevoker records the users it was asked to sign out.
type spyRevoker struct {
	calls []string
	err   error
}

func (s *spyRevoker) RevokeAll(userID string) (int, error) {
	s.calls = append(s.calls, userID)
	if s.err != nil {
		return 0, s.err
	}
	return 1, nil
}

func TestSetPasswordHashRevokesSessions(t *testing.T) {
	spy := &spyRevoker{}
	svc, _ := newService(t, user.Opts{OnCredentialChange: []user.SessionRevoker{spy}})
	id := mustUser(t, svc, "someone")

	if err := svc.SetPasswordHash(id, hashOf(t, "new-password")); err != nil {
		t.Fatalf("SetPasswordHash: %v", err)
	}
	if len(spy.calls) != 1 || spy.calls[0] != id {
		t.Errorf("revoker calls = %v, want one call for %q", spy.calls, id)
	}
}

// TestUpgradePasswordHashRevokesNothing is the regression test for the trap this
// whole hook was designed around: password.Service's rehash-on-login writes a
// new hash through UpgradePasswordHash on an ordinary login. If that fired the
// hook, raising the bcrypt cost would sign the entire user base out, one login
// at a time.
func TestUpgradePasswordHashRevokesNothing(t *testing.T) {
	spy := &spyRevoker{}
	svc, _ := newService(t, user.Opts{OnCredentialChange: []user.SessionRevoker{spy}})
	id := mustUser(t, svc, "someone")

	if err := svc.UpgradePasswordHash(id, hashOf(t, "same-password")); err != nil {
		t.Fatalf("UpgradePasswordHash: %v", err)
	}
	if len(spy.calls) != 0 {
		t.Errorf("a cost upgrade revoked sessions for %v", spy.calls)
	}
}

func TestSetEnabledFalseRevokesSessionsAndTrueDoesNot(t *testing.T) {
	for _, tc := range []struct {
		name      string
		enabled   bool
		wantCalls int
	}{
		{"disable revokes", false, 1},
		{"enable revokes nothing", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spy := &spyRevoker{}
			svc, _ := newService(t, user.Opts{OnCredentialChange: []user.SessionRevoker{spy}})
			id := mustUser(t, svc, "someone")

			if err := svc.SetEnabled(id, tc.enabled); err != nil {
				t.Fatalf("SetEnabled: %v", err)
			}
			if len(spy.calls) != tc.wantCalls {
				t.Errorf("revoker calls = %v, want %d", spy.calls, tc.wantCalls)
			}
		})
	}
}

// TestSetLoginIDRevokesNothing pins the promise SetLoginID's doc comment
// already makes: the canonical identity does not move, so sessions survive a
// rename.
func TestSetLoginIDRevokesNothing(t *testing.T) {
	spy := &spyRevoker{}
	svc, _ := newService(t, user.Opts{OnCredentialChange: []user.SessionRevoker{spy}})
	id := mustUser(t, svc, "someone")

	if err := svc.SetLoginID(id, "someone-else"); err != nil {
		t.Fatalf("SetLoginID: %v", err)
	}
	if len(spy.calls) != 0 {
		t.Errorf("a rename revoked sessions for %v", spy.calls)
	}
}

// TestRevocationFailureIsReportedButTheHashIsStored is the error policy: the
// write already happened, so swallowing the failure would leave live sessions
// nobody knows about, and rolling back is not possible.
func TestRevocationFailureIsReportedButTheHashIsStored(t *testing.T) {
	spy := &spyRevoker{err: errors.New("registry down")}
	svc, _ := newService(t, user.Opts{OnCredentialChange: []user.SessionRevoker{spy}})
	id := mustUser(t, svc, "someone")

	hash := hashOf(t, "new-password")
	err := svc.SetPasswordHash(id, hash)
	if !errors.Is(err, user.ErrSessionRevocationFailed) {
		t.Fatalf("err = %v, want it to wrap ErrSessionRevocationFailed", err)
	}
	got, err2 := svc.GetUser(id)
	if err2 != nil {
		t.Fatalf("GetUser: %v", err2)
	}
	if got.HashPw != hash {
		t.Error("the new hash must be stored even when revocation failed")
	}
}

func TestEveryRevokerRunsEvenAfterOneFails(t *testing.T) {
	bad := &spyRevoker{err: fmt.Errorf("nope")}
	good := &spyRevoker{}
	svc, _ := newService(t, user.Opts{
		OnCredentialChange: []user.SessionRevoker{bad, good},
	})
	id := mustUser(t, svc, "someone")

	if err := svc.SetPasswordHash(id, hashOf(t, "new-password")); err == nil {
		t.Fatal("want an error")
	}
	if len(good.calls) != 1 {
		t.Error("a failing revoker stopped the rest of the list")
	}
}

func TestNoRevokersIsFine(t *testing.T) {
	svc, _ := newService(t, user.Opts{})
	id := mustUser(t, svc, "someone")
	if err := svc.SetPasswordHash(id, hashOf(t, "new-password")); err != nil {
		t.Errorf("SetPasswordHash with no revokers: %v", err)
	}
}
