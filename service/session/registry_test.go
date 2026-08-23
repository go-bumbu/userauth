package session

import (
	"errors"
	"testing"
	"time"
)

func TestListIsScopedToTheUserAndOldestFirst(t *testing.T) {
	svc, _, clock := newTestService(t, Opts{})
	_, first, err := svc.Create("u1", false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	*clock = clock.Add(time.Minute)
	_, second, err := svc.Create("u1", false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, _, err := svc.Create("u2", false); err != nil {
		t.Fatalf("Create for u2: %v", err)
	}

	got, err := svc.List("u1")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d sessions, want 2", len(got))
	}
	if got[0].ID != first.ID || got[1].ID != second.ID {
		t.Errorf("wrong order: %s, %s", got[0].ID, got[1].ID)
	}
	if got[0].UserID != "u1" {
		t.Errorf("UserID = %q, want u1", got[0].UserID)
	}
}

func TestRevokeIsOwnershipChecked(t *testing.T) {
	svc, _, _ := newTestService(t, Opts{})
	sid, sess, err := svc.Create("u1", false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	if err := svc.Revoke("u2", sess.ID); !errors.Is(err, ErrSessionNotFound) {
		t.Errorf("foreign revoke = %v, want ErrSessionNotFound", err)
	}
	if _, ok, _ := svc.Access(sid); !ok {
		t.Fatal("a foreign revoke must not have deleted the session")
	}
	if err := svc.Revoke("u1", "nosuchid"); !errors.Is(err, ErrSessionNotFound) {
		t.Errorf("absent revoke = %v, want ErrSessionNotFound", err)
	}
	if err := svc.Revoke("u1", sess.ID); err != nil {
		t.Fatalf("owner revoke: %v", err)
	}
	if _, ok, _ := svc.Access(sid); ok {
		t.Error("a revoked session must not authenticate")
	}
}

func TestRevokeAllAndExcept(t *testing.T) {
	svc, _, _ := newTestService(t, Opts{})
	var ids []string
	var sids []string
	for i := 0; i < 3; i++ {
		sid, sess, err := svc.Create("u1", false)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		ids = append(ids, sess.ID)
		sids = append(sids, sid)
	}
	if _, _, err := svc.Create("u2", false); err != nil {
		t.Fatalf("Create for u2: %v", err)
	}

	n, err := svc.RevokeAllExcept("u1", ids[1])
	if err != nil {
		t.Fatalf("RevokeAllExcept: %v", err)
	}
	if n != 2 {
		t.Errorf("revoked %d, want 2", n)
	}
	if _, ok, _ := svc.Access(sids[1]); !ok {
		t.Error("the excepted session should still authenticate")
	}
	if _, ok, _ := svc.Access(sids[0]); ok {
		t.Error("a revoked session should not authenticate")
	}
	if other, _ := svc.List("u2"); len(other) != 1 {
		t.Error("another user's sessions were revoked")
	}

	n, err = svc.RevokeAll("u1")
	if err != nil {
		t.Fatalf("RevokeAll: %v", err)
	}
	if n != 1 {
		t.Errorf("revoked %d, want 1", n)
	}
	left, err := svc.List("u1")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(left) != 0 {
		t.Errorf("%d sessions survived RevokeAll", len(left))
	}
}

// TestPurgeUserSatisfiesTheCascade pins the shape user.Purger matches
// structurally: PurgeUser(string) error, and it must be RevokeAll's effect.
func TestPurgeUserSatisfiesTheCascade(t *testing.T) {
	svc, _, _ := newTestService(t, Opts{})
	if _, _, err := svc.Create("u1", false); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, _, err := svc.Create("u2", false); err != nil {
		t.Fatalf("Create: %v", err)
	}

	var purger interface{ PurgeUser(string) error } = svc
	if err := purger.PurgeUser("u1"); err != nil {
		t.Fatalf("PurgeUser: %v", err)
	}
	if got, _ := svc.List("u1"); len(got) != 0 {
		t.Errorf("%d sessions survived the purge", len(got))
	}
	if got, _ := svc.List("u2"); len(got) != 1 {
		t.Error("purging u1 removed u2's session")
	}
	if err := purger.PurgeUser("nosuchuser"); err != nil {
		t.Errorf("purging an unknown user = %v, want nil", err)
	}
}

// TestSessionRevokerShape pins the interface service/user declares for the
// credential-change hook. If this stops compiling, the hook silently stops
// firing, because it is matched structurally.
func TestSessionRevokerShape(t *testing.T) {
	svc, _, _ := newTestService(t, Opts{})
	var revoker interface {
		RevokeAll(userID string) (int, error)
	} = svc
	if _, err := revoker.RevokeAll("nobody"); err != nil {
		t.Errorf("RevokeAll on an unknown user = %v, want nil", err)
	}
}

func TestPurgeExpiredUsesTheServiceClock(t *testing.T) {
	svc, _, clock := newTestService(t, Opts{
		IdleTimeout:     time.Hour,
		AbsoluteTimeout: 2 * time.Hour,
	})
	if _, _, err := svc.Create("u1", false); err != nil {
		t.Fatalf("Create: %v", err)
	}
	n, err := svc.PurgeExpired()
	if err != nil {
		t.Fatalf("PurgeExpired: %v", err)
	}
	if n != 0 {
		t.Errorf("purged %d live sessions", n)
	}

	*clock = clock.Add(3 * time.Hour)
	n, err = svc.PurgeExpired()
	if err != nil {
		t.Fatalf("PurgeExpired: %v", err)
	}
	if n != 1 {
		t.Errorf("purged %d, want 1", n)
	}
}

func TestMaxPerUserEvictsTheOldest(t *testing.T) {
	svc, _, clock := newTestService(t, Opts{MaxPerUser: 2})
	var sids []string
	for i := 0; i < 3; i++ {
		sid, _, err := svc.Create("u1", false)
		if err != nil {
			t.Fatalf("Create %d: %v", i, err)
		}
		sids = append(sids, sid)
		*clock = clock.Add(time.Minute)
	}
	got, err := svc.List("u1")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("%d sessions stored, want the cap of 2", len(got))
	}
	if _, ok, _ := svc.Access(sids[0]); ok {
		t.Error("the oldest session should have been evicted")
	}
	for _, sid := range sids[1:] {
		if _, ok, _ := svc.Access(sid); !ok {
			t.Error("a session inside the cap was evicted")
		}
	}
}
