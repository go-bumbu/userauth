package session

import (
	"errors"
	"testing"
	"time"

	"github.com/go-bumbu/userauth/internal/hashutil"
)

// fixedClock returns a clock the test drives by hand.
func fixedClock(t *time.Time) func() time.Time {
	return func() time.Time { return *t }
}

func newTestService(t *testing.T, opts Opts) (*Service, *memStore, *time.Time) {
	t.Helper()
	store := newMemStore()
	svc, err := NewService(store, opts)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	clock := time.Date(2026, 8, 18, 12, 0, 0, 0, time.UTC)
	svc.now = fixedClock(&clock)
	return svc, store, &clock
}

func TestNewServiceRequiresAStore(t *testing.T) {
	if _, err := NewService(nil, Opts{}); err == nil {
		t.Error("NewService(nil) should fail")
	}
}

func TestNewServiceRejectsNegativeTimeouts(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts Opts
	}{
		{"idle", Opts{IdleTimeout: -time.Second}},
		{"absolute", Opts{AbsoluteTimeout: -time.Second}},
		{"maxPerUser", Opts{MaxPerUser: -1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewService(newMemStore(), tc.opts); err == nil {
				t.Error("want a construction error")
			}
		})
	}
}

func TestNewServiceRejectsIdleBeyondAbsolute(t *testing.T) {
	_, err := NewService(newMemStore(), Opts{
		IdleTimeout:     2 * time.Hour,
		AbsoluteTimeout: time.Hour,
	})
	if err == nil {
		t.Error("an idle timeout past the absolute one is unreachable config; want an error")
	}
}

func TestCreateStoresOnlyTheDigest(t *testing.T) {
	svc, store, clock := newTestService(t, Opts{AllowRenew: true})
	sid, sess, err := svc.Create("u1", true)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(sid) != SessionIDLength {
		t.Errorf("session ID length = %d, want %d", len(sid), SessionIDLength)
	}
	if sess.ID != hashutil.HashCodeSHA256(sid) {
		t.Error("returned Session.ID is not the digest of the session ID")
	}
	for id := range store.recs {
		if id == sid {
			t.Fatal("the plaintext session ID was persisted")
		}
	}
	if _, ok := store.recs[hashutil.HashCodeSHA256(sid)]; !ok {
		t.Error("no record stored under the digest")
	}
	if !sess.IdleExpiresAt.Equal(clock.Add(DefaultIdleTimeout)) {
		t.Errorf("IdleExpiresAt = %v, want %v", sess.IdleExpiresAt, clock.Add(DefaultIdleTimeout))
	}
	if !sess.AbsoluteExpiresAt.Equal(clock.Add(DefaultAbsoluteTimeout)) {
		t.Errorf("AbsoluteExpiresAt = %v, want %v", sess.AbsoluteExpiresAt, clock.Add(DefaultAbsoluteTimeout))
	}
	if !sess.Renew {
		t.Error("Renew should be true when AllowRenew and the caller asked for it")
	}
}

func TestCreateClampsRenewWhenNotAllowed(t *testing.T) {
	svc, _, _ := newTestService(t, Opts{AllowRenew: false})
	_, sess, err := svc.Create("u1", true)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if sess.Renew {
		t.Error("AllowRenew=false must clamp the per-session renew flag")
	}
}

func TestCreateRejectsAnEmptyUserID(t *testing.T) {
	svc, _, _ := newTestService(t, Opts{})
	if _, _, err := svc.Create("", false); err == nil {
		t.Error("Create with no user ID should fail")
	}
}

func TestAccessOfAnUnknownSession(t *testing.T) {
	svc, _, _ := newTestService(t, Opts{})
	sess, ok, err := svc.Access("nosuchsession")
	if err != nil {
		t.Errorf("an unknown session is not an error, got %v", err)
	}
	if ok {
		t.Error("ok should be false")
	}
	if sess.UserID != "" {
		t.Errorf("want the zero Session, got %+v", sess)
	}
}

func TestAccessRenewsTheIdleDeadlineButNotTheAbsoluteOne(t *testing.T) {
	svc, _, clock := newTestService(t, Opts{
		AllowRenew:    true,
		TouchInterval: time.Minute,
	})
	sid, created, err := svc.Create("u1", true)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	*clock = clock.Add(30 * time.Minute)
	sess, ok, err := svc.Access(sid)
	if err != nil || !ok {
		t.Fatalf("Access: ok=%v err=%v", ok, err)
	}
	if !sess.IdleExpiresAt.Equal(clock.Add(DefaultIdleTimeout)) {
		t.Errorf("IdleExpiresAt = %v, want it moved to %v",
			sess.IdleExpiresAt, clock.Add(DefaultIdleTimeout))
	}
	if !sess.AbsoluteExpiresAt.Equal(created.AbsoluteExpiresAt) {
		t.Errorf("AbsoluteExpiresAt moved: %v, want %v",
			sess.AbsoluteExpiresAt, created.AbsoluteExpiresAt)
	}
	if !sess.LastSeenAt.Equal(*clock) {
		t.Errorf("LastSeenAt = %v, want %v", sess.LastSeenAt, *clock)
	}
}

func TestAccessDoesNotRenewWhenTheSessionSaysNo(t *testing.T) {
	svc, _, clock := newTestService(t, Opts{
		AllowRenew:    true,
		TouchInterval: time.Minute,
	})
	sid, created, err := svc.Create("u1", false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	*clock = clock.Add(30 * time.Minute)
	sess, ok, err := svc.Access(sid)
	if err != nil || !ok {
		t.Fatalf("Access: ok=%v err=%v", ok, err)
	}
	if !sess.IdleExpiresAt.Equal(created.IdleExpiresAt) {
		t.Errorf("IdleExpiresAt moved on a non-renewing session: %v", sess.IdleExpiresAt)
	}
	if !sess.LastSeenAt.Equal(*clock) {
		t.Error("last-seen should still be recorded on a non-renewing session")
	}
}

func TestAccessClampsTheIdleDeadlineToTheAbsoluteOne(t *testing.T) {
	svc, _, clock := newTestService(t, Opts{
		IdleTimeout:     time.Hour,
		AbsoluteTimeout: 90 * time.Minute,
		AllowRenew:      true,
		TouchInterval:   time.Minute,
	})
	sid, created, err := svc.Create("u1", true)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	*clock = clock.Add(45 * time.Minute)
	sess, ok, err := svc.Access(sid)
	if err != nil || !ok {
		t.Fatalf("Access: ok=%v err=%v", ok, err)
	}
	if sess.IdleExpiresAt.After(created.AbsoluteExpiresAt) {
		t.Errorf("IdleExpiresAt %v ran past the absolute deadline %v",
			sess.IdleExpiresAt, created.AbsoluteExpiresAt)
	}
}

func TestAccessThrottlesTheWrite(t *testing.T) {
	svc, store, clock := newTestService(t, Opts{
		AllowRenew:    true,
		TouchInterval: 10 * time.Minute,
	})
	sid, _, err := svc.Create("u1", true)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	before := store.touches

	*clock = clock.Add(time.Minute) // inside the interval
	if _, ok, _ := svc.Access(sid); !ok {
		t.Fatal("Access should succeed")
	}
	if store.touches != before {
		t.Errorf("touched %d times inside TouchInterval, want %d", store.touches, before)
	}

	*clock = clock.Add(15 * time.Minute) // past it
	if _, ok, _ := svc.Access(sid); !ok {
		t.Fatal("Access should succeed")
	}
	if store.touches != before+1 {
		t.Errorf("touched %d times, want %d", store.touches, before+1)
	}
}

func TestNegativeTouchIntervalDisablesTheWrite(t *testing.T) {
	svc, store, clock := newTestService(t, Opts{
		AllowRenew:    true,
		TouchInterval: -1,
	})
	sid, _, err := svc.Create("u1", true)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	before := store.touches
	// well past DefaultTouchInterval so a write would otherwise happen, but
	// inside the idle window: with writes disabled the deadline cannot move,
	// so the session is still live and must simply not have been touched
	*clock = clock.Add(30 * time.Minute)
	if _, ok, _ := svc.Access(sid); !ok {
		t.Fatal("Access should succeed")
	}
	if store.touches != before {
		t.Errorf("touched %d times with writes disabled, want %d", store.touches, before)
	}
}

// TestNegativeTouchIntervalStillExpires pins the other half of "disables the
// write", and it is the security half: the idle deadline stops *moving*, it does
// not stop being enforced. Reading it the other way turns a write-throttling
// knob into "sessions never idle out" — a performance setting silently becoming
// a vulnerability. Access must check both deadlines unconditionally.
func TestNegativeTouchIntervalStillExpires(t *testing.T) {
	svc, _, clock := newTestService(t, Opts{
		AllowRenew:    true,
		TouchInterval: -1,
	})
	sid, _, err := svc.Create("u1", true)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	*clock = clock.Add(DefaultIdleTimeout + time.Minute)
	if _, ok, _ := svc.Access(sid); ok {
		t.Error("a session past its idle deadline must not authenticate, even with writes disabled")
	}
}

func TestAccessAfterEachDeadline(t *testing.T) {
	for _, tc := range []struct {
		name  string
		after time.Duration
		renew bool
	}{
		{"past the idle deadline", 2 * time.Hour, false},
		{"past the absolute deadline", 25 * time.Hour, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, store, clock := newTestService(t, Opts{
				AllowRenew:    true,
				TouchInterval: time.Minute,
			})
			sid, sess, err := svc.Create("u1", tc.renew)
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			*clock = clock.Add(tc.after)
			_, ok, err := svc.Access(sid)
			if err != nil {
				t.Errorf("an expired session is not an error, got %v", err)
			}
			if ok {
				t.Error("ok should be false past the deadline")
			}
			if _, err := store.Get(sess.ID); !errors.Is(err, ErrSessionNotFound) {
				t.Error("Access should delete the row it found expired")
			}
		})
	}
}

func TestDestroy(t *testing.T) {
	svc, store, _ := newTestService(t, Opts{})
	sid, sess, err := svc.Create("u1", false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := svc.Destroy(sid); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if _, err := store.Get(sess.ID); !errors.Is(err, ErrSessionNotFound) {
		t.Error("record should be gone")
	}
	if err := svc.Destroy(sid); err != nil {
		t.Errorf("Destroy of a gone session = %v, want nil", err)
	}
	if _, ok, _ := svc.Access(sid); ok {
		t.Error("a destroyed session must not authenticate")
	}
}
