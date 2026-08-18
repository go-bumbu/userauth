package session

import (
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/internal/hashutil"
)

// Defaults, matching what auth/cookieauth used before a registry existed, so
// switching flavours does not silently change how long a session lives.
const (
	DefaultIdleTimeout     = time.Hour
	DefaultAbsoluteTimeout = 24 * time.Hour
	DefaultTouchInterval   = 2 * time.Minute

	// SessionIDLength is the length of the generated identifier in base62
	// characters — 43 is about 256 bits. A session ID is a bearer credential,
	// so it gets a credential's entropy rather than an identifier's.
	SessionIDLength = 43
)

// Opts is the policy. In the registry flavour these replace auth/cookieauth's
// window fields entirely: the manager rejects a Cfg that sets both.
type Opts struct {
	// IdleTimeout is the rolling deadline, moved forward on activity when the
	// session renews. 0 uses DefaultIdleTimeout.
	IdleTimeout time.Duration

	// AbsoluteTimeout forces re-login regardless of activity and is never
	// moved. 0 uses DefaultAbsoluteTimeout.
	AbsoluteTimeout time.Duration

	// AllowRenew clamps the per-session renew flag: with it off, no session
	// renews however it was created.
	AllowRenew bool

	// TouchInterval throttles last-seen writes: the write is skipped while the
	// stored value is younger than the interval. 0 uses DefaultTouchInterval.
	//
	// A negative value disables the writes entirely. The idle deadline then
	// never moves — there is no write to move it — but it is still enforced:
	// a session past it stops authenticating exactly as it otherwise would.
	// Disabling the write is a throughput choice, not a way to turn off the
	// idle timeout.
	TouchInterval time.Duration

	// MaxPerUser caps concurrent sessions per user, evicting the oldest on
	// overflow. 0 means unlimited.
	//
	// It evicts rather than refusing, unlike pat.Mint's ErrTooManyTokens:
	// minting a token is a deliberate act a caller can retry, but refusing to
	// log someone in because they have stale sessions turns a hygiene limit
	// into an outage.
	//
	// Eviction runs before Insert, so a failed insert has already dropped a
	// session for nothing; and the list includes expired-but-unpurged rows, so
	// those count against the cap. Both are benign.
	MaxPerUser int

	Logger *slog.Logger
}

// Service owns session policy: how a session identifier is generated, how long
// a session lives, when its deadline moves, and what listing or revoking one
// means. Persistence is delegated to a Store.
type Service struct {
	store         Store
	idle          time.Duration
	absolute      time.Duration
	allowRenew    bool
	touchInterval time.Duration
	maxPerUser    int
	logger        *slog.Logger

	// now is the clock, replaced in tests. It stays unexported: this library
	// has no clock abstraction and this is not the place to introduce one.
	now func() time.Time
}

// NewService wires the service to its store and applies the defaults.
func NewService(store Store, opts Opts) (*Service, error) {
	if store == nil {
		return nil, errors.New("session: store is required")
	}
	if opts.IdleTimeout < 0 || opts.AbsoluteTimeout < 0 {
		return nil, fmt.Errorf("session: timeouts cannot be negative, got idle=%s absolute=%s",
			opts.IdleTimeout, opts.AbsoluteTimeout)
	}
	if opts.MaxPerUser < 0 {
		return nil, fmt.Errorf("session: MaxPerUser cannot be negative, got %d", opts.MaxPerUser)
	}
	idle := opts.IdleTimeout
	if idle == 0 {
		idle = DefaultIdleTimeout
	}
	absolute := opts.AbsoluteTimeout
	if absolute == 0 {
		absolute = DefaultAbsoluteTimeout
	}
	if idle > absolute {
		// the idle window could never elapse, so the operator asked for
		// something they cannot get; a clamp here would hide the typo
		return nil, fmt.Errorf("session: idle timeout %s exceeds the absolute timeout %s", idle, absolute)
	}
	touch := opts.TouchInterval
	if touch == 0 {
		touch = DefaultTouchInterval
	}
	if touch > 0 && touch >= idle {
		// the touch lands outside the idle window, so the deadline never moves
		// and the session dies at the idle timeout regardless of activity —
		// same class of unreachable configuration as idle > absolute; a clamp
		// here would hide the typo
		return nil, fmt.Errorf("session: touch interval %s must be less than idle timeout %s", touch, idle)
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Service{
		store:         store,
		idle:          idle,
		absolute:      absolute,
		allowRenew:    opts.AllowRenew,
		touchInterval: touch,
		maxPerUser:    opts.MaxPerUser,
		logger:        logger,
		now:           func() time.Time { return time.Now().UTC() },
	}, nil
}

// Create starts a session for the user. It returns the session identifier
// exactly once — that value is a bearer credential and belongs in a cookie and
// nowhere else — together with the record it created, whose AbsoluteExpiresAt a
// transport needs to give the cookie a lifetime.
//
// renew is clamped by Opts.AllowRenew. When Opts.MaxPerUser is reached the
// user's oldest sessions are evicted to make room.
func (s *Service) Create(userID string, renew bool) (string, userauth.Session, error) {
	if userID == "" {
		return "", userauth.Session{}, errors.New("session: user ID is required")
	}
	sessionID, err := hashutil.GenerateBase62(SessionIDLength)
	if err != nil {
		return "", userauth.Session{}, fmt.Errorf("session: generate identifier: %w", err)
	}
	if err := s.evict(userID); err != nil {
		return "", userauth.Session{}, err
	}
	now := s.now()
	rec := Record{
		ID:                hashutil.HashCodeSHA256(sessionID),
		UserID:            userID,
		CreatedAt:         now,
		LastSeenAt:        now,
		IdleExpiresAt:     now.Add(s.idle),
		AbsoluteExpiresAt: now.Add(s.absolute),
		Renew:             renew && s.allowRenew,
	}
	if err := s.store.Insert(rec); err != nil {
		return "", userauth.Session{}, err
	}
	return sessionID, toSession(rec), nil
}

// evict makes room for one more session when MaxPerUser is reached, oldest
// first. A store failure here fails the login: silently exceeding a configured
// cap is worse than a visible error at the moment it is exceeded.
func (s *Service) evict(userID string) error {
	if s.maxPerUser <= 0 {
		return nil
	}
	existing, err := s.store.ListByUser(userID)
	if err != nil {
		return err
	}
	for i := 0; i <= len(existing)-s.maxPerUser; i++ {
		if err := s.store.Delete(existing[i].ID); err != nil {
			return err
		}
		s.logger.Info("session: evicted the oldest session to stay under the per-user cap",
			"user", userID, "session", existing[i].ID, "max", s.maxPerUser)
	}
	return nil
}

// Access validates the session identifier and records the access in one call:
// it applies both deadlines, moves the idle one when the session renews, and
// writes the last-seen time subject to Opts.TouchInterval.
//
// A session that is unknown, expired or revoked returns (zero, false, nil) —
// "not logged in" is not an error condition, so a caller can hand it any cookie
// value without turning a missing session into a 500. Errors are reserved for
// store I/O. A row found past its deadline is deleted on the way out.
func (s *Service) Access(sessionID string) (userauth.Session, bool, error) {
	id := hashutil.HashCodeSHA256(sessionID)
	rec, err := s.store.Get(id)
	if err != nil {
		if errors.Is(err, ErrSessionNotFound) {
			return userauth.Session{}, false, nil
		}
		return userauth.Session{}, false, err
	}
	now := s.now()
	if !rec.IdleExpiresAt.After(now) || !rec.AbsoluteExpiresAt.After(now) {
		if err := s.store.Delete(id); err != nil {
			s.logger.Warn("session: could not delete an expired session",
				"session", id, "error", err)
		}
		return userauth.Session{}, false, nil
	}

	if s.touchInterval >= 0 && !now.Before(rec.LastSeenAt.Add(s.touchInterval)) {
		idle := rec.IdleExpiresAt
		if rec.Renew {
			idle = now.Add(s.idle)
			if idle.After(rec.AbsoluteExpiresAt) {
				// the idle deadline must never outlive the absolute one
				idle = rec.AbsoluteExpiresAt
			}
		}
		switch err := s.store.Touch(id, now, idle); {
		case err == nil:
			rec.LastSeenAt, rec.IdleExpiresAt = now, idle
		case errors.Is(err, ErrSessionNotFound):
			// revoked between the read and the write: the revocation wins
			return userauth.Session{}, false, nil
		default:
			// a failed touch must not fail an otherwise valid request — the
			// same call the pat service makes for its last-used write
			s.logger.Warn("session: could not record session activity",
				"session", id, "error", err)
		}
	}
	return toSession(rec), true, nil
}

// Destroy ends the session. An unknown identifier is not an error: logout races
// itself across tabs.
func (s *Service) Destroy(sessionID string) error {
	return s.store.Delete(hashutil.HashCodeSHA256(sessionID))
}

// toSession maps a stored record to the root vocabulary type.
func toSession(rec Record) userauth.Session {
	return userauth.Session{
		ID:                rec.ID,
		UserID:            rec.UserID,
		CreatedAt:         rec.CreatedAt,
		LastSeenAt:        rec.LastSeenAt,
		IdleExpiresAt:     rec.IdleExpiresAt,
		AbsoluteExpiresAt: rec.AbsoluteExpiresAt,
		Renew:             rec.Renew,
	}
}

// List returns the user's sessions, oldest first. The IDs are digests, safe to
// render: a caller comparing them against cookieauth's UserData.SessionID can
// mark which row is the caller's own.
func (s *Service) List(userID string) ([]userauth.Session, error) {
	recs, err := s.store.ListByUser(userID)
	if err != nil {
		return nil, err
	}
	out := make([]userauth.Session, 0, len(recs))
	for _, rec := range recs {
		out = append(out, toSession(rec))
	}
	return out, nil
}

// Revoke ends one of the user's sessions, addressed by the record ID that List
// returned — not by the identifier in the cookie, which a caller never has for
// somebody else's session.
//
// An ID that is absent and one that belongs to another user both return
// ErrSessionNotFound, so this cannot be used to discover whether a session
// exists.
func (s *Service) Revoke(userID, id string) error {
	rec, err := s.store.Get(id)
	if err != nil {
		return err
	}
	if rec.UserID != userID {
		return ErrSessionNotFound
	}
	return s.store.Delete(id)
}

// RevokeAll ends every session of the user and reports how many it ended. It is
// what a credential change triggers — see user.Opts.OnCredentialChange, whose
// SessionRevoker interface this satisfies structurally.
func (s *Service) RevokeAll(userID string) (int, error) {
	return s.store.DeleteByUser(userID, "")
}

// RevokeAllExcept ends every session of the user except the one identified by
// id, for the "log out my other devices" button — the caller holds their own
// session's ID in cookieauth's UserData.
func (s *Service) RevokeAllExcept(userID, id string) (int, error) {
	return s.store.DeleteByUser(userID, id)
}

// PurgeUser ends every session of the user, so a user delete can cascade here.
// It satisfies user.Purger, which is matched structurally.
//
// It is RevokeAll under the name the cascade looks for, deliberately: one
// deletion statement per store implementation is one fewer place for two
// implementations to disagree.
func (s *Service) PurgeUser(userID string) error {
	_, err := s.RevokeAll(userID)
	return err
}

// PurgeExpired removes every session past either deadline and reports how many.
//
// Access already deletes an expired session when it finds one, so this is for
// the sessions nobody returns to. The library starts no goroutines: schedule it
// from the consuming application.
func (s *Service) PurgeExpired() (int, error) {
	return s.store.PurgeExpired(s.now())
}
