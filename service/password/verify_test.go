package password_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/service/password"
	"golang.org/x/crypto/bcrypt"
)

func TestVerify(t *testing.T) {
	svc := newService(t, password.Opts{Cost: bcrypt.MinCost})
	user := userWithHash(t, goodInput, bcrypt.MinCost)

	tests := map[string]struct {
		user       userauth.User
		input      string
		wantOK     bool
		wantUnable bool // want ErrUnusableHash
	}{
		"the right password matches": {
			user:   user,
			input:  goodInput,
			wantOK: true,
		},
		"a wrong password is a plain mismatch, not an error": {
			user:  user,
			input: "not the password",
		},
		"an input longer than bcrypt allows is a mismatch, not an error": {
			// a too-long input is bad input, not a broken stored hash: the
			// caller typed something wrong, nothing is misconfigured
			user:  user,
			input: strings.Repeat("a", 200),
		},
		"an empty stored hash is unusable": {
			user:       userauth.User{ID: "u1"},
			input:      goodInput,
			wantUnable: true,
		},
		"a stored hash in an unknown format is unusable": {
			user:       userauth.User{ID: "u1", HashPw: "plaintext-in-the-database"},
			input:      goodInput,
			wantUnable: true,
		},
		"a truncated bcrypt hash is unusable": {
			user:       userauth.User{ID: "u1", HashPw: "$2a$04$tooshort"},
			input:      goodInput,
			wantUnable: true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			ok, err := svc.Verify(tc.user, tc.input)
			if tc.wantUnable {
				if !errors.Is(err, password.ErrUnusableHash) {
					t.Fatalf("Verify: err = %v, want password.ErrUnusableHash", err)
				}
				// callers that only know the root vocabulary must recognise it too
				if !errors.Is(err, userauth.ErrUnknownAlgorithm) {
					t.Errorf("Verify: err = %v, want it to wrap userauth.ErrUnknownAlgorithm", err)
				}
				if ok {
					t.Error("Verify reported success for an unusable hash")
				}
				return
			}
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if ok != tc.wantOK {
				t.Errorf("Verify = %t, want %t", ok, tc.wantOK)
			}
		})
	}
}

func TestVerifyUpgradesWeakHash(t *testing.T) {
	setter := &fakeSetter{}
	svc := newService(t, password.Opts{Cost: 6, Rehash: setter})
	user := userWithHash(t, goodInput, bcrypt.MinCost)

	ok, err := svc.Verify(user, goodInput)
	if err != nil || !ok {
		t.Fatalf("Verify = (%t, %v), want (true, nil)", ok, err)
	}

	writes := setter.writes()
	if len(writes) != 1 {
		t.Fatalf("stored hash written %d times, want 1", len(writes))
	}
	if writes[0].userID != user.ID {
		t.Errorf("upgrade written for %q, want %q", writes[0].userID, user.ID)
	}
	cost, err := bcrypt.Cost([]byte(writes[0].hash))
	if err != nil {
		t.Fatalf("bcrypt.Cost of the upgraded hash: %v", err)
	}
	if cost != 6 {
		t.Errorf("upgraded hash cost = %d, want 6", cost)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(writes[0].hash), []byte(goodInput)); err != nil {
		t.Errorf("upgraded hash does not verify the same password: %v", err)
	}
}

func TestVerifyDoesNotDowngrade(t *testing.T) {
	// lowering the configured cost must not weaken hashes that are already stronger
	setter := &fakeSetter{}
	svc := newService(t, password.Opts{Cost: bcrypt.MinCost, Rehash: setter})
	user := userWithHash(t, goodInput, 6)

	if _, err := svc.Verify(user, goodInput); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got := len(setter.writes()); got != 0 {
		t.Errorf("stored hash written %d times, want 0", got)
	}
}

func TestVerifyAtTheConfiguredCostDoesNotRehash(t *testing.T) {
	setter := &fakeSetter{}
	svc := newService(t, password.Opts{Cost: bcrypt.MinCost, Rehash: setter})

	if _, err := svc.Verify(userWithHash(t, goodInput, bcrypt.MinCost), goodInput); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got := len(setter.writes()); got != 0 {
		t.Errorf("stored hash written %d times, want 0", got)
	}
}

func TestVerifyRehashFailureStillAuthenticates(t *testing.T) {
	// a hiccup in a cost migration must not lock out a user who typed the right
	// password: the upgrade is a nicety, the login is the contract
	setter := &fakeSetter{err: errors.New("database is read-only")}
	logs := &recordingHandler{}
	svc := newService(t, password.Opts{
		Cost:   6,
		Rehash: setter,
		Logger: slog.New(logs),
	})

	ok, err := svc.Verify(userWithHash(t, goodInput, bcrypt.MinCost), goodInput)
	if err != nil || !ok {
		t.Fatalf("Verify = (%t, %v), want (true, nil)", ok, err)
	}
	if !logs.hasLevel(slog.LevelWarn) {
		t.Errorf("a failed hash upgrade was not logged at warn level, got %v", logs.messages())
	}
}

func TestVerifyWithoutRehashStore(t *testing.T) {
	svc := newService(t, password.Opts{Cost: 6})

	ok, err := svc.Verify(userWithHash(t, goodInput, bcrypt.MinCost), goodInput)
	if err != nil || !ok {
		t.Fatalf("Verify = (%t, %v), want (true, nil)", ok, err)
	}
}

func TestVerifyWrongPasswordNeverRehashes(t *testing.T) {
	setter := &fakeSetter{}
	svc := newService(t, password.Opts{Cost: 6, Rehash: setter})

	ok, err := svc.Verify(userWithHash(t, goodInput, bcrypt.MinCost), "wrong")
	if err != nil || ok {
		t.Fatalf("Verify = (%t, %v), want (false, nil)", ok, err)
	}
	if got := len(setter.writes()); got != 0 {
		t.Errorf("stored hash written %d times after a failed verification, want 0", got)
	}
}

func TestVerifyNonBcryptHashIsNotRehashed(t *testing.T) {
	// nothing verified, so there is no plaintext worth trusting and no cost to
	// compare against: the unusable hash is reported, not replaced
	setter := &fakeSetter{}
	svc := newService(t, password.Opts{Cost: 6, Rehash: setter})

	if _, err := svc.Verify(userauth.User{ID: "u1", HashPw: "sha256:deadbeef"}, goodInput); !errors.Is(err, password.ErrUnusableHash) {
		t.Fatalf("Verify: err = %v, want password.ErrUnusableHash", err)
	}
	if got := len(setter.writes()); got != 0 {
		t.Errorf("stored hash written %d times, want 0", got)
	}
}

// --- helpers ---

// userWithHash builds a user whose stored password hash was produced at cost.
func userWithHash(t *testing.T, plaintext string, cost int) userauth.User {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(plaintext), cost)
	if err != nil {
		t.Fatalf("bcrypt.GenerateFromPassword: %v", err)
	}
	return userauth.User{ID: "user-1", LoginID: "user@example.com", HashPw: string(hash), Enabled: true}
}

type write struct {
	userID string
	hash   string
}

// fakeSetter records hash upgrades and can fail them on demand.
type fakeSetter struct {
	mu  sync.Mutex
	got []write
	err error
}

func (f *fakeSetter) UpgradePasswordHash(userID, hash string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, write{userID: userID, hash: hash})
	return f.err
}

func (f *fakeSetter) writes() []write {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]write(nil), f.got...)
}

// recordingHandler captures log records so a test can assert that something was
// reported without asserting on the exact wording.
type recordingHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *recordingHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *recordingHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r)
	return nil
}

func (h *recordingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *recordingHandler) WithGroup(string) slog.Handler      { return h }

func (h *recordingHandler) hasLevel(l slog.Level) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.records {
		if r.Level == l {
			return true
		}
	}
	return false
}

func (h *recordingHandler) messages() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, r := range h.records {
		out = append(out, r.Level.String()+": "+r.Message)
	}
	return out
}
