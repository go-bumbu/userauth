package preset_test

import (
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/flow/emailchange"
	"github.com/go-bumbu/userauth/preset"
	"github.com/go-bumbu/userauth/service/pat"
	"github.com/go-bumbu/userauth/service/totp"
	"github.com/go-bumbu/userauth/service/user"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func newStores(t *testing.T) preset.Stores {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{TranslateError: true, Logger: logger.Discard})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	s, err := preset.Full(db, preset.Opts{Cost: bcrypt.MinCost, DefaultEnabled: true})
	if err != nil {
		t.Fatalf("preset.Full: %v", err)
	}
	return s
}

func newUser(t *testing.T, s preset.Stores, login string) userauth.User {
	t.Helper()
	if err := s.Registrar.Create(login, "secret"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	u, err := s.Users.GetUserByLogin(login)
	if err != nil {
		t.Fatalf("GetUserByLogin: %v", err)
	}
	return u
}

// TestFullCascadesEverySatellite is the guarantee the monolith used to give for
// free: a deleted user's login ID is reusable immediately, so no credential of
// theirs may survive anywhere.
func TestFullCascadesEverySatellite(t *testing.T) {
	s := newStores(t)
	u := newUser(t, s, "alice@example.com")

	if err := s.TOTP.Set(u.ID, totp.Record{Secret: "s", Enabled: true}); err != nil {
		t.Fatalf("TOTP.Set: %v", err)
	}
	if err := s.Recovery.Replace(u.ID, []string{"h1", "h2"}); err != nil {
		t.Fatalf("Recovery.Replace: %v", err)
	}
	if err := s.PATs.Insert(pat.TokenRecord{
		TokenID: "t1", UserID: u.ID, Name: "n", SecretHash: "h", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("PATs.Insert: %v", err)
	}
	if err := s.EmailCodes.StoreCode(u.ID, "ch", time.Now().UTC().Add(time.Minute)); err != nil {
		t.Fatalf("EmailCodes.StoreCode: %v", err)
	}
	if err := s.SMSCodes.StoreCode(u.ID, "sh", time.Now().UTC().Add(time.Minute)); err != nil {
		t.Fatalf("SMSCodes.StoreCode: %v", err)
	}
	if err := s.Flags.SetEnabled(u.ID, userauth.SecondFactorEmail, true); err != nil {
		t.Fatalf("Flags.SetEnabled: %v", err)
	}
	if err := s.EmailChanges.Set(emailchange.Pending{
		UserID: u.ID, NewEmail: "other@example.com", CodeHash: "eh",
		ExpiresAt: time.Now().UTC().Add(time.Minute),
	}); err != nil {
		t.Fatalf("EmailChanges.Set: %v", err)
	}

	if err := s.Users.Delete(u.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if _, err := s.TOTP.Get(u.ID); !errors.Is(err, totp.ErrNotEnrolled) {
		t.Errorf("TOTP record survived: %v", err)
	}
	if n, err := s.Recovery.Count(u.ID); err != nil || n != 0 {
		t.Errorf("recovery codes survived: (%d, %v)", n, err)
	}
	if _, err := s.PATs.GetByTokenID("t1"); !errors.Is(err, pat.ErrTokenNotFound) {
		t.Errorf("PAT survived: %v", err)
	}
	if ok, _ := s.EmailCodes.ConsumeCode(u.ID, "ch", 5); ok {
		t.Error("email code survived")
	}
	if ok, _ := s.SMSCodes.ConsumeCode(u.ID, "sh", 5); ok {
		t.Error("SMS code survived")
	}
	if on, _ := s.Flags.Enabled(u.ID, userauth.SecondFactorEmail); on {
		t.Error("second-factor flag survived")
	}
	if _, err := s.EmailChanges.Get(u.ID); !errors.Is(err, emailchange.ErrNoPendingChange) {
		t.Errorf("pending email change survived: %v", err)
	}
}

// TestProviderReflectsRealState wires the composed provider end to end: it must
// report a confirmed TOTP enrolment and a stored email preference, and nothing for
// a user who has neither.
func TestProviderReflectsRealState(t *testing.T) {
	s := newStores(t)
	u := newUser(t, s, "bob@example.com")

	got, err := s.Provider.AvailableSecondFactors(u.ID)
	if err != nil {
		t.Fatalf("AvailableSecondFactors: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("factors for a fresh user = %v, want none", got)
	}

	if err := s.TOTP.Set(u.ID, totp.Record{Secret: "s", Enabled: true}); err != nil {
		t.Fatalf("TOTP.Set: %v", err)
	}
	if err := s.Flags.SetEnabled(u.ID, userauth.SecondFactorEmail, true); err != nil {
		t.Fatalf("Flags.SetEnabled: %v", err)
	}

	got, err = s.Provider.AvailableSecondFactors(u.ID)
	if err != nil {
		t.Fatalf("AvailableSecondFactors: %v", err)
	}
	if len(got) != 2 || got[0] != userauth.SecondFactorTOTP || got[1] != userauth.SecondFactorEmail {
		t.Errorf("factors = %v, want [totp email]", got)
	}
}

// TestRegistrarHashesAtTheConfiguredCost is the whole point of wiring the two
// services together here: one Opts.Cost, one hash, whichever path created the user.
func TestRegistrarHashesAtTheConfiguredCost(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{TranslateError: true, Logger: logger.Discard})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	const wantCost = 6
	s, err := preset.Full(db, preset.Opts{Cost: wantCost, DefaultEnabled: true})
	if err != nil {
		t.Fatalf("preset.Full: %v", err)
	}

	u := newUser(t, s, "alice@example.com")
	cost, err := bcrypt.Cost([]byte(u.HashPw))
	if err != nil {
		t.Fatalf("bcrypt.Cost: %v", err)
	}
	if cost != wantCost {
		t.Errorf("stored hash cost = %d, want %d", cost, wantCost)
	}

	// and the password service verifies what the registrar wrote
	ok, err := s.Passwords.Verify(u, "secret")
	if err != nil || !ok {
		t.Errorf("Verify = (%t, %v), want (true, nil)", ok, err)
	}
}

// TestFullCreatesTheFullSchema records what a full setup costs a consumer's
// database. A table appearing or vanishing here is a migration for every consumer,
// so it is worth failing a test over.
func TestFullCreatesTheFullSchema(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if _, err := preset.Full(db, preset.Opts{Cost: bcrypt.MinCost}); err != nil {
		t.Fatalf("preset.Full: %v", err)
	}

	var got []string
	if err := db.Raw(
		"SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
	).Scan(&got).Error; err != nil {
		t.Fatalf("list tables: %v", err)
	}
	sort.Strings(got)
	want := []string{
		"user_groups",
		"user_models",
		"user_pats",
		"user_pending_email_changes",
		"user_recovery_codes",
		"user_second_factor_flags",
		"user_sessions",
		"user_totp",
		"user_verification_codes",
	}
	if strings.Join(got, ", ") != strings.Join(want, ", ") {
		t.Errorf("tables created =\n  [%s]\nwant\n  [%s]", strings.Join(got, ", "), strings.Join(want, ", "))
	}
}

// TestFullErrorOnClosedDB covers the error paths in Full by passing a closed
// database connection, which causes the first AutoMigrate to fail.
func TestFullErrorOnClosedDB(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("get underlying DB: %v", err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatalf("close DB: %v", err)
	}

	if _, err := preset.Full(db, preset.Opts{Cost: bcrypt.MinCost}); err == nil {
		t.Error("Full with a closed DB returned nil error, want error")
	}
}

// TestFullRejectsABadCost proves the password service's validation is not bypassed
// by the bundle: a cost nobody can use must fail at construction, not at first login.
func TestFullRejectsABadCost(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if _, err := preset.Full(db, preset.Opts{Cost: 99}); err == nil {
		t.Error("Full with an out-of-range cost returned nil error, want error")
	}
}

// TestExtraPurgersJoinTheCascade covers the consumer-owned purger hook.
func TestExtraPurgersJoinTheCascade(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{TranslateError: true, Logger: logger.Discard})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	mine := &recordingPurger{}
	s, err := preset.Full(db, preset.Opts{Cost: bcrypt.MinCost, DefaultEnabled: true, OnDelete: []user.Purger{mine}})
	if err != nil {
		t.Fatalf("preset.Full: %v", err)
	}
	u := newUser(t, s, "carol@example.com")
	if err := s.Users.Delete(u.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if len(mine.purged) != 1 || mine.purged[0] != u.ID {
		t.Errorf("consumer purger saw %v, want one purge of %q", mine.purged, u.ID)
	}
}

type recordingPurger struct{ purged []string }

func (p *recordingPurger) PurgeUser(userID string) error {
	p.purged = append(p.purged, userID)
	return nil
}

// TestFullWiresTheSessionRegistry proves the two hooks are connected, which is
// the whole point of doing it here: a consumer wiring by hand can forget, and
// preset is the answer to "wire everything correctly for me".
func TestFullWiresTheSessionRegistry(t *testing.T) {
	stores := newStores(t)

	sid, sess, err := stores.Sessions.Create("u-cascade", true)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, ok, _ := stores.Sessions.Access(sid); !ok {
		t.Fatal("the session should authenticate right after Create")
	}
	if sess.UserID != "u-cascade" {
		t.Errorf("UserID = %q", sess.UserID)
	}
}

// seedUser registers a user and returns the canonical ID the services key on.
// user.Registrar.Create returns only an error (see
// demo/internal/demotest/demotest.go:66), so the ID comes from a lookup.
func seedUser(t *testing.T, stores preset.Stores, loginID, pw string) string {
	t.Helper()
	if err := stores.Registrar.Create(loginID, pw); err != nil {
		t.Fatalf("Registrar.Create(%q): %v", loginID, err)
	}
	usr, err := stores.Users.GetUserByLogin(loginID)
	if err != nil {
		t.Fatalf("GetUserByLogin(%q): %v", loginID, err)
	}
	return usr.ID
}

func TestFullRevokesSessionsOnPasswordChange(t *testing.T) {
	stores := newStores(t)
	id := seedUser(t, stores, "someone@example.com", "first-password")
	sid, _, err := stores.Sessions.Create(id, false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	hash, err := stores.Passwords.Hash("second-password")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if err := stores.Users.SetPasswordHash(id, hash); err != nil {
		t.Fatalf("SetPasswordHash: %v", err)
	}
	if _, ok, _ := stores.Sessions.Access(sid); ok {
		t.Error("a password change must invalidate the session")
	}
}

func TestFullCascadesSessionsOnUserDelete(t *testing.T) {
	stores := newStores(t)
	id := seedUser(t, stores, "gone@example.com", "a-password")
	sid, _, err := stores.Sessions.Create(id, false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := stores.Users.Delete(id); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, ok, _ := stores.Sessions.Access(sid); ok {
		t.Error("a deleted user's session survived the cascade")
	}
}
