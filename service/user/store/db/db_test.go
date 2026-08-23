package db_test

import (
	"errors"
	"testing"

	"github.com/go-bumbu/userauth/service/user"
	userdb "github.com/go-bumbu/userauth/service/user/store/db"
	"github.com/go-bumbu/userauth/service/user/storetest"
	"github.com/google/go-cmp/cmp"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// newDB opens a fresh in-memory database. TranslateError is on because the store
// documents it as the recommended setting: it is what turns a raced
// unique-constraint violation into user.ErrLoginIDTaken.
func newDB(t *testing.T) *gorm.DB {
	t.Helper()
	gdb, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{
		TranslateError: true,
		Logger:         logger.Discard,
	})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	return gdb
}

func newStore(t *testing.T) *userdb.Store {
	t.Helper()
	s, err := userdb.New(newDB(t))
	if err != nil {
		t.Fatalf("userdb.New: %v", err)
	}
	return s
}

func TestConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) user.Store {
		t.Helper()
		return newStore(t)
	})
}

func TestNewRequiresAHandle(t *testing.T) {
	if _, err := userdb.New(nil); err == nil {
		t.Error("New(nil): want an error, got nil")
	}
}

// TestWorksWithoutErrorTranslation pins the fallback: a consumer who opens GORM
// without TranslateError still gets ErrLoginIDTaken from the ordinary duplicate
// path, because the store pre-checks inside its write transaction.
func TestWorksWithoutErrorTranslation(t *testing.T) {
	gdb, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	s, err := userdb.New(gdb)
	if err != nil {
		t.Fatalf("userdb.New: %v", err)
	}
	rec := user.Record{ID: "id-1", LoginID: "alice", HashPw: "$2a$04$hash", Enabled: true}
	if err := s.Insert(rec); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	rec.ID = "id-2"
	if err := s.Insert(rec); !errors.Is(err, user.ErrLoginIDTaken) {
		t.Errorf("Insert duplicate without TranslateError: err = %v, want user.ErrLoginIDTaken", err)
	}
}

// TestUpdateWritesEveryColumn walks the whole patch surface in one write, so a
// field added to Patch without a column mapping shows up here rather than as a
// silently ignored update.
func TestUpdateWritesEveryColumn(t *testing.T) {
	s := newStore(t)
	if err := s.Insert(user.Record{ID: "id-1", LoginID: "alice", HashPw: "$2a$04$old", Enabled: false}); err != nil {
		t.Fatalf("Insert: %v", err)
	}

	loginID, name, hash := "alice2", "Alice A.", "$2a$04$new"
	primary, backup := "primary@example.com", "backup@example.com"
	enabled, primaryVerified, backupVerified := true, true, true
	patch := user.Patch{
		LoginID:              &loginID,
		Name:                 &name,
		HashPw:               &hash,
		Enabled:              &enabled,
		PrimaryEmail:         &primary,
		PrimaryEmailVerified: &primaryVerified,
		BackupEmail:          &backup,
		BackupEmailVerified:  &backupVerified,
	}
	if err := s.Update("id-1", patch); err != nil {
		t.Fatalf("Update: %v", err)
	}

	got, err := s.Get("id-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	want := user.Record{
		ID: "id-1", LoginID: loginID, Name: name, HashPw: hash, Enabled: true,
		PrimaryEmail: primary, PrimaryEmailVerified: true,
		BackupEmail: backup, BackupEmailVerified: true,
		Groups: []string{},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("after a full patch (-want +got):\n%s", diff)
	}
}

// TestExistingRowsKeepWorking is the migration claim as a test: the tables this
// store owns are the ones userstore/userdb wrote, unchanged, so a row written
// before the split reads back through the new store.
func TestExistingRowsKeepWorking(t *testing.T) {
	gdb := newDB(t)
	// the schema and column names userstore/userdb created
	if err := gdb.Exec(`CREATE TABLE user_models (
		id integer PRIMARY KEY AUTOINCREMENT,
		uuid text NOT NULL,
		login_id text NOT NULL,
		created_at datetime,
		updated_at datetime,
		name text,
		pw text,
		enabled numeric,
		primary_email text,
		primary_email_verified numeric,
		backup_email text,
		backup_email_verified numeric
	)`).Error; err != nil {
		t.Fatalf("create legacy table: %v", err)
	}
	if err := gdb.Exec(`INSERT INTO user_models
		(uuid, login_id, name, pw, enabled, primary_email, primary_email_verified)
		VALUES ('legacy-uuid', 'legacy@example.com', 'Legacy', '$2a$10$legacyhash', 1, 'legacy@example.com', 1)`).Error; err != nil {
		t.Fatalf("insert legacy row: %v", err)
	}

	s, err := userdb.New(gdb) // AutoMigrate over the existing table
	if err != nil {
		t.Fatalf("userdb.New: %v", err)
	}
	got, err := s.GetByLogin("legacy@example.com")
	if err != nil {
		t.Fatalf("GetByLogin: %v", err)
	}
	if got.ID != "legacy-uuid" || got.HashPw != "$2a$10$legacyhash" || !got.Enabled || !got.PrimaryEmailVerified {
		t.Errorf("legacy row read back as %+v", got)
	}
}
