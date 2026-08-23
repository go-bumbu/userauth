package db_test

import (
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-bumbu/userauth/flow/emailchange"
	changedb "github.com/go-bumbu/userauth/flow/emailchange/store/db"
	"github.com/go-bumbu/userauth/flow/emailchange/storetest"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func newDB(t *testing.T) *gorm.DB {
	t.Helper()
	gdb, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	return gdb
}

func newStore(t *testing.T) *changedb.Store {
	t.Helper()
	s, err := changedb.New(newDB(t))
	if err != nil {
		t.Fatalf("changedb.New: %v", err)
	}
	return s
}

func TestConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) emailchange.Store {
		t.Helper()
		return newStore(t)
	})
}

func TestNewRequiresAHandle(t *testing.T) {
	if _, err := changedb.New(nil); err == nil {
		t.Error("New(nil): want an error, got nil")
	}
}

// TestNewCreatesOnlyItsOwnTable is the modular-store invariant: this package owns
// one table, and a second one appearing here means a concern crept in.
func TestNewCreatesOnlyItsOwnTable(t *testing.T) {
	gdb := newDB(t)
	if _, err := changedb.New(gdb); err != nil {
		t.Fatalf("New: %v", err)
	}
	var got []string
	if err := gdb.Raw(
		"SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
	).Scan(&got).Error; err != nil {
		t.Fatalf("list tables: %v", err)
	}
	sort.Strings(got)
	if strings.Join(got, ", ") != "user_pending_email_changes" {
		t.Errorf("tables created = [%s], want [user_pending_email_changes]", strings.Join(got, ", "))
	}
}

func TestPurgeUser(t *testing.T) {
	s := newStore(t)
	for _, userID := range []string{"user1", "user2"} {
		if err := s.Set(emailchange.Pending{
			UserID:    userID,
			NewEmail:  userID + "@example.com",
			CodeHash:  "hash",
			ExpiresAt: time.Now().UTC().Add(time.Minute),
		}); err != nil {
			t.Fatalf("Set %s: %v", userID, err)
		}
	}

	if err := s.PurgeUser("user1"); err != nil {
		t.Fatalf("PurgeUser: %v", err)
	}
	if _, err := s.Get("user1"); !errors.Is(err, emailchange.ErrNoPendingChange) {
		t.Errorf("Get after PurgeUser: err = %v, want emailchange.ErrNoPendingChange", err)
	}
	if _, err := s.Get("user2"); err != nil {
		t.Errorf("PurgeUser removed another user's change: %v", err)
	}
	if err := s.PurgeUser("nobody"); err != nil {
		t.Errorf("PurgeUser for a user with no pending change: %v", err)
	}
}

// TestExistingRowsKeepWorking is the no-migration claim as a test: rows written by
// userstore/userdb read back through this store, because the table it took over is
// the same table with the same columns.
func TestExistingRowsKeepWorking(t *testing.T) {
	gdb := newDB(t)
	if err := gdb.Exec(`CREATE TABLE user_pending_email_changes (
		id integer PRIMARY KEY AUTOINCREMENT,
		user_id text NOT NULL,
		new_email text NOT NULL,
		code_hash text NOT NULL,
		expires_at datetime NOT NULL,
		created_at datetime
	)`).Error; err != nil {
		t.Fatalf("create legacy table: %v", err)
	}
	expires := time.Now().UTC().Add(time.Hour)
	if err := gdb.Exec(`INSERT INTO user_pending_email_changes
		(user_id, new_email, code_hash, expires_at) VALUES (?, ?, ?, ?)`,
		"legacy-uuid", "new@example.com", "legacy-hash", expires).Error; err != nil {
		t.Fatalf("insert legacy row: %v", err)
	}

	s, err := changedb.New(gdb)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	email, err := s.Consume("legacy-uuid", "legacy-hash")
	if err != nil {
		t.Fatalf("Consume a legacy row: %v", err)
	}
	if email != "new@example.com" {
		t.Errorf("Consume returned %q, want new@example.com", email)
	}
}
