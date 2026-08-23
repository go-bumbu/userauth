package db

import (
	"testing"
	"time"

	"github.com/go-bumbu/userauth/service/session"
	"github.com/go-bumbu/userauth/service/session/storetest"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	gdb, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	s, err := New(gdb)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func TestConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) session.Store {
		return newStore(t)
	})
}

// TestTimestampsSurviveTheRoundTrip pins UTC and second-or-better resolution
// through SQLite. The whole registry is deadline arithmetic; a timezone or
// truncation slip would expire sessions early or keep them alive past their
// absolute deadline, and neither is visible from the Go side alone.
func TestTimestampsSurviveTheRoundTrip(t *testing.T) {
	s := newStore(t)
	created := time.Date(2026, 8, 18, 10, 30, 15, 0, time.UTC)
	in := session.Record{
		ID:                "ts1",
		UserID:            "u1",
		CreatedAt:         created,
		LastSeenAt:        created,
		IdleExpiresAt:     created.Add(time.Hour),
		AbsoluteExpiresAt: created.Add(24 * time.Hour),
		Renew:             true,
	}
	if err := s.Insert(in); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	got, err := s.Get("ts1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	for _, tc := range []struct {
		name string
		got  time.Time
		want time.Time
	}{
		{"CreatedAt", got.CreatedAt, created},
		{"LastSeenAt", got.LastSeenAt, created},
		{"IdleExpiresAt", got.IdleExpiresAt, created.Add(time.Hour)},
		{"AbsoluteExpiresAt", got.AbsoluteExpiresAt, created.Add(24 * time.Hour)},
	} {
		if !tc.got.Equal(tc.want) {
			t.Errorf("%s = %v, want %v", tc.name, tc.got, tc.want)
		}
	}
}

// TestTableName pins the table name: it is the schema contract with a deployment.
func TestTableName(t *testing.T) {
	if got := (sessionModel{}).TableName(); got != "user_sessions" {
		t.Errorf("TableName() = %q, want %q", got, "user_sessions")
	}
}
