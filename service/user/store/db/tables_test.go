package db_test

import (
	"sort"
	"strings"
	"testing"

	userdb "github.com/go-bumbu/userauth/service/user/store/db"
)

// TestNewCreatesOnlyItsOwnTables is the point of the modular stores: a caller who
// wants password login gets two tables, not nine. A new table appearing here means
// a concern crept back into the user store.
func TestNewCreatesOnlyItsOwnTables(t *testing.T) {
	gdb := newDB(t)
	if _, err := userdb.New(gdb); err != nil {
		t.Fatalf("userdb.New: %v", err)
	}

	var got []string
	if err := gdb.Raw(
		"SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
	).Scan(&got).Error; err != nil {
		t.Fatalf("list tables: %v", err)
	}
	sort.Strings(got)

	want := []string{"user_groups", "user_models"}
	if strings.Join(got, ", ") != strings.Join(want, ", ") {
		t.Errorf("tables created = [%s], want [%s]", strings.Join(got, ", "), strings.Join(want, ", "))
	}
}
