// Package storetest provides a conformance suite that every user.Store
// implementation must pass. Store tests call Run with a factory that returns a
// fresh, empty store.
package storetest

import (
	"errors"
	"testing"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/service/user"
	"github.com/google/go-cmp/cmp"
)

// Run exercises the user.Store contract against a fresh store per subtest.
//
//nolint:gocyclo,gocognit // Conformance suite with one subtest per contract clause
func Run(t *testing.T, newStore func(t *testing.T) user.Store) {
	t.Helper()

	rec := func(id, loginID string) user.Record {
		return user.Record{
			ID:                   id,
			LoginID:              loginID,
			Name:                 "Name of " + loginID,
			HashPw:               "$2a$04$" + id, // opaque to the store
			Enabled:              true,
			PrimaryEmail:         loginID + "@example.com",
			PrimaryEmailVerified: true,
			BackupEmail:          "backup-" + loginID + "@example.com",
		}
	}

	t.Run("get on an empty store reports ErrUserNotFound", func(t *testing.T) {
		s := newStore(t)
		if _, err := s.Get("nobody"); !errors.Is(err, userauth.ErrUserNotFound) {
			t.Errorf("Get: err = %v, want userauth.ErrUserNotFound", err)
		}
		if _, err := s.GetByLogin("nobody"); !errors.Is(err, userauth.ErrUserNotFound) {
			t.Errorf("GetByLogin: err = %v, want userauth.ErrUserNotFound", err)
		}
	})

	t.Run("insert round-trips every field", func(t *testing.T) {
		s := newStore(t)
		in := rec("id-1", "alice")
		in.Groups = []string{"admins", "staff"}
		if err := s.Insert(in); err != nil {
			t.Fatalf("Insert: %v", err)
		}

		got, err := s.Get("id-1")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		assertSameUser(t, got, in)

		byLogin, err := s.GetByLogin("alice")
		if err != nil {
			t.Fatalf("GetByLogin: %v", err)
		}
		if byLogin.ID != in.ID {
			t.Errorf("GetByLogin returned %q, want %q", byLogin.ID, in.ID)
		}
		// the memberships were written with the row, not after it
		assertGroups(t, s, "id-1", []string{"admins", "staff"})
	})

	t.Run("insert with a taken login ID reports ErrLoginIDTaken and changes nothing", func(t *testing.T) {
		s := newStore(t)
		first := rec("id-1", "alice")
		if err := s.Insert(first); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		second := rec("id-2", "alice")
		second.Name = "impostor"
		if err := s.Insert(second); !errors.Is(err, user.ErrLoginIDTaken) {
			t.Fatalf("Insert duplicate: err = %v, want user.ErrLoginIDTaken", err)
		}
		got, err := s.GetByLogin("alice")
		if err != nil {
			t.Fatalf("GetByLogin: %v", err)
		}
		if got.ID != "id-1" || got.Name == "impostor" {
			t.Errorf("the rejected insert modified the existing user: %+v", got)
		}
		if total, err := s.Count(); err != nil || total != 1 {
			t.Errorf("Count = (%d, %v), want (1, nil)", total, err)
		}
	})

	t.Run("records are per user", func(t *testing.T) {
		s := newStore(t)
		a := rec("id-1", "alice")
		a.Groups = []string{"admins"}
		b := rec("id-2", "bob")
		for _, r := range []user.Record{a, b} {
			if err := s.Insert(r); err != nil {
				t.Fatalf("Insert %s: %v", r.LoginID, err)
			}
		}
		assertGroups(t, s, "id-2", nil)
		if err := s.Delete("id-1"); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if _, err := s.Get("id-2"); err != nil {
			t.Errorf("bob disappeared when alice was deleted: %v", err)
		}
	})

	t.Run("update applies only the non-nil fields", func(t *testing.T) {
		s := newStore(t)
		in := rec("id-1", "alice")
		if err := s.Insert(in); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		newEmail := "new@example.com"
		verified := false
		if err := s.Update("id-1", user.Patch{PrimaryEmail: &newEmail, PrimaryEmailVerified: &verified}); err != nil {
			t.Fatalf("Update: %v", err)
		}
		got, err := s.Get("id-1")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.PrimaryEmail != newEmail || got.PrimaryEmailVerified {
			t.Errorf("patched fields = (%q, %t), want (%q, false)", got.PrimaryEmail, got.PrimaryEmailVerified, newEmail)
		}
		if got.LoginID != in.LoginID || got.HashPw != in.HashPw || got.Enabled != in.Enabled ||
			got.Name != in.Name || got.BackupEmail != in.BackupEmail {
			t.Errorf("an unpatched field changed: got %+v, want the rest of %+v", got, in)
		}
	})

	t.Run("an empty patch is a no-op, not an error", func(t *testing.T) {
		s := newStore(t)
		if err := s.Insert(rec("id-1", "alice")); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		if err := s.Update("id-1", user.Patch{}); err != nil {
			t.Errorf("Update with an empty patch: %v", err)
		}
	})

	t.Run("update of an unknown user reports ErrUserNotFound", func(t *testing.T) {
		s := newStore(t)
		name := "ghost"
		if err := s.Update("nobody", user.Patch{Name: &name}); !errors.Is(err, userauth.ErrUserNotFound) {
			t.Errorf("Update: err = %v, want userauth.ErrUserNotFound", err)
		}
	})

	t.Run("update to a taken login ID reports ErrLoginIDTaken", func(t *testing.T) {
		s := newStore(t)
		for _, r := range []user.Record{rec("id-1", "alice"), rec("id-2", "bob")} {
			if err := s.Insert(r); err != nil {
				t.Fatalf("Insert %s: %v", r.LoginID, err)
			}
		}
		taken := "alice"
		if err := s.Update("id-2", user.Patch{LoginID: &taken}); !errors.Is(err, user.ErrLoginIDTaken) {
			t.Fatalf("Update to a taken login ID: err = %v, want user.ErrLoginIDTaken", err)
		}
		got, err := s.Get("id-2")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.LoginID != "bob" {
			t.Errorf("login ID = %q after a rejected rename, want bob", got.LoginID)
		}
	})

	t.Run("renaming to your own login ID is allowed", func(t *testing.T) {
		// a caller re-submitting an unchanged profile must not be told the name is
		// taken by itself
		s := newStore(t)
		if err := s.Insert(rec("id-1", "alice")); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		same := "alice"
		if err := s.Update("id-1", user.Patch{LoginID: &same}); err != nil {
			t.Errorf("Update to the same login ID: %v", err)
		}
	})

	t.Run("delete removes the user and their groups", func(t *testing.T) {
		s := newStore(t)
		in := rec("id-1", "alice")
		in.Groups = []string{"admins"}
		if err := s.Insert(in); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		if err := s.Delete("id-1"); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if _, err := s.Get("id-1"); !errors.Is(err, userauth.ErrUserNotFound) {
			t.Errorf("Get after Delete: err = %v, want userauth.ErrUserNotFound", err)
		}
		// the login ID must be immediately reusable, and no membership may
		// survive to be inherited
		reused := rec("id-2", "alice")
		if err := s.Insert(reused); err != nil {
			t.Fatalf("Insert reusing the login ID: %v", err)
		}
		assertGroups(t, s, "id-2", nil)
	})

	t.Run("delete of an absent user reports ErrUserNotFound", func(t *testing.T) {
		s := newStore(t)
		if err := s.Delete("nobody"); !errors.Is(err, userauth.ErrUserNotFound) {
			t.Errorf("Delete: err = %v, want userauth.ErrUserNotFound", err)
		}
	})

	t.Run("list orders by login ID and honours the page bounds", func(t *testing.T) {
		s := newStore(t)
		for i, loginID := range []string{"carol", "alice", "bob"} {
			r := rec(string(rune('a'+i))+"-id", loginID)
			if err := s.Insert(r); err != nil {
				t.Fatalf("Insert %s: %v", loginID, err)
			}
		}
		page, err := s.List(2, 0)
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(page.Records) != 2 {
			t.Fatalf("first page has %d records, want 2", len(page.Records))
		}
		if page.Records[0].LoginID != "alice" || page.Records[1].LoginID != "bob" {
			t.Errorf("first page = %q, %q, want alice, bob", page.Records[0].LoginID, page.Records[1].LoginID)
		}
		if page.Total != 3 {
			t.Errorf("Total = %d, want 3 — the total ignores the page bounds", page.Total)
		}
		next, err := s.List(2, 2)
		if err != nil {
			t.Fatalf("List page 2: %v", err)
		}
		if len(next.Records) != 1 || next.Records[0].LoginID != "carol" {
			t.Errorf("second page = %+v, want just carol", next.Records)
		}
		if next.Total != 3 {
			t.Errorf("Total on page 2 = %d, want 3", next.Total)
		}
	})

	t.Run("list on an empty store is empty, not an error", func(t *testing.T) {
		s := newStore(t)
		page, err := s.List(10, 0)
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(page.Records) != 0 || page.Total != 0 {
			t.Errorf("List on an empty store = %+v, want no records and Total 0", page)
		}
	})

	t.Run("count", func(t *testing.T) {
		s := newStore(t)
		if total, err := s.Count(); err != nil || total != 0 {
			t.Fatalf("Count on an empty store = (%d, %v), want (0, nil)", total, err)
		}
		if err := s.Insert(rec("id-1", "alice")); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		if total, err := s.Count(); err != nil || total != 1 {
			t.Errorf("Count = (%d, %v), want (1, nil)", total, err)
		}
	})

	t.Run("insert if empty seeds an empty store", func(t *testing.T) {
		s := newStore(t)
		first := rec("id-1", "alice")
		first.Groups = []string{"admins"}
		seeded, err := s.InsertIfEmpty([]user.Record{first, rec("id-2", "bob")})
		if err != nil {
			t.Fatalf("InsertIfEmpty: %v", err)
		}
		if !seeded {
			t.Error("InsertIfEmpty on an empty store reported seeded=false")
		}
		if total, err := s.Count(); err != nil || total != 2 {
			t.Errorf("Count after seeding = (%d, %v), want (2, nil)", total, err)
		}
		assertGroups(t, s, "id-1", []string{"admins"})
	})

	t.Run("insert if empty writes nothing to a non-empty store", func(t *testing.T) {
		s := newStore(t)
		if err := s.Insert(rec("id-1", "alice")); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		seeded, err := s.InsertIfEmpty([]user.Record{rec("id-2", "bob")})
		if err != nil {
			t.Fatalf("InsertIfEmpty: %v", err)
		}
		if seeded {
			t.Error("InsertIfEmpty reported seeded=true on a non-empty store")
		}
		if total, err := s.Count(); err != nil || total != 1 {
			t.Errorf("Count = (%d, %v), want (1, nil) — nothing may be written", total, err)
		}
	})

	t.Run("list leaves groups out", func(t *testing.T) {
		// a SQL store must not run a query per row for a field the service drops
		// when it maps to userauth.User; both implementations agree on that
		s := newStore(t)
		in := rec("id-1", "alice")
		in.Groups = []string{"admins"}
		if err := s.Insert(in); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		page, err := s.List(10, 0)
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(page.Records) != 1 {
			t.Fatalf("List returned %d records, want 1", len(page.Records))
		}
		if len(page.Records[0].Groups) != 0 {
			t.Errorf("listed record carries Groups %v, want none", page.Records[0].Groups)
		}
	})

	t.Run("setting groups for an unknown user reports ErrUserNotFound", func(t *testing.T) {
		s := newStore(t)
		if err := s.SetGroups("nobody", []string{"admins"}); !errors.Is(err, userauth.ErrUserNotFound) {
			t.Errorf("SetGroups: err = %v, want userauth.ErrUserNotFound", err)
		}
	})

	t.Run("insert if empty writes nothing when a record in the batch collides", func(t *testing.T) {
		// a half-seeded store never bootstraps again, so the batch has to be all
		// or nothing
		s := newStore(t)
		seeded, err := s.InsertIfEmpty([]user.Record{rec("id-1", "admin"), rec("id-2", "admin")})
		if !errors.Is(err, user.ErrLoginIDTaken) {
			t.Fatalf("InsertIfEmpty with a duplicate login ID: err = %v, want user.ErrLoginIDTaken", err)
		}
		if seeded {
			t.Error("InsertIfEmpty reported seeded=true despite the error")
		}
		if total, err := s.Count(); err != nil || total != 0 {
			t.Errorf("Count = (%d, %v), want (0, nil) — a partial seed is worse than none", total, err)
		}
	})

	t.Run("groups of an unknown user are empty, not an error", func(t *testing.T) {
		s := newStore(t)
		groups, err := s.Groups("nobody")
		if err != nil {
			t.Fatalf("Groups: %v", err)
		}
		if len(groups) != 0 {
			t.Errorf("Groups = %v, want empty", groups)
		}
	})

	t.Run("set groups replaces every membership", func(t *testing.T) {
		s := newStore(t)
		in := rec("id-1", "alice")
		in.Groups = []string{"admins", "staff"}
		if err := s.Insert(in); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		if err := s.SetGroups("id-1", []string{"staff"}); err != nil {
			t.Fatalf("SetGroups: %v", err)
		}
		assertGroups(t, s, "id-1", []string{"staff"})

		if err := s.SetGroups("id-1", nil); err != nil {
			t.Fatalf("SetGroups to nil: %v", err)
		}
		assertGroups(t, s, "id-1", nil)
	})

	t.Run("stored groups cannot be mutated through the returned slice", func(t *testing.T) {
		s := newStore(t)
		in := rec("id-1", "alice")
		in.Groups = []string{"admins"}
		if err := s.Insert(in); err != nil {
			t.Fatalf("Insert: %v", err)
		}
		groups, err := s.Groups("id-1")
		if err != nil {
			t.Fatalf("Groups: %v", err)
		}
		if len(groups) > 0 {
			groups[0] = "hijacked"
		}
		assertGroups(t, s, "id-1", []string{"admins"})
	})
}

// assertSameUser compares everything but Groups, which are asserted through the
// store's own accessor.
func assertSameUser(t *testing.T, got, want user.Record) {
	t.Helper()
	got.Groups, want.Groups = nil, nil
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("stored record mismatch (-want +got):\n%s", diff)
	}
}

func assertGroups(t *testing.T, s user.Store, userID string, want []string) {
	t.Helper()
	got, err := s.Groups(userID)
	if err != nil {
		t.Fatalf("Groups(%q): %v", userID, err)
	}
	if len(got) != len(want) {
		t.Fatalf("Groups(%q) = %v, want %v", userID, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("Groups(%q)[%d] = %q, want %q", userID, i, got[i], want[i])
		}
	}
}
