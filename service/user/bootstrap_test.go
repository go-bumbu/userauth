package user_test

import (
	"strings"
	"testing"

	"github.com/go-bumbu/userauth/service/user"
)

func TestBootstrapSeedsAnEmptyStore(t *testing.T) {
	svc, _ := newService(t, user.Opts{})

	seeded, err := svc.Bootstrap(
		user.Draft{LoginID: "admin", PasswordHash: hashOf(t, "admin"), Groups: []string{"admins"}},
		user.Draft{LoginID: "ops", PasswordHash: hashOf(t, "ops")},
	)
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if !seeded {
		t.Fatal("Bootstrap on an empty store reported seeded=false")
	}
	if total, err := svc.Count(); err != nil || total != 2 {
		t.Errorf("Count = (%d, %v), want (2, nil)", total, err)
	}
	admin, err := svc.GetUserByLogin("admin")
	if err != nil {
		t.Fatalf("GetUserByLogin: %v", err)
	}
	groups, err := svc.GetGroups(admin.ID)
	if err != nil {
		t.Fatalf("GetGroups: %v", err)
	}
	if strings.Join(groups, ",") != "admins" {
		t.Errorf("groups = %v, want [admins]", groups)
	}
}

func TestBootstrapIsANoOpOnANonEmptyStore(t *testing.T) {
	svc, _ := newService(t, user.Opts{})
	if _, err := svc.CreateUser(user.Draft{LoginID: "alice", PasswordHash: hashOf(t, "pw")}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	seeded, err := svc.Bootstrap(user.Draft{LoginID: "admin", PasswordHash: hashOf(t, "admin")})
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if seeded {
		t.Error("Bootstrap seeded a store that already had users")
	}
	if total, _ := svc.Count(); total != 1 {
		t.Errorf("Count = %d, want 1 — nothing may be written", total)
	}
}

func TestBootstrapNeedsAtLeastOneDraft(t *testing.T) {
	svc, _ := newService(t, user.Opts{})
	if _, err := svc.Bootstrap(); err == nil {
		t.Error("Bootstrap with no drafts: want an error, got nil")
	}
}

// TestBootstrapValidatesEveryDraftBeforeWritingAny is why validation happens in
// record() rather than inside the store transaction: a typo in the second admin
// must not leave the first one seeded, because Bootstrap then never runs again.
func TestBootstrapValidatesEveryDraftBeforeWritingAny(t *testing.T) {
	svc, _ := newService(t, user.Opts{})

	seeded, err := svc.Bootstrap(
		user.Draft{LoginID: "admin", PasswordHash: hashOf(t, "admin")},
		user.Draft{LoginID: "", PasswordHash: hashOf(t, "ops")},
	)
	if err == nil {
		t.Fatal("Bootstrap with an invalid draft: want an error, got nil")
	}
	if seeded {
		t.Error("Bootstrap reported seeded=true despite the error")
	}
	if total, _ := svc.Count(); total != 0 {
		t.Errorf("Count = %d, want 0 — a partial seed is worse than none", total)
	}
}

func TestBootstrapRejectsPlaintextPasswords(t *testing.T) {
	svc, _ := newService(t, user.Opts{})
	if _, err := svc.Bootstrap(user.Draft{LoginID: "admin", Password: "admin"}); err == nil {
		t.Error("Bootstrap with a plaintext password: want an error, got nil — Registrar is the plaintext path")
	}
}

func TestBootstrapAppliesTheEnabledDefault(t *testing.T) {
	svc, _ := newService(t, user.Opts{DefaultEnabled: true})
	if _, err := svc.Bootstrap(user.Draft{LoginID: "admin", PasswordHash: hashOf(t, "admin")}); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	admin, err := svc.GetUserByLogin("admin")
	if err != nil {
		t.Fatalf("GetUserByLogin: %v", err)
	}
	if !admin.Enabled {
		t.Error("a bootstrapped admin is disabled under DefaultEnabled — nobody could log in to fix it")
	}
}
