package user_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/service/user"
	"github.com/go-bumbu/userauth/service/user/store/memory"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

// hashOf is a real bcrypt hash at the cheapest cost: the service only checks that
// a hash is recognizable, but using a real one keeps the fixtures honest.
func hashOf(t *testing.T, pw string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	return string(h)
}

func newService(t *testing.T, opts user.Opts) (*user.Service, *memory.Store) {
	t.Helper()
	store := memory.New()
	svc, err := user.NewService(store, opts)
	if err != nil {
		t.Fatalf("user.NewService: %v", err)
	}
	return svc, store
}

// mustUser creates an enabled-or-not user and returns its canonical ID.
func mustUser(t *testing.T, svc *user.Service, loginID string) string {
	t.Helper()
	created, err := svc.CreateUser(user.Draft{LoginID: loginID, PasswordHash: hashOf(t, "pw")})
	if err != nil {
		t.Fatalf("CreateUser(%q): %v", loginID, err)
	}
	return created.ID
}

func TestNewService(t *testing.T) {
	t.Run("a store is required", func(t *testing.T) {
		if _, err := user.NewService(nil, user.Opts{}); err == nil {
			t.Error("NewService(nil): want an error, got nil")
		}
	})

	t.Run("list limits default", func(t *testing.T) {
		svc, store := newService(t, user.Opts{})
		seed(t, svc, 1)
		asked := &limitRecorder{Store: store}
		svc2, err := user.NewService(asked, user.Opts{})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		if _, err := svc2.List(user.ListOpts{}); err != nil {
			t.Fatalf("List: %v", err)
		}
		if asked.limit != user.DefaultListLimit {
			t.Errorf("store asked for limit %d, want the default %d", asked.limit, user.DefaultListLimit)
		}
	})

	t.Run("a default above the maximum is a construction error", func(t *testing.T) {
		if _, err := user.NewService(memory.New(), user.Opts{ListLimit: 500, ListMax: 200}); err == nil {
			t.Error("NewService with ListLimit > ListMax: want an error, got nil")
		}
	})

	t.Run("negative limits are a construction error", func(t *testing.T) {
		if _, err := user.NewService(memory.New(), user.Opts{ListLimit: -1}); err == nil {
			t.Error("NewService with a negative limit: want an error, got nil")
		}
	})
}

func TestCreateUserMintsAUUIDv7(t *testing.T) {
	svc, _ := newService(t, user.Opts{DefaultEnabled: true})

	created, err := svc.CreateUser(user.Draft{LoginID: "alice", PasswordHash: hashOf(t, "pw")})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	id, err := uuid.Parse(created.ID)
	if err != nil {
		t.Fatalf("minted ID %q is not a UUID: %v", created.ID, err)
	}
	if id.Version() != 7 {
		t.Errorf("minted UUID version = %d, want 7", id.Version())
	}

	// two accounts never share an identity, whatever the caller supplies
	second, err := svc.CreateUser(user.Draft{LoginID: "bob", PasswordHash: hashOf(t, "pw")})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if second.ID == created.ID {
		t.Error("two accounts were minted the same identity")
	}
}

func TestCreateUserValidatesLoginID(t *testing.T) {
	tests := map[string]struct {
		format  userauth.UsernameFormat
		loginID string
		wantErr bool
	}{
		"email format rejects a plain name":    {userauth.UsernameFormatEmail, "bob", true},
		"email format accepts an address":      {userauth.UsernameFormatEmail, "bob@example.com", false},
		"plain format rejects an address":      {userauth.UsernameFormatPlain, "bob@example.com", true},
		"plain format accepts a plain name":    {userauth.UsernameFormatPlain, "bob", false},
		"any format accepts a plain name":      {userauth.UsernameFormatAny, "bob", false},
		"any format accepts an address":        {userauth.UsernameFormatAny, "bob@example.com", false},
		"an empty login ID is always rejected": {userauth.UsernameFormatAny, "", true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			svc, store := newService(t, user.Opts{UsernameFormat: tc.format})
			_, err := svc.CreateUser(user.Draft{LoginID: tc.loginID, PasswordHash: hashOf(t, "pw")})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("CreateUser(%q): want an error, got nil", tc.loginID)
				}
				if total, _ := store.Count(); total != 0 {
					t.Error("a rejected draft was written anyway")
				}
				return
			}
			if err != nil {
				t.Errorf("CreateUser(%q): %v", tc.loginID, err)
			}
		})
	}
}

func TestCreateUserRejectsPlaintext(t *testing.T) {
	svc, store := newService(t, user.Opts{})

	_, err := svc.CreateUser(user.Draft{LoginID: "alice", Password: "plaintext"})
	if !errors.Is(err, user.ErrPlaintextPassword) {
		t.Fatalf("CreateUser with a plaintext password: err = %v, want user.ErrPlaintextPassword", err)
	}
	if total, _ := store.Count(); total != 0 {
		t.Error("the draft was written despite the rejection")
	}

	_, err = svc.CreateUser(user.Draft{LoginID: "alice", Password: "plaintext", PasswordHash: hashOf(t, "pw")})
	if !errors.Is(err, user.ErrAmbiguousPassword) {
		t.Errorf("CreateUser with both: err = %v, want user.ErrAmbiguousPassword", err)
	}
}

func TestCreateUserRequiresARecognizableHash(t *testing.T) {
	svc, _ := newService(t, user.Opts{})

	for name, hash := range map[string]string{
		"empty":        "",
		"not a hash":   "hunter2",
		"wrong scheme": "sha256:deadbeef",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := svc.CreateUser(user.Draft{LoginID: "alice", PasswordHash: hash}); err == nil {
				t.Errorf("CreateUser with hash %q: want an error, got nil", hash)
			}
		})
	}
}

func TestCreateUserEnabledDefault(t *testing.T) {
	enabled, disabled := true, false
	tests := map[string]struct {
		defaultEnabled bool
		draft          *bool
		want           bool
	}{
		"unset follows the default (on)":       {true, nil, true},
		"unset follows the default (off)":      {false, nil, false},
		"explicit false wins over the default": {true, &disabled, false},
		"explicit true wins over the default":  {false, &enabled, true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			svc, _ := newService(t, user.Opts{DefaultEnabled: tc.defaultEnabled})
			created, err := svc.CreateUser(user.Draft{LoginID: "alice", PasswordHash: hashOf(t, "pw"), Enabled: tc.draft})
			if err != nil {
				t.Fatalf("CreateUser: %v", err)
			}
			if created.Enabled != tc.want {
				t.Errorf("Enabled = %t, want %t", created.Enabled, tc.want)
			}
		})
	}
}

func TestCreateUserNormalizesGroups(t *testing.T) {
	svc, _ := newService(t, user.Opts{})

	created, err := svc.CreateUser(user.Draft{
		LoginID:      "alice",
		PasswordHash: hashOf(t, "pw"),
		Groups:       []string{"staff", "admins", "staff", "", "admins"},
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	groups, err := svc.GetGroups(created.ID)
	if err != nil {
		t.Fatalf("GetGroups: %v", err)
	}
	if strings.Join(groups, ",") != "admins,staff" {
		t.Errorf("groups = %v, want [admins staff] — deduped, sorted, no empties", groups)
	}
}

func TestCreateUserLoginIDTaken(t *testing.T) {
	svc, _ := newService(t, user.Opts{})
	if _, err := svc.CreateUser(user.Draft{LoginID: "alice", PasswordHash: hashOf(t, "pw")}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	_, err := svc.CreateUser(user.Draft{LoginID: "alice", PasswordHash: hashOf(t, "pw")})
	if !errors.Is(err, user.ErrLoginIDTaken) {
		t.Errorf("CreateUser with a taken login ID: err = %v, want user.ErrLoginIDTaken", err)
	}
}

func TestReadsMapToTheRootVocabulary(t *testing.T) {
	svc, _ := newService(t, user.Opts{DefaultEnabled: true})
	created, err := svc.CreateUser(user.Draft{
		LoginID:              "alice",
		PasswordHash:         hashOf(t, "pw"),
		PrimaryEmail:         "alice@example.com",
		PrimaryEmailVerified: true,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	byID, err := svc.GetUser(created.ID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if byID != created {
		t.Errorf("GetUser = %+v, want %+v", byID, created)
	}
	byLogin, err := svc.GetUserByLogin("alice")
	if err != nil {
		t.Fatalf("GetUserByLogin: %v", err)
	}
	if byLogin.ID != created.ID {
		t.Errorf("GetUserByLogin returned %q, want %q", byLogin.ID, created.ID)
	}

	if _, err := svc.GetUser("nobody"); !errors.Is(err, userauth.ErrUserNotFound) {
		t.Errorf("GetUser(unknown): err = %v, want userauth.ErrUserNotFound", err)
	}
	if _, err := svc.GetUserByLogin("nobody"); !errors.Is(err, userauth.ErrUserNotFound) {
		t.Errorf("GetUserByLogin(unknown): err = %v, want userauth.ErrUserNotFound", err)
	}
}

func TestListClampsWhatItAsksTheStoreFor(t *testing.T) {
	tests := map[string]struct {
		opts      user.ListOpts
		wantLimit int
		wantOff   int
	}{
		"no limit uses the default":      {user.ListOpts{}, 50, 0},
		"a limit over the cap is capped": {user.ListOpts{Limit: 5000}, 200, 0},
		"a negative offset is zero":      {user.ListOpts{Offset: -1}, 50, 0},
		"a usable limit passes through":  {user.ListOpts{Limit: 10, Offset: 20}, 10, 20},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			rec := &limitRecorder{Store: memory.New()}
			svc, err := user.NewService(rec, user.Opts{})
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			if _, err := svc.List(tc.opts); err != nil {
				t.Fatalf("List: %v", err)
			}
			if rec.limit != tc.wantLimit || rec.offset != tc.wantOff {
				t.Errorf("store asked for (limit %d, offset %d), want (%d, %d)", rec.limit, rec.offset, tc.wantLimit, tc.wantOff)
			}
		})
	}
}

func TestListAndCount(t *testing.T) {
	svc, _ := newService(t, user.Opts{})
	seed(t, svc, 3)

	res, err := svc.List(user.ListOpts{Limit: 2})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(res.Users) != 2 || res.Total != 3 {
		t.Errorf("List = %d users, Total %d, want 2 and 3", len(res.Users), res.Total)
	}
	if total, err := svc.Count(); err != nil || total != 3 {
		t.Errorf("Count = (%d, %v), want (3, nil)", total, err)
	}
	if empty, err := svc.IsEmpty(); err != nil || empty {
		t.Errorf("IsEmpty = (%t, %v), want (false, nil)", empty, err)
	}
}

func TestSetLoginIDRevalidatesFormat(t *testing.T) {
	svc, _ := newService(t, user.Opts{UsernameFormat: userauth.UsernameFormatEmail})
	created, err := svc.CreateUser(user.Draft{LoginID: "alice@example.com", PasswordHash: hashOf(t, "pw")})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	if err := svc.SetLoginID(created.ID, "not-an-email"); err == nil {
		t.Error("SetLoginID to a non-email under the email format: want an error, got nil")
	}
	if err := svc.SetLoginID(created.ID, ""); err == nil {
		t.Error("SetLoginID to empty: want an error, got nil")
	}
	if err := svc.SetLoginID(created.ID, "alice2@example.com"); err != nil {
		t.Fatalf("SetLoginID: %v", err)
	}
	got, err := svc.GetUser(created.ID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if got.LoginID != "alice2@example.com" {
		t.Errorf("login ID = %q, want the renamed one", got.LoginID)
	}
	// the canonical identity survives a rename: that is the whole point of having one
	if got.ID != created.ID {
		t.Errorf("identity changed with the login ID: %q, want %q", got.ID, created.ID)
	}
}

func TestSetLoginIDReportsATakenID(t *testing.T) {
	svc, _ := newService(t, user.Opts{})
	first, err := svc.CreateUser(user.Draft{LoginID: "alice", PasswordHash: hashOf(t, "pw")})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if _, err := svc.CreateUser(user.Draft{LoginID: "bob", PasswordHash: hashOf(t, "pw")}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := svc.SetLoginID(first.ID, "bob"); !errors.Is(err, user.ErrLoginIDTaken) {
		t.Errorf("SetLoginID to a taken ID: err = %v, want user.ErrLoginIDTaken", err)
	}
}

func TestSetPrimaryEmailClearsVerified(t *testing.T) {
	svc, _ := newService(t, user.Opts{})
	created, err := svc.CreateUser(user.Draft{
		LoginID:              "alice",
		PasswordHash:         hashOf(t, "pw"),
		PrimaryEmail:         "alice@example.com",
		PrimaryEmailVerified: true,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	if err := svc.SetPrimaryEmail(created.ID, "new@example.com"); err != nil {
		t.Fatalf("SetPrimaryEmail: %v", err)
	}
	got, err := svc.GetUser(created.ID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if got.PrimaryEmail != "new@example.com" || got.PrimaryEmailVerified {
		t.Errorf("after SetPrimaryEmail: (%q, verified=%t), want the new address unverified",
			got.PrimaryEmail, got.PrimaryEmailVerified)
	}

	if err := svc.SetPrimaryEmailVerified(created.ID, true); err != nil {
		t.Fatalf("SetPrimaryEmailVerified: %v", err)
	}
	if got, _ = svc.GetUser(created.ID); !got.PrimaryEmailVerified {
		t.Error("SetPrimaryEmailVerified did not stick")
	}
}

func TestSetBackupEmailClearsVerified(t *testing.T) {
	svc, _ := newService(t, user.Opts{})
	created, err := svc.CreateUser(user.Draft{
		LoginID:             "alice",
		PasswordHash:        hashOf(t, "pw"),
		BackupEmail:         "backup@example.com",
		BackupEmailVerified: true,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := svc.SetBackupEmail(created.ID, "other@example.com"); err != nil {
		t.Fatalf("SetBackupEmail: %v", err)
	}
	got, err := svc.GetUser(created.ID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if got.BackupEmail != "other@example.com" || got.BackupEmailVerified {
		t.Errorf("after SetBackupEmail: (%q, verified=%t), want the new address unverified",
			got.BackupEmail, got.BackupEmailVerified)
	}
	if err := svc.SetBackupEmailVerified(created.ID, true); err != nil {
		t.Fatalf("SetBackupEmailVerified: %v", err)
	}
}

func TestSetEnabledAndName(t *testing.T) {
	svc, store := newService(t, user.Opts{DefaultEnabled: true})
	created, err := svc.CreateUser(user.Draft{LoginID: "alice", PasswordHash: hashOf(t, "pw")})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := svc.SetEnabled(created.ID, false); err != nil {
		t.Fatalf("SetEnabled: %v", err)
	}
	got, err := svc.GetUser(created.ID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if got.Enabled {
		t.Error("SetEnabled(false) did not stick")
	}
	if err := svc.SetName(created.ID, "Alice A."); err != nil {
		t.Fatalf("SetName: %v", err)
	}
	rec, err := store.Get(created.ID)
	if err != nil {
		t.Fatalf("store.Get: %v", err)
	}
	if rec.Name != "Alice A." {
		t.Errorf("name = %q, want %q", rec.Name, "Alice A.")
	}
	if _, err := svc.GetUser("nobody"); !errors.Is(err, userauth.ErrUserNotFound) {
		t.Errorf("GetUser(unknown): err = %v, want userauth.ErrUserNotFound", err)
	}
	if err := svc.SetEnabled("nobody", true); !errors.Is(err, userauth.ErrUserNotFound) {
		t.Errorf("SetEnabled(unknown): err = %v, want userauth.ErrUserNotFound", err)
	}
}

// TestUpgradePasswordHashSatisfiesTheRehashSeam asserts that *user.Service
// structurally satisfies the password.HashUpgrader interface that
// service/password declares for persisting an upgraded hash, without importing
// either package's concrete type: an import in either direction is what the seam
// exists to avoid.
//
// This is the rehash seam: service/password writes a cost-upgraded hash through
// UpgradePasswordHash. The deliberate-change method SetPasswordHash is *not* the
// seam — wiring the rehash path through that would sign every user out on the
// login that upgrades them.
func TestUpgradePasswordHashSatisfiesTheRehashSeam(t *testing.T) {
	svc, _ := newService(t, user.Opts{})
	created, err := svc.CreateUser(user.Draft{LoginID: "alice", PasswordHash: hashOf(t, "old")})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	var upgrader interface {
		UpgradePasswordHash(userID, hash string) error
	} = svc
	upgraded := hashOf(t, "new")
	if err := upgrader.UpgradePasswordHash(created.ID, upgraded); err != nil {
		t.Fatalf("UpgradePasswordHash: %v", err)
	}
	got, err := svc.GetUser(created.ID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if got.HashPw != upgraded {
		t.Errorf("stored hash = %q, want the value passed in verbatim", got.HashPw)
	}

	// the service stores hashes; it does not accept anything else, because a value
	// that is not a hash locks the account out of every login path
	if err := upgrader.UpgradePasswordHash(created.ID, "plaintext"); err == nil {
		t.Error("UpgradePasswordHash with a non-hash: want an error, got nil")
	}
	if err := upgrader.UpgradePasswordHash(created.ID, ""); err == nil {
		t.Error("UpgradePasswordHash with an empty value: want an error, got nil")
	}
}

// TestUpgradePasswordHashStoresTheHash pins the distinction Task 8's hook
// depends on: UpgradePasswordHash stores a hash exactly as SetPasswordHash
// does, and is the method service/password's rehash-on-login writes through, so
// a cost migration is never mistaken for a credential change.
func TestUpgradePasswordHashStoresTheHash(t *testing.T) {
	svc, _ := newService(t, user.Opts{})
	id := mustUser(t, svc, "someone")

	hash := hashOf(t, "a-new-password")
	if err := svc.UpgradePasswordHash(id, hash); err != nil {
		t.Fatalf("UpgradePasswordHash: %v", err)
	}
	got, err := svc.GetUser(id)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if got.HashPw != hash {
		t.Errorf("hash was not stored: %q", got.HashPw)
	}
}

func TestUpgradePasswordHashRejectsRubbish(t *testing.T) {
	svc, _ := newService(t, user.Opts{})
	id := mustUser(t, svc, "someone")
	for _, tc := range []struct{ name, hash string }{
		{"empty", ""},
		{"not a hash", "hunter2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := svc.UpgradePasswordHash(id, tc.hash); err == nil {
				t.Error("want an error")
			}
		})
	}
}

func TestSetGroupsNormalizes(t *testing.T) {
	svc, _ := newService(t, user.Opts{})
	created, err := svc.CreateUser(user.Draft{LoginID: "alice", PasswordHash: hashOf(t, "pw")})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := svc.SetGroups(created.ID, []string{"staff", "", "admins", "staff"}); err != nil {
		t.Fatalf("SetGroups: %v", err)
	}
	groups, err := svc.GetGroups(created.ID)
	if err != nil {
		t.Fatalf("GetGroups: %v", err)
	}
	if strings.Join(groups, ",") != "admins,staff" {
		t.Errorf("groups = %v, want [admins staff]", groups)
	}
	if err := svc.SetGroups(created.ID, nil); err != nil {
		t.Fatalf("SetGroups(nil): %v", err)
	}
	if groups, _ = svc.GetGroups(created.ID); len(groups) != 0 {
		t.Errorf("groups after clearing = %v, want none", groups)
	}
}

func TestDeleteCascadesIntoPurgers(t *testing.T) {
	first := &fakePurger{}
	second := &fakePurger{}
	svc, _ := newService(t, user.Opts{OnDelete: []user.Purger{first, second}})
	created, err := svc.CreateUser(user.Draft{LoginID: "alice", PasswordHash: hashOf(t, "pw")})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	if err := svc.Delete(created.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	for i, p := range []*fakePurger{first, second} {
		if len(p.purged) != 1 || p.purged[0] != created.ID {
			t.Errorf("purger %d saw %v, want one purge of %q", i, p.purged, created.ID)
		}
	}
	if _, err := svc.GetUser(created.ID); !errors.Is(err, userauth.ErrUserNotFound) {
		t.Errorf("GetUser after Delete: err = %v, want userauth.ErrUserNotFound", err)
	}
}

func TestDeleteRunsEveryPurgerEvenAfterAFailure(t *testing.T) {
	broken := &fakePurger{err: errors.New("satellite is down")}
	working := &fakePurger{}
	svc, _ := newService(t, user.Opts{OnDelete: []user.Purger{broken, working}})
	created, err := svc.CreateUser(user.Draft{LoginID: "alice", PasswordHash: hashOf(t, "pw")})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	err = svc.Delete(created.ID)
	if err == nil {
		t.Fatal("Delete: want the joined purge error, got nil")
	}
	if !strings.Contains(err.Error(), "satellite is down") {
		t.Errorf("error = %q, want it to carry the purger's failure", err)
	}
	if len(working.purged) != 1 {
		t.Error("a working purger was skipped because an earlier one failed")
	}
	// the user is gone regardless: the record is deleted before any purge runs, so
	// a leftover satellite row is a leak, never a reachable credential
	if _, err := svc.GetUser(created.ID); !errors.Is(err, userauth.ErrUserNotFound) {
		t.Errorf("GetUser after a partly failed Delete: err = %v, want userauth.ErrUserNotFound", err)
	}
}

func TestDeleteOfAnUnknownUserSkipsThePurgers(t *testing.T) {
	purger := &fakePurger{}
	svc, _ := newService(t, user.Opts{OnDelete: []user.Purger{purger}})

	if err := svc.Delete("nobody"); !errors.Is(err, userauth.ErrUserNotFound) {
		t.Fatalf("Delete(unknown): err = %v, want userauth.ErrUserNotFound", err)
	}
	if len(purger.purged) != 0 {
		t.Errorf("purger ran for an unknown user: %v", purger.purged)
	}
}

// --- helpers ---

func seed(t *testing.T, svc *user.Service, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		loginID := string(rune('a'+i)) + "-user"
		if _, err := svc.CreateUser(user.Draft{LoginID: loginID, PasswordHash: hashOf(t, "pw")}); err != nil {
			t.Fatalf("CreateUser %s: %v", loginID, err)
		}
	}
}

type fakePurger struct {
	purged []string
	err    error
}

func (f *fakePurger) PurgeUser(userID string) error {
	f.purged = append(f.purged, userID)
	return f.err
}

// limitRecorder records what the service asks the store for, which is where the
// pagination policy is observable.
type limitRecorder struct {
	user.Store
	limit  int
	offset int
}

func (r *limitRecorder) List(limit, offset int) (user.Page, error) {
	r.limit, r.offset = limit, offset
	return r.Store.List(limit, offset)
}
