package user_test

import (
	"errors"
	"testing"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/service/password"
	"github.com/go-bumbu/userauth/service/user"
	"golang.org/x/crypto/bcrypt"
)

// countingHasher wraps the real password service so a test can tell how often a
// plaintext password was hashed.
type countingHasher struct {
	inner *password.Service
	calls int
	err   error
}

func (h *countingHasher) Hash(plaintext string) (string, error) {
	h.calls++
	if h.err != nil {
		return "", h.err
	}
	return h.inner.Hash(plaintext)
}

func newRegistrar(t *testing.T, cost int, opts user.Opts) (user.Registrar, *user.Service, *countingHasher) {
	t.Helper()
	svc, _ := newService(t, opts)
	pw, err := password.NewService(password.Opts{Cost: cost, Rehash: svc})
	if err != nil {
		t.Fatalf("password.NewService: %v", err)
	}
	hasher := &countingHasher{inner: pw}
	return user.Registrar{Users: svc, Password: hasher}, svc, hasher
}

func TestRegistrarCreateHashesAtTheConfiguredCost(t *testing.T) {
	const wantCost = 6
	reg, svc, _ := newRegistrar(t, wantCost, user.Opts{DefaultEnabled: true})

	if err := reg.Create("alice", "hunter2"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	got, err := svc.GetUserByLogin("alice")
	if err != nil {
		t.Fatalf("GetUserByLogin: %v", err)
	}
	cost, err := bcrypt.Cost([]byte(got.HashPw))
	if err != nil {
		t.Fatalf("bcrypt.Cost: %v", err)
	}
	if cost != wantCost {
		t.Errorf("stored hash cost = %d, want %d", cost, wantCost)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(got.HashPw), []byte("hunter2")); err != nil {
		t.Errorf("stored hash does not verify the password: %v", err)
	}
	if !got.Enabled {
		t.Error("Create ignored Opts.DefaultEnabled")
	}
}

func TestRegistrarImplementsTheRootVocabulary(t *testing.T) {
	reg, _, _ := newRegistrar(t, bcrypt.MinCost, user.Opts{})
	var registrar userauth.UserRegistrar = reg
	if err := registrar.Create("alice", "pw"); err != nil {
		t.Errorf("Create through userauth.UserRegistrar: %v", err)
	}
}

func TestRegistrarCreateUserAcceptsEitherPasswordForm(t *testing.T) {
	reg, svc, hasher := newRegistrar(t, bcrypt.MinCost, user.Opts{})

	if _, err := reg.CreateUser(user.Draft{LoginID: "alice", Password: "plaintext"}); err != nil {
		t.Fatalf("CreateUser with a plaintext password: %v", err)
	}
	if hasher.calls != 1 {
		t.Errorf("hasher called %d times, want 1", hasher.calls)
	}

	// a draft that already carries a hash goes straight through: flow/register
	// hands over a hash, and it must not be hashed twice
	preHashed := hashOf(t, "already-hashed")
	created, err := reg.CreateUser(user.Draft{LoginID: "bob", PasswordHash: preHashed})
	if err != nil {
		t.Fatalf("CreateUser with a hash: %v", err)
	}
	if hasher.calls != 1 {
		t.Errorf("hasher called %d times, want it untouched for a pre-hashed draft", hasher.calls)
	}
	got, err := svc.GetUser(created.ID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if got.HashPw != preHashed {
		t.Error("a pre-hashed draft was re-hashed")
	}
}

func TestRegistrarRejectsAmbiguousDrafts(t *testing.T) {
	reg, _, _ := newRegistrar(t, bcrypt.MinCost, user.Opts{})

	_, err := reg.CreateUser(user.Draft{LoginID: "alice", Password: "plaintext", PasswordHash: hashOf(t, "pw")})
	if !errors.Is(err, user.ErrAmbiguousPassword) {
		t.Errorf("CreateUser with both forms: err = %v, want user.ErrAmbiguousPassword", err)
	}
}

func TestRegistrarSurfacesHashFailures(t *testing.T) {
	reg, svc, hasher := newRegistrar(t, bcrypt.MinCost, user.Opts{})
	hasher.err = errors.New("entropy exhausted")

	if err := reg.Create("alice", "pw"); err == nil {
		t.Fatal("Create: want the hasher's failure, got nil")
	}
	if total, _ := svc.Count(); total != 0 {
		t.Error("an account was created despite the hashing failure")
	}
}

func TestRegistrarNeedsBothDependencies(t *testing.T) {
	svc, _ := newService(t, user.Opts{})
	pw, err := password.NewService(password.Opts{Cost: bcrypt.MinCost})
	if err != nil {
		t.Fatalf("password.NewService: %v", err)
	}

	tests := map[string]user.Registrar{
		"without a user service": {Password: pw},
		"without a hasher":       {Users: svc},
	}
	for name, reg := range tests {
		t.Run(name, func(t *testing.T) {
			if err := reg.Create("alice", "pw"); err == nil {
				t.Error("Create: want an error naming the missing dependency, got nil")
			}
			if _, err := reg.Bootstrap(user.Draft{LoginID: "alice", Password: "pw"}); err == nil {
				t.Error("Bootstrap: want an error naming the missing dependency, got nil")
			}
		})
	}
}

func TestRegistrarBootstrapHashesAndSeeds(t *testing.T) {
	reg, svc, hasher := newRegistrar(t, bcrypt.MinCost, user.Opts{DefaultEnabled: true})

	seeded, err := reg.Bootstrap(user.Draft{LoginID: "admin", Password: "admin"})
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if !seeded {
		t.Fatal("Bootstrap on an empty store reported seeded=false")
	}
	if hasher.calls != 1 {
		t.Errorf("hasher called %d times, want 1", hasher.calls)
	}
	admin, err := svc.GetUserByLogin("admin")
	if err != nil {
		t.Fatalf("GetUserByLogin: %v", err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(admin.HashPw), []byte("admin")); err != nil {
		t.Errorf("bootstrapped hash does not verify the password: %v", err)
	}
}

// TestRegistrarBootstrapDoesNotHashWhenNotEmpty pins the short-circuit: a startup
// that bootstraps on every boot must not pay for a bcrypt hash per draft forever.
func TestRegistrarBootstrapDoesNotHashWhenNotEmpty(t *testing.T) {
	reg, svc, hasher := newRegistrar(t, bcrypt.MinCost, user.Opts{})
	if _, err := svc.CreateUser(user.Draft{LoginID: "alice", PasswordHash: hashOf(t, "pw")}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	seeded, err := reg.Bootstrap(user.Draft{LoginID: "admin", Password: "admin"})
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if seeded {
		t.Error("Bootstrap seeded a non-empty store")
	}
	if hasher.calls != 0 {
		t.Errorf("hasher called %d times on a non-empty store, want 0", hasher.calls)
	}
}

func TestRegistrarBootstrapNeedsAtLeastOneDraft(t *testing.T) {
	reg, _, _ := newRegistrar(t, bcrypt.MinCost, user.Opts{})
	if _, err := reg.Bootstrap(); err == nil {
		t.Error("Bootstrap with no drafts: want an error, got nil")
	}
}

func TestRegistrarBootstrapSurfacesHashFailures(t *testing.T) {
	reg, svc, hasher := newRegistrar(t, bcrypt.MinCost, user.Opts{})
	hasher.err = errors.New("entropy exhausted")

	if _, err := reg.Bootstrap(user.Draft{LoginID: "admin", Password: "admin"}); err == nil {
		t.Fatal("Bootstrap: want the hasher's failure, got nil")
	}
	if total, _ := svc.Count(); total != 0 {
		t.Error("the store was seeded despite the hashing failure")
	}
}

// TestPasswordServiceUpgradesThroughTheUserService closes the loop between the two
// services: password.Service writes an upgraded hash through the user service's
// UpgradePasswordHash, and neither package imports the other's concrete type.
func TestPasswordServiceUpgradesThroughTheUserService(t *testing.T) {
	svc, _ := newService(t, user.Opts{DefaultEnabled: true})
	weak, err := password.NewService(password.Opts{Cost: bcrypt.MinCost})
	if err != nil {
		t.Fatalf("password.NewService: %v", err)
	}
	weakHash, err := weak.Hash("hunter2")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	created, err := svc.CreateUser(user.Draft{LoginID: "alice", PasswordHash: weakHash})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	strong, err := password.NewService(password.Opts{Cost: 6, Rehash: svc})
	if err != nil {
		t.Fatalf("password.NewService: %v", err)
	}
	ok, err := strong.Verify(created, "hunter2")
	if err != nil || !ok {
		t.Fatalf("Verify = (%t, %v), want (true, nil)", ok, err)
	}

	got, err := svc.GetUser(created.ID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	cost, err := bcrypt.Cost([]byte(got.HashPw))
	if err != nil {
		t.Fatalf("bcrypt.Cost: %v", err)
	}
	if cost != 6 {
		t.Errorf("stored cost after a successful login = %d, want the upgrade to 6", cost)
	}
}
