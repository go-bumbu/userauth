package user

import (
	"errors"
	"fmt"
	"log/slog"
	"sort"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/internal/hashutil"
	"github.com/google/uuid"
)

// Ensure the service answers the root vocabulary, so every consumer of
// UserGetter compiles unchanged when a store is replaced by this service.
var _ userauth.UserGetter = (*Service)(nil)

// Defaults for pagination. The cap exists so that one caller asking for
// everything cannot turn a listing endpoint into a full table scan.
const (
	DefaultListLimit = 50
	DefaultListMax   = 200
)

// Service owns the identity lifecycle: what a login ID may look like, what
// identity a new account gets, whether it starts enabled, how many users a page
// holds, the create-if-empty bootstrap ceremony, and what else is deleted when a
// user is.
//
// It never touches a password beyond storing a hash it was handed. Construct it
// with NewService.
type Service struct {
	store          Store
	format         LoginIDFormat
	defaultEnabled bool
	listLimit      int
	listMax        int
	onDelete       []Purger
	onCredChange   []SessionRevoker
	logger         *slog.Logger
}

// Opts configures a Service. The zero value is usable: any login ID format,
// accounts created disabled, and the default page sizes.
type Opts struct {
	// UsernameFormat is the policy for login identifiers — email, plain, or any
	// (the default). It is enforced when an account is created and when its login
	// ID changes, and exposed to early validators through ValidateLoginID.
	UsernameFormat LoginIDFormat

	// DefaultEnabled makes accounts created without an explicit Enabled flag
	// usable immediately. Off by default: an account nobody vetted should not be
	// able to log in because a field was left out.
	DefaultEnabled bool

	// ListLimit is the page size when a caller asks for none (0 uses
	// DefaultListLimit) and ListMax caps what a caller may ask for (0 uses
	// DefaultListMax). A caller over the cap is clamped rather than rejected:
	// pagination is a courtesy to the database, not a contract with the caller.
	ListLimit, ListMax int

	// OnDelete are the satellite stores Delete cascades into, in order, once the
	// user record is gone. Anything holding rows keyed by user ID belongs here:
	// what the service does not know about, it cannot clean up.
	OnDelete []Purger

	// OnCredentialChange are the session registries to invalidate when a user's
	// credentials change under them: a deliberate password change
	// (SetPasswordHash) and an account being disabled (SetEnabled(false)).
	//
	// It deliberately does not fire for UpgradePasswordHash (same password,
	// stronger hash), for SetEnabled(true), for SetLoginID (the canonical
	// identity does not move, so sessions survive a rename), or for Delete —
	// which cascades through OnDelete instead.
	OnCredentialChange []SessionRevoker

	Logger *slog.Logger
}

// NewService wires the service to its store and applies the defaults.
func NewService(store Store, opts Opts) (*Service, error) {
	if store == nil {
		return nil, errors.New("user: store is required")
	}
	limit, max := opts.ListLimit, opts.ListMax
	if limit == 0 {
		limit = DefaultListLimit
	}
	if max == 0 {
		max = DefaultListMax
	}
	if limit < 0 || max < 0 {
		return nil, fmt.Errorf("user: list limits cannot be negative, got limit=%d max=%d", opts.ListLimit, opts.ListMax)
	}
	if limit > max {
		// a default no caller can reach is a misconfiguration, not something to
		// silently clamp
		return nil, fmt.Errorf("user: default list limit %d exceeds the maximum %d", limit, max)
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Service{
		store:          store,
		format:         opts.UsernameFormat,
		defaultEnabled: opts.DefaultEnabled,
		listLimit:      limit,
		listMax:        max,
		onDelete:       opts.OnDelete,
		onCredChange:   opts.OnCredentialChange,
		logger:         logger,
	}, nil
}

// Draft is a user to be created: what the caller supplies, before the service
// mints an identity. The YAML tags are deliberate — bootstrapping an initial
// admin from a config file is the main reason Bootstrap exists.
//
// Supply exactly one of PasswordHash and Password. Password is plaintext and is
// only accepted by Registrar; the Service rejects it rather than reaching for a
// hashing algorithm it has no business choosing.
type Draft struct {
	Name                 string   `yaml:"name"`
	LoginID              string   `yaml:"login_id"`      // required
	PasswordHash         string   `yaml:"password_hash"` // what the Service stores
	Password             string   `yaml:"pw"`            // plaintext; Registrar hashes it
	Enabled              *bool    `yaml:"enabled"`       // nil follows Opts.DefaultEnabled
	PrimaryEmail         string   `yaml:"primary_email"`
	PrimaryEmailVerified bool     `yaml:"primary_email_verified"`
	BackupEmail          string   `yaml:"backup_email"`
	BackupEmailVerified  bool     `yaml:"backup_email_verified"`
	Groups               []string `yaml:"groups"`
}

// ListOpts controls pagination for List.
type ListOpts struct {
	Limit  int // max rows to return; <=0 uses the service default, capped at its maximum
	Offset int // rows to skip; <0 is treated as 0
}

// ListResult is a page of users plus the total count.
type ListResult struct {
	Users []userauth.User // page of users, ordered by login ID ascending
	Total int             // total number of users, ignoring Limit/Offset
}

// CreateUser creates an account from an already-hashed password and returns it,
// including the identity the service minted.
//
// The canonical ID is a UUIDv7 generated here and never supplied by the caller:
// it is what sessions, second factors and every satellite table key on, so
// letting a caller choose it would let them collide with an existing account's
// data.
func (s *Service) CreateUser(d Draft) (userauth.User, error) {
	rec, err := s.record(d)
	if err != nil {
		return userauth.User{}, err
	}
	if err := s.store.Insert(rec); err != nil {
		return userauth.User{}, err
	}
	return toUser(rec), nil
}

// record validates a draft and turns it into the record to store, minting the
// identity. It is shared by CreateUser and Bootstrap so that a bootstrapped
// account is validated exactly like a created one.
func (s *Service) record(d Draft) (Record, error) {
	if d.Password != "" {
		if d.PasswordHash != "" {
			return Record{}, ErrAmbiguousPassword
		}
		return Record{}, ErrPlaintextPassword
	}
	if err := s.ValidateLoginID(d.LoginID); err != nil {
		return Record{}, err
	}
	if d.PasswordHash == "" {
		return Record{}, errors.New("user: password hash cannot be empty")
	}
	// recognising a hash is not choosing one: a value that is not a hash at all
	// would lock the account out of every login path, silently
	if hashutil.Alg(d.PasswordHash) == hashutil.Unknown {
		return Record{}, fmt.Errorf("user: password hash for %q is not in a recognized format", d.LoginID)
	}

	id, err := uuid.NewV7()
	if err != nil {
		return Record{}, fmt.Errorf("user: generate uuid: %w", err)
	}

	enabled := s.defaultEnabled
	if d.Enabled != nil {
		enabled = *d.Enabled
	}

	return Record{
		ID:                   id.String(),
		LoginID:              d.LoginID,
		Name:                 d.Name,
		HashPw:               d.PasswordHash,
		Enabled:              enabled,
		PrimaryEmail:         d.PrimaryEmail,
		PrimaryEmailVerified: d.PrimaryEmailVerified,
		BackupEmail:          d.BackupEmail,
		BackupEmailVerified:  d.BackupEmailVerified,
		Groups:               normalizeGroups(d.Groups),
	}, nil
}

// GetUser implements userauth.UserGetter, looking up by canonical ID.
func (s *Service) GetUser(id string) (userauth.User, error) {
	rec, err := s.store.Get(id)
	if err != nil {
		return userauth.User{}, err
	}
	return toUser(rec), nil
}

// GetUserByLogin implements userauth.UserGetter. This is the login entry point
// only — everything downstream keys on User.ID.
func (s *Service) GetUserByLogin(loginID string) (userauth.User, error) {
	rec, err := s.store.GetByLogin(loginID)
	if err != nil {
		return userauth.User{}, err
	}
	return toUser(rec), nil
}

// List returns a page of users ordered by login ID, plus the total user count so
// callers can render "page X of Y".
func (s *Service) List(opts ListOpts) (ListResult, error) {
	limit := opts.Limit
	if limit <= 0 {
		limit = s.listLimit
	}
	if limit > s.listMax {
		limit = s.listMax
	}
	offset := opts.Offset
	if offset < 0 {
		offset = 0
	}

	page, err := s.store.List(limit, offset)
	if err != nil {
		return ListResult{}, err
	}
	users := make([]userauth.User, 0, len(page.Records))
	for _, rec := range page.Records {
		users = append(users, toUser(rec))
	}
	return ListResult{Users: users, Total: page.Total}, nil
}

// Count returns the total number of users.
func (s *Service) Count() (int64, error) { return s.store.Count() }

// IsEmpty reports whether there are no users at all. Useful to decide whether an
// initial admin bootstrap or a first-run setup flow is needed; Bootstrap makes
// the same decision atomically, so this is for display, not for guarding a write.
func (s *Service) IsEmpty() (bool, error) {
	total, err := s.store.Count()
	return total == 0, err
}

// Delete removes the user and then purges every satellite store registered in
// Opts.OnDelete.
//
// The user record goes first: purging first and then failing to delete the user
// would destroy a live account's credentials, whereas a leftover satellite row is
// keyed to an ID that is never reused. Every purger runs even after one fails, so
// one broken store cannot stop the rest from cleaning up, and the failures are
// joined into the returned error.
//
// On a purge failure, calling Delete again does not retry the purgers — the user
// is already gone, so it returns userauth.ErrUserNotFound before reaching the
// purge loop. The caller must purge the affected satellite stores directly.
func (s *Service) Delete(userID string) error {
	if err := s.store.Delete(userID); err != nil {
		return err
	}
	var purgeErrs []error
	for _, p := range s.onDelete {
		if err := p.PurgeUser(userID); err != nil {
			purgeErrs = append(purgeErrs, err)
		}
	}
	if len(purgeErrs) > 0 {
		return fmt.Errorf("user: purge %q from satellite stores: %w", userID, errors.Join(purgeErrs...))
	}
	return nil
}

// ValidateLoginID reports whether a login ID would be accepted by CreateUser
// and SetLoginID: non-empty and conforming to the configured format. The error
// message is written for the end user. It satisfies register.LoginIDValidator,
// so a registration flow wired with this service rejects a bad login ID before
// anything is stored — the same policy that would reject it at creation.
func (s *Service) ValidateLoginID(loginID string) error {
	if loginID == "" {
		return errors.New("user: login ID cannot be empty")
	}
	return s.format.ValidateLoginID(loginID)
}

// SetLoginID changes the login identifier. The canonical identity is untouched,
// so sessions, second-factor enrolments and satellite data survive the rename.
// The new login ID must satisfy the configured format and must not be taken.
func (s *Service) SetLoginID(userID, newLoginID string) error {
	if err := s.ValidateLoginID(newLoginID); err != nil {
		return err
	}
	return s.store.Update(userID, Patch{LoginID: &newLoginID})
}

// SetPrimaryEmail changes the primary email address. Changing the address clears
// its verified flag in the same write, so the two can never disagree.
func (s *Service) SetPrimaryEmail(userID, email string) error {
	verified := false
	return s.store.Update(userID, Patch{PrimaryEmail: &email, PrimaryEmailVerified: &verified})
}

// SetPrimaryEmailVerified sets the primary email's verified flag.
func (s *Service) SetPrimaryEmailVerified(userID string, verified bool) error {
	return s.store.Update(userID, Patch{PrimaryEmailVerified: &verified})
}

// SetBackupEmail sets the backup address, clearing its verified flag.
func (s *Service) SetBackupEmail(userID, email string) error {
	verified := false
	return s.store.Update(userID, Patch{BackupEmail: &email, BackupEmailVerified: &verified})
}

// SetBackupEmailVerified sets the backup address's verified flag.
func (s *Service) SetBackupEmailVerified(userID string, verified bool) error {
	return s.store.Update(userID, Patch{BackupEmailVerified: &verified})
}

// revokeSessions runs every registered revoker, even after one fails, so a
// single broken registry cannot leave sessions alive in the others.
func (s *Service) revokeSessions(userID, reason string) error {
	var errs []error
	for _, r := range s.onCredChange {
		n, err := r.RevokeAll(userID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if n > 0 {
			s.logger.Info("user: revoked sessions after a credential change",
				"user", userID, "reason", reason, "sessions", n)
		}
	}
	if len(errs) > 0 {
		s.logger.Warn("user: could not revoke sessions after a credential change",
			"user", userID, "reason", reason, "error", errors.Join(errs...))
		return fmt.Errorf("%w (user %q, %s; the change itself was written): %w",
			ErrSessionRevocationFailed, userID, reason, errors.Join(errs...))
	}
	return nil
}

// SetEnabled enables or disables the account. Disabling an account also revokes
// its sessions through Opts.OnCredentialChange: a session is not
// re-authenticated per request, so without this a disabled user would keep
// working until their session expired.
func (s *Service) SetEnabled(userID string, enabled bool) error {
	if err := s.store.Update(userID, Patch{Enabled: &enabled}); err != nil {
		return err
	}
	if enabled {
		return nil
	}
	return s.revokeSessions(userID, "account disabled")
}

// SetName sets the display name.
func (s *Service) SetName(userID, name string) error {
	return s.store.Update(userID, Patch{Name: &name})
}

// SetPasswordHash stores an already-hashed password as a deliberate credential
// change — a user changing their password, an admin resetting it, a reset flow
// completing. It is the event Opts.OnCredentialChange fires on.
//
// It is *not* the method service/password's rehash-on-login writes through:
// that is UpgradePasswordHash, and the distinction matters because a cost
// upgrade must not sign anybody out.
//
// The hash is stored as given. This service never hashes, and it does not
// validate a password policy either — both belong to service/password, which is
// the only thing that can produce a value worth passing here.
func (s *Service) SetPasswordHash(userID, hash string) error {
	if err := s.storePasswordHash(userID, hash); err != nil {
		return err
	}
	return s.revokeSessions(userID, "password changed")
}

// UpgradePasswordHash replaces a stored hash with a stronger one for the same
// password. It satisfies password.HashUpgrader, which is how service/password
// persists a hash it upgraded on login; that interface is declared there, so
// neither package imports the other.
//
// It deliberately fires no credential-change hook: the password did not change,
// only its cost, and treating the two alike would sign every user out on the
// login that migrates them.
func (s *Service) UpgradePasswordHash(userID, hash string) error {
	return s.storePasswordHash(userID, hash)
}

func (s *Service) storePasswordHash(userID, hash string) error {
	if hash == "" {
		return errors.New("user: password hash cannot be empty")
	}
	if hashutil.Alg(hash) == hashutil.Unknown {
		return fmt.Errorf("user: password hash for %q is not in a recognized format", userID)
	}
	return s.store.Update(userID, Patch{HashPw: &hash})
}

// GetGroups returns the user's group memberships, sorted ascending. Groups are
// identity facts and carry no policy: what a membership permits is the consuming
// application's business, so the service only passes them through.
func (s *Service) GetGroups(userID string) ([]string, error) {
	return s.store.Groups(userID)
}

// SetGroups replaces every membership; an empty or nil slice removes them all.
// Duplicates and empty names in the input are dropped, and the result is sorted,
// so writes are deterministic regardless of input order.
func (s *Service) SetGroups(userID string, groups []string) error {
	return s.store.SetGroups(userID, normalizeGroups(groups))
}

// toUser maps a stored record to the public vocabulary type.
func toUser(rec Record) userauth.User {
	return userauth.User{
		ID:                   rec.ID,
		LoginID:              rec.LoginID,
		HashPw:               rec.HashPw,
		Enabled:              rec.Enabled,
		PrimaryEmail:         rec.PrimaryEmail,
		PrimaryEmailVerified: rec.PrimaryEmailVerified,
		BackupEmail:          rec.BackupEmail,
		BackupEmailVerified:  rec.BackupEmailVerified,
	}
}

// normalizeGroups returns the unique non-empty group names, sorted. Stores
// receive them already normalized, so every implementation agrees on what was
// written without repeating this.
func normalizeGroups(groups []string) []string {
	if len(groups) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(groups))
	out := make([]string, 0, len(groups))
	for _, g := range groups {
		if g == "" {
			continue
		}
		if _, dup := seen[g]; dup {
			continue
		}
		seen[g] = struct{}{}
		out = append(out, g)
	}
	sort.Strings(out)
	return out
}
