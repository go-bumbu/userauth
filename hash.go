package userauth

import (
	"github.com/go-bumbu/userauth/internal/hashutil"
)

// ErrUnknownAlgorithm is returned by VerifyPassword when the hash format is not supported.
var ErrUnknownAlgorithm = hashutil.ErrUnknownAlgorithm

// HashPassword generates a bcrypt hash of the password at bcrypt's default
// cost. It is for hashes that have no service behind them: seeding a test
// fixture or a bootstrap account.
//
// For an account in a user store, hash through service/password instead. The
// cost is a deployment setting, and a helper with its own default is how the
// library ended up storing cost-10 hashes for accounts whose store was
// configured for cost 12.
func HashPassword(password string) (string, error) {
	return hashutil.HashPassword(password)
}

// MustHashPassword is like HashPassword but panics on error. Use for tests or when input is trusted.
func MustHashPassword(password string) string {
	return hashutil.MustHashPassword(password)
}

// VerifyPassword compares a plain password with a stored hash. Returns true if they match.
// Returns ErrUnknownAlgorithm if the hash format is not supported.
//
// password.Service.Verify is the richer version and what the library itself
// uses: it distinguishes a wrong password from a hash nobody can check, and it
// re-hashes a password that verified against a hash weaker than the deployment's
// configured cost.
func VerifyPassword(plainPassword, hash string) (bool, error) {
	return hashutil.VerifyPassword(plainPassword, hash)
}
