// Package passwords builds the demo's password service, so that every example
// hashes and verifies at the same cost. Two services at different costs over one
// user store is exactly the drift service/password exists to prevent.
package passwords

import (
	"fmt"
	"log/slog"

	"github.com/go-bumbu/userauth/service/password"
	"golang.org/x/crypto/bcrypt"
)

// Cost is bcrypt's minimum, which keeps the demo and its tests fast. A real
// deployment uses 12 or more: the cost is the only thing between a stolen hash
// and the password behind it.
const Cost = bcrypt.MinCost

// New builds the password service. rehash may be nil for read-only user stores
// (the static-user examples); pass the user store where accounts can be updated,
// and a login with a hash weaker than Cost upgrades it in place.
func New(log *slog.Logger, rehash password.HashUpgrader) *password.Service {
	svc, err := password.NewService(password.Opts{
		Cost:   Cost,
		Rehash: rehash,
		Logger: log,
	})
	if err != nil {
		panic(fmt.Errorf("demo: password service: %w", err))
	}
	return svc
}
