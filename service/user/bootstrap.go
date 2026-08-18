package user

import "errors"

// Bootstrap creates the given users only if there are no users at all. It is
// meant for initial admin provisioning — from environment variables, a config
// file, or a first-run setup endpoint — so calling it on every startup is safe: it
// becomes a no-op as soon as any user exists, including after the bootstrapped
// accounts themselves are deleted or replaced.
//
// Every draft is validated and given its identity before anything is written, so
// one bad draft seeds nothing. The store then performs the emptiness check and
// the inserts as one atomic step (Store.InsertIfEmpty), which is what stops two
// concurrent startups from both seeding an admin account. The ceremony is policy
// and lives here; the atomicity is a transaction and can only live in the store.
//
// Drafts carry an already-hashed password, like everywhere else in this package;
// Registrar.Bootstrap is the variant that accepts plaintext.
//
// It reports true if the users were created, false if the store already had users
// and nothing was done.
func (s *Service) Bootstrap(drafts ...Draft) (bool, error) {
	if len(drafts) == 0 {
		return false, errors.New("user: bootstrap needs at least one draft")
	}
	recs := make([]Record, 0, len(drafts))
	for _, d := range drafts {
		rec, err := s.record(d)
		if err != nil {
			return false, err
		}
		recs = append(recs, rec)
	}
	seeded, err := s.store.InsertIfEmpty(recs)
	if err != nil {
		return false, err
	}
	if seeded {
		s.logger.Info("user: bootstrapped an empty user store", "users", len(recs))
	}
	return seeded, nil
}
