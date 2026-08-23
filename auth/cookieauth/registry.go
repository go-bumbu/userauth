package cookieauth

import "github.com/go-bumbu/userauth"

// Registry is a server-side session store that can be enumerated and revoked.
// It is the registry flavour of this authenticator: the cookie carries only a
// session identifier and the registry is authoritative for the deadlines, the
// last-seen time and whether the session is still live.
//
// *session.Service satisfies it. The interface is declared here, at the
// consumer, so this package does not import service/session and the service
// does not import this one — the same arrangement as password.HashUpgrader and
// user.Hasher.
//
// Listing and revoking are deliberately absent: they cannot be honoured by the
// stateless flavour, and a handler that needs them holds the service itself.
type Registry interface {
	// Create starts a session for the user and returns its identifier exactly
	// once — a bearer credential, for the cookie and nowhere else — with the
	// record it created, whose AbsoluteExpiresAt gives the cookie its
	// lifetime.
	Create(userID string, renew bool) (sessionID string, sess userauth.Session, err error)

	// Access validates the identifier and records the access in one call. A
	// session that is unknown, expired or revoked returns ok=false and no
	// error.
	Access(sessionID string) (userauth.Session, bool, error)

	// Destroy ends the session. An unknown identifier is not an error.
	Destroy(sessionID string) error
}
