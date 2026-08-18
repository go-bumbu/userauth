# Migrating to `service/session`

Breaking changes, 2026-08-18. `auth/cookieauth` now supports two session
flavours (stateless and registry), `password.HashSetter` is gone, and
`user.Service` gained a session revocation hook.

**No data migration.** `user_sessions` is a new table; `AutoMigrate` creates it
and there is no data to migrate because no previous version stored sessions
server-side. This is unlike the
[modular-store split](migration-modular-gorm-stores.md), where
`user_second_factor_flags` kept its name but changed shape — this is a genuinely
new table, not a renamed or restructured one.

## Breaking change 1: `password.HashSetter` → `password.HashUpgrader`

```go
// Before
type HashSetter interface {
    SetPasswordHash(userID, hash string) error
}

// After
type HashUpgrader interface {
    UpgradePasswordHash(userID, hash string) error
}
```

**Why the rename?** `SetPasswordHash` now revokes sessions (it is a credential
change). A cost upgrade must not: rehashing an existing password at a stronger
cost would sign the entire user base out as they log in, one at a time.
Separating the two intents into two method names is what makes the wiring safe.

**If you wire `password.Opts.Rehash` to `*user.Service`**, no code change — the
service implements both methods, and the type change compiles.

**If you wire it to your own type**, rename that type's `SetPasswordHash` to
`UpgradePasswordHash`:

```go
// Before
func (s *MyStore) SetPasswordHash(userID, hash string) error { /* … */ }
passwords, _ := password.NewService(password.Opts{Rehash: myStore})

// After
func (s *MyStore) UpgradePasswordHash(userID, hash string) error { /* … */ }
passwords, _ := password.NewService(password.Opts{Rehash: myStore})
```

The method body is identical; only the name and the intent are different.

## Breaking change 2: `cookieauth.New` rejects invalid configurations

This change validates new fields added by this branch. **No existing wiring is
affected** — `HashKey`, `BlockKey` and `Registry` are all new fields; at the
branch point `Cfg` had only `Store`, `SessionDur`, `AllowRenew`, `MaxSessionDur`,
`MinWriteSpace`, `CookieName`, `Logger`.

**`Cfg` with a `Registry` and any window field** — the windows belong to
`session.Opts` in the registry flavour, not to `cookieauth.Cfg`. Setting them in
both places is a construction error:

```go
// This would set windows in two places — rejected
mgr, _ := cookieauth.New(cookieauth.Cfg{
    Registry:      sessionSvc,
    SessionDur:    2 * time.Hour,   // belongs to session.Opts
    MaxSessionDur: 48 * time.Hour,  // belongs to session.Opts
})

// Correct — the windows belong to the service
sessionSvc, _ := session.NewService(store, session.Opts{
    IdleTimeout:     2 * time.Hour,
    AbsoluteTimeout: 48 * time.Hour,
    AllowRenew:      true,
})
mgr, _ := cookieauth.New(cookieauth.Cfg{
    Registry: sessionSvc,
})
```

**`Cfg` with a `Store` and keys** — the stateless flavour's keys belong to its
`Store` (`sessions.NewCookieStore(hashKey, blockKey)`); `HashKey` and `BlockKey`
are registry-flavour fields and are rejected when combined with `Store`:

```go
// This would pass keys to both Store and Cfg — rejected
store := sessions.NewCookieStore(hashKey, blockKey)
mgr, _ := cookieauth.New(cookieauth.Cfg{
    Store:    store,
    HashKey:  hashKey,   // belongs to NewCookieStore
    BlockKey: blockKey,  // belongs to NewCookieStore
})

// Correct — keys go to NewCookieStore only
store := sessions.NewCookieStore(hashKey, blockKey)
mgr, _ := cookieauth.New(cookieauth.Cfg{
    Store: store,
})
```

## Opting into the registry: wiring change and forced re-login

**The two flavours are incompatible cookie formats.** Switching invalidates every
session in flight, and every user logs in again. That is unavoidable and
harmless, but it must be communicated: a surprise mass logout on a deploy is a
support call.

### Before: stateless (unchanged)

```go
store := sessions.NewCookieStore(hashKey, blockKey)
mgr, _ := cookieauth.New(cookieauth.Cfg{
    Store:         store,
    SessionDur:    1 * time.Hour,
    MaxSessionDur: 24 * time.Hour,
    AllowRenew:    true,
})
```

### After: registry

```go
import (
    "github.com/go-bumbu/userauth/service/session"
    sessiondb "github.com/go-bumbu/userauth/service/session/store/db"
)

sessionStore, _ := sessiondb.New(db)
sessionSvc, _ := session.NewService(sessionStore, session.Opts{
    IdleTimeout:     1 * time.Hour,
    AbsoluteTimeout: 24 * time.Hour,
    AllowRenew:      true,
})

mgr, _ := cookieauth.New(cookieauth.Cfg{
    Registry: sessionSvc,
    HashKey:  hashKey,   // required in the registry flavour
    BlockKey: blockKey,  // optional (session IDs are opaque)
})
```

**Note:** `securecookie.New` defaults its `maxAge` to 30 days, so an
`AbsoluteTimeout` longer than that means cookies silently stop decoding at day
30. This is a `gorilla/securecookie` ceiling, not a library one; pass an explicit
`maxAge` to `securecookie.New` when constructing the keys if sessions must live
longer. See `auth/cookieauth/sidcookie.go:9`.

**Register the service in the delete cascade and credential-change hook**:

```go
users, _ := user.NewService(userStore, user.Opts{
    OnDelete:           []user.Purger{sessionSvc, /* other stores */},
    OnCredentialChange: []user.SessionRevoker{sessionSvc},
})
```

Or use `preset.Full`, which wires it for you:

```go
stores, _ := preset.Full(db, preset.Opts{
    Cost:      12,
    MinLength: 8,
    Session: session.Opts{
        IdleTimeout:     1 * time.Hour,
        AbsoluteTimeout: 24 * time.Hour,
        AllowRenew:      true,
    },
})
// stores.Sessions is the *session.Service, already in the cascade and hook
```

## New table: `user_sessions`

`AutoMigrate` creates it. **No data to migrate** because no previous version
stored sessions server-side. This claim is scoped to `user_sessions`: if you
skipped the modular-store split's `user_second_factor_flags` migration, you
still have that debt, and every email/SMS 2FA user is still downgraded to
password-only.

## `UserData` gained `SessionID`

Additive. Empty in the stateless flavour, populated with the record's SHA-256
digest in the registry flavour. A sessions page compares it against `List` to
mark "this device", and `RevokeAllExcept` takes it to implement "log out my
other devices".

```go
userData, err := cookieauth.CtxGetUserData(r)
// userData.SessionID is "" (stateless) or a hex digest (registry)
```

No migration: existing code that ignores it continues to work.

## Behaviour changes that are not just wiring

- **`SetPasswordHash` now revokes every session of that user.** The service calls
  every registered `SessionRevoker`, joins any failures, and returns
  `ErrSessionRevocationFailed` — but the password change is committed. An empty
  `OnCredentialChange` slice means the password changes and nothing else happens;
  the session survives.
- **`SetEnabled(false)` also revokes sessions.** A disabled account's sessions
  end immediately, rather than working until their own deadline. The stateless
  flavour has no such thing, so this is registry-specific.
- **`UpgradePasswordHash` does not revoke sessions.** Same credential, stronger
  hash. This is why it is a separate method.
- **The current session is revoked too, not spared.** On a credential change, the
  caller's own session is invalidated. A password-change handler must call
  `LoginUser` again after `SetPasswordHash` to issue a fresh session — see
  `demo/examples/profile/profile.go:241`. This is session rotation on a
  credential change, which is the right behaviour.
- **`Manager.Get` now returns an error in the registry flavour.** It is exported
  and documented; a consumer calling it gets a runtime error with no compile-time
  signal, because the stateless flavour still works. The registry seam is
  `Create` / `Access` / `Destroy`; `Get` is the stateless-flavour method that
  returns a `*sessions.Session`.
- **`GetSessData` acquires a side effect in the registry flavour:** it routes
  through `Access`, which renews the idle deadline and writes last-seen. In the
  stateless flavour it is a pure read. So a health-check or admin handler that
  peeks at session data keeps that session alive indefinitely. This is noted in
  the method's doc comment.

## Registry methods for self-service session management

Beyond the three-method seam `cookieauth` consumes, `*session.Service` has:

```go
List(userID string) ([]userauth.Session, error)
Revoke(userID, id string) error  // ownership-checked: only your own
RevokeAll(userID string) (int, error)
RevokeAllExcept(userID, id string) (int, error)
PurgeUser(userID string) error   // user.Purger, called by the cascade
PurgeExpired() (int, error)      // caller schedules (no janitor goroutine)
```

`demo/examples/profile/sessions.go` is the worked example: list, mark the
current one, revoke one, and "log out everywhere else".

## What is still missing

Session **metadata** (IP, user-agent, device name) is deferred to v2 in the
design doc — `UserData.DeviceID` is still the unfilled hook. Session **HTTP
handlers** (list/revoke endpoints) are v3, and their placement is genuinely
unresolved. See `docs/superpowers/specs/2026-08-18-service-session-design.md`.
