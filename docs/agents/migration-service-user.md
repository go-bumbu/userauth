# Migrating to `service/user` and `service/password`

Breaking change, 2026-08-18. `userstore/userdb` is gone: the identity lifecycle
moved into `service/user`, password crypto and policy into `service/password`, the
pending email change into `flow/emailchange`, and `preset` moved to the top level.

> **Later superseded in part** by the [root-vocabulary refactor](migration-userauth-vocabulary.md):
> `UserUpdater` and `UserRegistrar` were removed (use the concrete `*user.Service`
> and `user.Registrar`), and `UsernameFormat` / `ValidateLoginID` moved to the
> `loginid` package — itself since [dissolved into `service/user`](migration-loginid-into-user.md)
> as `user.LoginIDFormat`. Any "unchanged" claims below about those symbols no longer hold.
>
> The `preset` package was itself **removed on 2026-08-23**
> ([migration-remove-preset.md](migration-remove-preset.md)): wherever this doc
> says `preset.Full`, wire the services directly — the reference wiring is
> `demo/setup`.

**No data migration.** `user_models`, `user_groups` and
`user_pending_email_changes` keep their names, columns and indexes; only the Go
package that owns each `AutoMigrate` changed. This is unlike the
[modular-store split](migration-modular-gorm-stores.md), where
`user_second_factor_flags` kept its name and changed shape — if you skipped that
migration, you still have that debt, and every email/SMS 2FA user is still
downgraded to password-only.

## Fastest path: keep the full feature set

```go
import "github.com/go-bumbu/userauth/preset"   // was userstore/userdb/preset

stores, err := preset.Full(db, preset.Opts{
    Cost:           12,   // bcrypt cost; was userdb.Opts.BcryptDifficulty
    MinLength:      8,    // new: password policy, 0 means "non-empty only"
    DefaultEnabled: true,
})
// stores.Users     — *user.Service: userauth.UserGetter + UserUpdater, List, Delete, Bootstrap
// stores.Passwords — *password.Service: Hash, ValidatePassword, Verify, rehash-on-login
// stores.Registrar — userauth.UserRegistrar: the only thing that hashes a plaintext password
// stores.TOTP / Recovery / PATs / EmailCodes / SMSCodes / Flags / EmailChanges — the stores
// stores.Provider  — userauth.SecondFactorProvider
```

Then rewrite the call sites:

| before | after |
|---|---|
| `userdb.New(db, userdb.Opts{…})` | `userdb.New(db)` (`service/user/store/db`) + `user.NewService(store, user.Opts{…})` |
| `*userdb.Store` as a `UserGetter`/`UserUpdater` | `*user.Service` |
| `users.Create(loginID, pw)` | `stores.Registrar.Create(loginID, pw)` |
| `users.CreateUser(userdb.User{Pw: plain})` | `stores.Registrar.CreateUser(user.Draft{Password: plain})` |
| `users.CreateUserWithHashedPassword(userdb.User{Pw: hash})` | `stores.Users.CreateUser(user.Draft{PasswordHash: hash})` |
| `users.Bootstrap(userdb.User{…})` | `stores.Registrar.Bootstrap(user.Draft{…})` (plaintext) or `stores.Users.Bootstrap(…)` (hash) |
| `userdb.Opts.BcryptDifficulty` | `password.Opts.Cost` / `preset.Opts.Cost` |
| `userdb.Opts.OnDelete []userdb.UserPurger` | `user.Opts.OnDelete []user.Purger` (same method, matched structurally — satellite stores need no change) |
| `userdb.ListOpts` / `ListResult` | `user.ListOpts` / `user.ListResult` — same fields |
| `users.StorePendingEmailChange(id, email, hash, exp)` | `emailchange.Store.Set(emailchange.Pending{…})` |
| `users.GetPendingEmailChange(id)` | `emailchange.Store.Get(id)` — `ErrNoPendingChange` instead of a string error |
| `users.ConsumePendingEmailChange(id, hash)` | `emailchange.Store.Consume(id, hash)` — `ErrInvalidCode` / `ErrNoPendingChange` |
| `userauth.HashPassword` for a stored account | `stores.Passwords.Hash` — the root helper was removed 2026-08-22 |
| `userauth.VerifyPassword` | `stores.Passwords.Verify(user, plaintext)` — the root helper was removed 2026-08-22 |
| `userstore/userdb/preset` | `preset` (top level) |

`userauth.User`, `UserGetter`, `UserUpdater`, `UserRegistrar`, `UsernameFormat`,
`ValidateLoginID`, `ErrUserNotFound` and `ErrUserDisabled` are **unchanged**: they
are vocabulary, `*user.Service` and `user.Registrar` implement them, and every
consumer that types against the interfaces compiles as before. The break is at
wiring.

## Partial setup

Build only what you need; a store you never construct creates no table. Password
login and nothing else — two tables:

```go
store, err := userdb.New(db)                       // service/user/store/db, aliased userdb
users, err := user.NewService(store, user.Opts{
    UsernameFormat: userauth.UsernameFormatEmail,
    DefaultEnabled: true,
    OnDelete:       []user.Purger{ /* satellite stores you wired */ },
})
passwords, err := password.NewService(password.Opts{
    Cost:      12,
    MinLength: 8,
    Rehash:    users,     // upgrade weak hashes on successful login
})
registrar := user.Registrar{Users: users, Password: passwords}
```

**The wiring order matters and the seam is deliberate.** `service/user` and
`service/password` do not import each other: the identity service declares
`Hasher` (satisfied by `password.Service.Hash`) and the password service declares
`HashUpgrader` (satisfied by `user.Service.UpgradePasswordHash`). So: user store
→ user service → password service (`Rehash: users`) → registrar.

For an in-memory setup — tests, or a single-process tool — swap the store:

```go
users, err := user.NewService(usermemory.New(), user.Opts{DefaultEnabled: true})
```

Both stores are held to `service/user/storetest.Run`, so they behave the same.

## Behaviour changes that are not just wiring

- **Self-registered accounts now get the configured cost.** `flow/register` hashed
  through `hashutil.HashPassword` at bcrypt's default (10) while your store may
  have been configured for 12. Existing hashes are unaffected; wire
  `password.Opts.Rehash` and they are upgraded as those users log in.
- **`register.Flow.Hasher` is required** and `basicauth` now takes
  `New(Cfg{Users, Password, …})` instead of positional constructors. Both are
  compile breaks on purpose: a nil verifier that silently fell back to a default
  cost is the bug above.
- **A corrupt stored hash is now logged.** `flow/login.PasswordMethod` and
  `auth/basicauth` still report it as a failed login — the credential cannot be
  satisfied — but `password.ErrUnusableHash` exists so a caller can tell it from a
  wrong password, and both log a warning instead of staying silent.
- **`user.Draft.Enabled` is a `*bool`.** A zero-valued `userdb.User` forced
  `Enabled: false`; an omitted `Draft.Enabled` now follows `Opts.DefaultEnabled`,
  and only an explicit `ptr(false)` disables.
- **Creating a user with a taken login ID returns `user.ErrLoginIDTaken`**, not a
  driver error. Open GORM with `Config{TranslateError: true}` so a concurrent
  duplicate is recognised too; the store pre-checks inside its transaction, so the
  ordinary path reports it either way.
- **`SetGroups` for an unknown user returns `userauth.ErrUserNotFound`.** It used
  to write membership rows for an ID nobody held, which no cascade could reach.
- **Pending email changes report sentinel errors** (`ErrNoPendingChange`,
  `ErrInvalidCode`) instead of `fmt.Errorf` strings. An expired change reads as
  "none", from both `Get` and `Consume`.
- **`user.Service.List` clamps** to `Opts.ListLimit` (default 50) and
  `Opts.ListMax` (default 200), as `userdb.List` did — the numbers moved, the
  behaviour did not.

## The delete cascade

`user.Service.Delete` removes the user record first and then calls every
registered `Purger`. It is deliberately not atomic: the contract carries no
`*gorm.DB` so a satellite on any backend can join the cascade. Every purger runs
even after one fails, and the failures are joined into the returned error.

A failed purge leaks rows, never access — **for satellites keyed on the canonical
user ID, which is never reused**. Only the login ID recycles, and one thing keys on
it: `flow/login/guard` keys the throttle store on the raw login identifier, so
`login_throttle` rows survive deletion and are inherited by the next account with
the same login ID. A new user starts with the old one's failure count — an
availability effect, not a credential.

On a purge failure, calling `Delete` again does not retry the purgers: the user is
already gone, so it returns `userauth.ErrUserNotFound` first. Purge the affected
satellite stores directly through their own `PurgeUser`.

**Register `EmailChanges` in the cascade.** The user store no longer deletes
pending email changes — that table has a new owner — so a setup that forgets it
strands one row per deleted user. `preset.Full` registers it for you.

## What is still missing

`flow/emailchange` ships the store contract, two implementations and a conformance
suite, but **no engine**: the request → verify → apply flow composing
`service/verificationcode` is still an open TODO item. Until it lands, a consumer
doing an email change still hashes the code itself, exactly as before — the
methods moved, the missing piece did not appear.
