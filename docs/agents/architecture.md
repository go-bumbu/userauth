# Architecture — layering, interfaces, design decisions

`userauth` (module `github.com/go-bumbu/userauth`) is a Go **library** for user
authentication: pluggable user stores, multiple auth strategies, multi-factor
login, and session management. It is consumed by applications like Persona.

This file distills the design decisions made across the documents in
[`../superpowers/`](../superpowers/) so they can be consulted without re-reading
them. The superpowers docs are historical records — where they contradict this
file or the code, the code wins (naming in particular has moved on; see below).

Related agent docs: [packages.md](packages.md) (one-line map of every
package), [loginflow.md](loginflow.md) (the login engine internals),
[register.md](register.md) (the registration engine and invites),
[features.md](features.md) (feature status), [errors.md](errors.md) (the
error-handling policy), [testing.md](testing.md), [releasing.md](releasing.md).

## Package model (restructured 2026-08-03)

The tree is organized by role; every package is one of five kinds:

```
userauth.go              vocabulary: domain types, capability interfaces, errors — no logic
auth/                    request boundary: per-request authentication (chain, basicauth,
                         cookieauth [+ LogoutHandler], headerauth)
flow/                    engines: multi-step flows that establish credentials
  login/                 login engine (handlers/, attemptstore/{memory,cookie,db})
  register/              registration engine (handlers/, pendingstore/{memory,cookie,db},
                         invite/{memory,db})
service/user/            identity lifecycle: login-ID format, UUID minting, defaultEnabled,
  store/{memory,db}/       Bootstrap, list caps, delete cascade, Registrar
  storetest/               db owns user_models + user_groups
service/password/        password policy and crypto: cost, Hash, ValidatePassword,
                         Verify, rehash-on-login. No store — a password is a field
                         of a user
flow/emailchange/        pending email change store (the engine is still missing)
  store/{memory,db}/
service/secondfactor/    composes login.SecondFactorProvider from per-factor availability;
  store/{memory,db}/       Flags store for factors that are a user preference
service/totp/            authenticator-app service
  store/{memory,db}/
service/recoverycodes/   one-time recovery code service
  store/{memory,db}/
service/pat/             personal access tokens
  store/{memory,db}/
service/session/         server-side session registry
  store/{memory,db}/       db owns user_sessions
service/verificationcode/  shared one-time-code service
  store/{memory,db}/       db is one instance per channel over one table
service/throttle/        brute-force backoff policy: Backoff + Store, consumed by the
  store/{memory,db}/       login engine (verifier throttle, guard, resend limit) and basicauth
service/cipher/          Secret interface + single-key AESGCM, shared by pat and totp
internal/hashutil/       crypto plumbing (bcrypt, SHA-256, AES-GCM) — not public API
demo/                    consumer of the library; never imported by it
  setup/                   the reference wiring: every GORM store plus the user,
                           password and session services, cascade + hooks connected
```

Placement rules (they generated this tree; new packages should follow them):

1. **Root = vocabulary only.** Types/interfaces/errors shared by ≥2 independent
   subtrees. No implementation.
2. **Adapters sit next to the interface they implement** — root interface →
   top-level dir (`userstore/`), engine interface → nested (`attemptstore/`),
   service interface → nested (`service/verificationcode/store/`).
3. **Nest under X only if X owns your interface**; category dirs (`flow/`,
   `service/`) contain only their kind and no `.go` files.
4. **One consumer → nest under it; multiple consumers → top level**
   (`invite` vs `verificationcode`).
5. **Engines remember between requests; authenticators decide fresh per
   request.** New multi-step thing → `flow/`; new credential check → `auth/`.

- **`userauth.go` is the domain core**: `User`, `Session`, `UserGetter`,
  `ErrUserNotFound`/`ErrUserDisabled`. No HTTP, no behaviour. The second-factor
  kind lives with its owner as `secondfactor.Kind` (moved 2026-08-22).
- **`flow/login` (package `login`) is the only login engine.** The old fixed
  login handlers and the `pendinglogin` package were removed in the
  `refactor-handler` branch; `LogoutHandler` now lives in `auth/cookieauth`.
  Anything login-shaped goes through `login.Flow` — see
  [loginflow.md](loginflow.md).
- **`flow/register` is the registration counterpart**: a pending registration
  accumulates verified checks (email verification, invite code) until all
  pass, then the account is created in exactly one place. Simpler than
  the login engine by design (flat check list, no Policy) and deliberately not
  enumeration-safe about taken usernames (409). `flow/register/invite` is the
  admin-facing invite-code service (issue/list/revoke/consume) that the
  engine consumes via a consumer-side interface — see
  [register.md](register.md).
- **`auth` authenticates requests, not logins.** `AuthHandler` is
  `Name() + HandleAuth(w, r) (allowAccess, stopEvaluation bool)`;
  `chain.Authenticator` evaluates a list in order, first success wins,
  `stopEvaluation` short-circuits (e.g. basicauth enforce mode).

## Design principles

- **Interface-driven, defined at the consumer**: every capability is a small
  interface declared where it is consumed, not where it is implemented
  (e.g. `flow/login` defines `UserLogin` and `AttemptStore`; `cookieauth.Manager`
  satisfies `UserLogin` implicitly).
- **Read/write split**: login consumes small read-only interfaces, each defined
  at its consumer — `userauth.UserGetter` (the one interface shared widely enough
  to stay in the root vocabulary), plus `flow/login.SecondFactorProvider` and
  `flow/login.RecoveryCodeVerifier`; the TOTP factor is `service/totp.Verifier`,
  implemented by `*totp.Service`. There are no root write interfaces: user
  configuration is the concrete `*user.Service` and `user.Registrar`. Credential
  *lifecycles* (TOTP enrolment, recovery codes,
  PATs, verification codes) are not store interfaces at all — they are services
  with their own persistence interfaces.
- **Transport-agnostic core**: the login engine works on user IDs,
  passwords and codes; HTTP lives in transports (`flow/login/handlers`).

## Personal access tokens: service = policy, store = persistence

`service/pat` owns token format, secret hashing, expiry, scopes, and the
once-only-plaintext rule. Persistence is delegated to a `TokenStore`; user
lookup (enabled check at verify time) to a `userauth.UserGetter`.

- **`pat.Service` owns all policy**: token generation (base36 token IDs, base62
  secrets), SHA-256 hashing, expiry, per-user limits, last-used throttling, and
  the optional recoverable-secret storage. The hash-only vs recoverable storage
  decision happens at mint time via the `Storage` enum (`HashOnly` vs
  `Recoverable`).
- **Hash-only tokens** store only the SHA-256 hash of the secret. The token can
  be verified only when presented whole (the "apiKey" flow via `Verify`) —
  wire format `<prefix>_<tokenID>_<secret>`.
- **Recoverable tokens** additionally store the secret encrypted via a
  consumer-provided `SecretCipher` implementation, enabling `VerifyMatch` for
  credentials derived from the secret (e.g. Subsonic's salted-token auth). The
  ciphertext is bound to its record via AEAD additional authenticated data
  (the token ID as context) so cross-record transplants fail. Key management
  is the consumer's concern — the library never manages keys. Recoverable
  tokens still work as apiKeys (dual-use: the hash remains populated).
- **`TokenStore` implementations are pure persistence**: `Insert`, `GetByTokenID`,
  `ListByUser`, `Delete`, `Touch` (last-used updates). The default is
  `service/pat/store/db`, in-memory is `service/pat/store/memory`.
- **`ParseToken`** splits the wire format into its three segments; **`finishVerify`**
  is the shared tail of `Verify` and `VerifyMatch` (expiry, owner lookup and
  enabled flag, throttled last-used touch).

## TOTP and recovery codes: service = policy, store = persistence

Restructured 2026-08 (`feat/totp-service`). Before it, TOTP was split across three
layers: enrolment lived in the demo, secret encryption in `userdb`, and code
validation in `flow/login`. Now:

- **`service/totp` owns everything about the authenticator factor**: secret
  generation, the `otpauth://` URI, the enrolment ceremony, code validation
  (30s period, 6 digits, `Opts.Skew` periods of drift, default 1), and
  encryption of the secret at rest via `Opts.Cipher`.
  - Enrolment is two-phase on purpose: `Enroll` stores the secret **disabled**,
    and only `Confirm` (a working code) enables it — a user who abandons setup is
    never locked into a secret they cannot produce codes for. `Pending` re-renders
    an unconfirmed enrolment so a reloaded setup page keeps the same QR.
  - `Disable` **deletes** the record rather than flagging it off: a disabled
    factor that keeps its secret is a credential nobody is watching.
  - `Verify` returns `(false, nil)` for wrong code / pending / not enrolled, and
    reserves errors for store and cipher failures, so a policy can call it
    blindly without turning a missing factor into a 500.
  - `QRPNG(uri, size)` renders the URI as a PNG; it validates the `otpauth`
    scheme itself because `otp.NewKeyFromURL` accepts almost anything.
- **`service/recoverycodes` owns the recovery factor**: generation, bcrypt
  hashing, how many a user gets (`Opts.Count`, default 6, max 20 — verification
  cost is linear in the count), and single-use consumption. `Issue` replaces the
  whole set, so it doubles as regenerate. It implements
  `login.RecoveryCodeVerifier`, so `login.RecoveryMethod` consumes it
  unchanged.
- **Both `Store` interfaces are pure persistence** and see only opaque strings:
  `totp.Store` is Get/Set/Delete over a `Record{Secret, KeyID, Enabled}`;
  `recoverycodes.Store` is Replace/Hashes/Delete/Count over bcrypt hashes (the
  service compares and then deletes the matching hash — the store never compares).
  In-memory implementations live under each `store/memory`, the GORM ones are
  `service/totp/store/db` and `service/recoverycodes/store/db`, and both are held to the
  same `storetest.Run` conformance suite.
- **Encryption moved from `userdb` into the service** (`Opts.Cipher`,
  `service/cipher`). Compatibility: the AEAD context is empty, matching the old
  `hashutil.Encrypt(secret, key, nil)` call, and `cipher.AESGCM.Decrypt` treats an
  empty stored key id as "my key" — so rows written before the `key_id` column
  existed still decrypt. Moving the key is a **config change, no data migration**;
  `userdb.Opts.TOTPEncryptionKey` is gone. Guarded by
  `TestTOTPSecretsEncryptedBeforeTheServiceOwnedTheCipher`.
- **Throttling stayed out of both services.** The shared `service/throttle`
  backoff is applied by `login.TOTPMethod` / `RecoveryMethod`, so all
  small-keyspace factors escalate together. `TOTPMethod` checks `Enabled` before
  entering the throttle, so a user without TOTP costs no backoff budget.
- **The write-side root interfaces are gone**: `TOTPConfigurator`,
  `RecoveryCodeConfigurator` and `RecoveryCodeCountGetter` were removed — enrolment
  and issuance are policy, so they live behind the services' own store
  interfaces. The read-only `TOTPData` value type and its `TOTPGetter` interface
  were removed with the out-of-band TOTP path; `RecoveryCodeVerifier` lives at
  `flow/login`.

## Verification codes: service = policy, store = persistence

Redesigned 2026-06-30 (`../superpowers/specs/2026-06-30-verification-code-hybrid-design.md`):

The whole subsystem lives in `service/verificationcode` (extracted from the
root package in the 2026-08-03 restructure): `Service`, `CodeStore`,
`CodeVerifier` and `Deliverer` are all defined there.

- **`verificationcode.Service` owns all policy**: numeric code
  generation, SHA-256 hashing, expiry, the wrong-guess attempt cap, and the
  defaults (length 6, 10 min, 5 attempts). Both hashing sites (issue and
  verify) live in this one type, so the issue/verify hash agreement cannot
  drift. Construct via `verificationcode.NewService` — zero-valued opts get
  the defaults. The attempt cap cannot be disabled, only sized: codes are
  short, so the cap is what makes them non-brute-forceable.
- **`CodeStore` implementations are pure persistence with zero crypto
  knowledge**: `StoreCode(userID, hash, expiresAt)` +
  `ConsumeCode(userID, hash, maxAttempts) (Outcome, error)` — consume is
  atomic (one-time use) and reports a three-state `Outcome`
  (`Consumed`/`Mismatch`/`NoCode`; the zero value is `NoCode` so an erroring
  store can never read as consumed). Stores count wrong guesses and delete
  the code at maxAttempts, but never decide the limit (the service does).
  `service/verificationcode/store/memory` is the in-repo implementation; one instance backs
  one channel (email or SMS).
- **`CodeVerifier`** (`Verify(userID, code)`) is the channel-neutral login-side
  interface; the service implements it, collapsing every failure to one
  `false` (enumeration safety). It replaced the identical
  `EmailCodeVerifier`/`SMSCodeVerifier` pair.
- **`Consume(userID, code)` is the self-service flavour** (added 2026-08-23,
  see [errors.md](errors.md)): nil = consumed, `ErrCodeMismatch` = wrong code
  retry, `ErrNoCode` = request a new one. For flows whose caller is already
  authenticated (email change, password reset); never on a login path.
- **Phase 2 landed 2026-08-18**: `service/verificationcode/store/db` is the GORM
  `CodeStore`, one instance per channel over the `user_verification_codes` table, with
  the `attempts` column the contract needs. `userdb`'s own
  `VerifyEmailCode`/`VerifySMSCode` are gone — they hashed inside the store and
  could not count attempts.
- **`Deliverer`** (`Deliver(ctx, to, code, expiresAt)`) is orthogonal:
  `service/verificationcode/deliver/smtp` (HTML template, `@/path` password-from-file) and
  `service/verificationcode/deliver/file` (one file per code, for dev). `expiresAt` is informational —
  expiry is enforced by the store.

## User stores

| Store | Package | Implements | Storage |
|---|---|---|---|
| DB users | `service/user` + `service/user/store/db` | `userauth.UserGetter` (service); `user.Registrar` for plaintext registration; `List`, `Bootstrap` | GORM; owns `user_models`, `user_groups` |
| In-memory users | `service/user/store/memory` | the same `user.Store` contract | map; lets a consumer test a lifecycle without SQLite |

Factor and token persistence is **not** in the user store: each service ships its own
GORM store, and each owns one table plus its migration
(`service/totp/store/db` → `user_totp`, `service/recoverycodes/store/db` →
`user_recovery_codes`, `service/pat/store/db` → `user_pats`,
`service/session/store/db` → `user_sessions`,
`service/verificationcode/store/db` → `user_verification_codes`,
`service/secondfactor/store/db` → `user_second_factor_flags`,
`flow/emailchange/store/db` → `user_pending_email_changes`). A setup that offers
no authenticator factor never creates `user_totp`.

`user.Service.Delete` cascades into whatever is registered in `Opts.OnDelete` (the
`user.Purger` contract), after the store's transaction has removed the user row and
its group memberships. The
purge is deliberately not atomic — the contract carries no `*gorm.DB` so that a
purger on any backend can join the cascade, and a failed purge leaks rows in
satellite tables keyed to the canonical user UUID, which is never reused. A known
exception: `flow/login/guard` keys the throttle store on the raw login
identifier, not the UUID, so `login_throttle` rows survive deletion and are
inherited by the next account with the same login ID — a new user starts
throttled with the old one's failure count (availability impact, not
confidentiality — the inherited state is a failure counter, not a credential).
Consumers wire the cascade themselves when constructing `user.Service`; the
reference wiring — every store plus the user and password services — is
`demo/setup.New`, and the README carries the recipe.

`AvailableSecondFactors` is no longer a user-store method: compose a
`secondfactor.Provider` from one `Availability` per factor, so a partial setup
reports exactly the factors it wired.

## Users: service = policy, store = persistence

Restructured 2026-08-18 (`../superpowers/specs/2026-08-18-service-user-design.md`),
the last package where policy still lived in a store. `userstore/userdb` is gone;
migration guide: [migration-service-user.md](migration-service-user.md).

- **`user.Service` owns the identity lifecycle**: the login-ID format (enforced on
  create *and* on rename), UUIDv7 minting (the caller never supplies an ID — every
  satellite table keys on it), `Opts.DefaultEnabled`, the list default/cap (50/200),
  the `Bootstrap` ceremony, and the delete cascade.
- **`user.Store` is pure persistence**: `Insert`, `InsertIfEmpty`, `Get`,
  `GetByLogin`, `Update(Patch)`, `Delete`, `List`, `Count`, `Groups`, `SetGroups`.
  It is the widest store interface in the library because a user record is the one
  entity with a lifecycle, a secondary key, a partial-update surface, pagination and
  a satellite table. Two implementations (`store/db`, `store/memory`), both held to
  `storetest.Run`.
  - **`Patch` has pointer fields** so two concurrent writes to different fields
    cannot clobber each other, which a read-modify-write of the whole record would.
    An all-nil patch is a no-op, not an error.
  - **`InsertIfEmpty` is the atomic primitive `Bootstrap` is built on.** The
    ceremony is policy and lives in the service; the atomicity is a transaction and
    can only live in the store — the same split as
    `verificationcode.CodeStore.ConsumeCode`. All-or-nothing: a half-seeded store
    never bootstraps again.
  - **`ErrLoginIDTaken`** is a distinct error because "username taken" is a
    conflict a transport renders. The GORM store pre-checks inside its write
    transaction and maps `gorm.ErrDuplicatedKey` for the race, so
    `Config{TranslateError: true}` is recommended but not required.
- **The service never hashes.** `CreateUser` takes an already-hashed password and
  rejects a plaintext one (`ErrPlaintextPassword`); `user.Registrar{Users,
  Password}` is the single adapter that turns a plaintext password into a hash.
- **Groups stayed data.** They are identity facts, never policy — what a membership
  permits is the consuming application's business — so the service only normalizes
  (dedupe, drop empties, sort) and passes them through. A listing deliberately
  leaves `Groups` empty: it maps to `userauth.User`, which has none.
- **Guard tests** parse each package's own imports: `service/user` must not import
  `service/password` (the `Hasher`/`HashUpgrader` seam), and neither may import a
  factor service. The store-split of 2026-08-18 left that boundary true but
  unguarded; this is the guard.

Earlier history: the DB store was refactored 2026-06-30
(`../superpowers/specs/2026-06-30-dbuser-refactor-design.md`) from
`dbusers`/`DbManager` into a per-concern split with paginated `List`, then narrowed
to three tables by the modular-store split, then to two here. The specs' naming
(`dbuser`, `userdb`) is stale; the structure they describe is not.

## Passwords: service = policy, store = a field

Added 2026-08-18. Before it, hashing happened at five call sites with two
different costs: `userdb` hashed at its configured `BcryptDifficulty`, while
`register.Flow` and the demo hashed through `hashutil.HashPassword` at
`bcrypt.DefaultCost` — so a store configured for cost 12 stored cost-10 hashes
for every self-registered account, permanently and silently.

- **`password.Service` owns everything about a password**: the algorithm, the
  cost (`Opts.Cost`, 0 → `bcrypt.DefaultCost`; out of `bcrypt.MinCost..MaxCost`
  is a construction error, never a silent clamp), the policy
  (`Opts.MinLength` counted in characters, plus `Opts.Validators` for breach
  lists and the like), verification, and the upgrade of hashes that are weaker
  than the configured cost.
- **It has no store.** A password is a field of a user, so persistence belongs
  to whoever owns the user record. The one write it performs is through
  `Opts.Rehash` (`HashUpgrader`), replacing a hash it has just verified. The
  interface is `UpgradePasswordHash` (satisfied by `user.Service.UpgradePasswordHash`)
  rather than `SetPasswordHash` because a deliberate password change now revokes
  sessions — rehashing an existing password at a stronger cost must not.
- **`Verify(user, plaintext)` takes the whole user**, not a bare hash, so the
  upgrade has an ID to write against; both callers already hold one. A mismatch
  is `(false, nil)`; a hash that is empty, truncated or in an unknown format is
  `ErrUnusableHash`, which is the distinction the 2026-04-03 review asked for.
  `flow/login.PasswordMethod` and `auth/basicauth` both map it back to a failed
  login **and log a warning** — the credential cannot be satisfied, but a broken
  account record should not be invisible.
- **Rehash-on-login is the cost migration.** bcrypt needs the plaintext, and a
  successful login is the only moment the library has one. It only ever raises
  the cost, and a failed write is logged rather than returned: refusing a user
  who typed the right password because a migration hiccupped would turn a nicety
  into an outage.
- **Two consumer-side interfaces, no import between the services**:
  `password.HashUpgrader` is satisfied by `user.Service.UpgradePasswordHash`, and
  the user side's `Hasher` is satisfied by `password.Service.Hash`. Wiring order
  is user store → user service → password service → registrar.
- **`Flow.Hasher` in `flow/register` is required**, and `basicauth.New(Cfg)`
  requires `Password`. Both are deliberate compile breaks: a nil verifier that
  fell back to a default cost is exactly the bug above.
- **The root helpers are gone** (removed 2026-08-22): `userauth.HashPassword`,
  `MustHashPassword`, `VerifyPassword` and `ErrUnknownAlgorithm` no longer exist.
  Nothing in the module used them, their own doc comments pointed at
  `service/password`, and a cost-blind helper in the root is exactly how cost-10
  hashes ended up in cost-12 deployments. Hash through `password.Service.Hash`;
  in-module tests use `internal/hashutil`. `password.ErrUnusableHash` is now a
  plain sentinel (it used to wrap `userauth.ErrUnknownAlgorithm`).

## Sessions: service = policy, store = persistence

Added 2026-08-18. `auth/cookieauth` now supports two flavours, and neither is
deprecated:

- **stateless** — `Cfg.Store` set: the entire session lives in the value
  `gorilla/sessions` persists (with `NewCookieStore`, entirely in the client's
  cookie). No server-side state, no per-request read, nothing to clean up. The
  pre-existing behaviour, unchanged.
- **registry** — `Cfg.Registry` set: the cookie carries only a session ID, and
  the registry is authoritative. Sessions can be enumerated, revoked individually,
  and revoked in bulk (e.g. after a password change).

`cookieauth.New` errors when both flavours are set, when neither is, or when the
registry is combined with any of `SessionDur`/`MaxSessionDur`/`MinWriteSpace`/
`AllowRenew` — those windows are `session.Opts` in the registry flavour.

- **`service/session` owns session policy**: idle timeout, absolute deadline,
  renew, last-seen throttling, and per-user caps. `NewService(store Store, opts
  Opts) (*Service, error)` constructs it; `Opts` fields: `IdleTimeout` (0 → 1h),
  `AbsoluteTimeout` (0 → 24h), `AllowRenew`, `TouchInterval` (0 → 2min; negative
  disables the last-seen write without disabling idle enforcement), `MaxPerUser`
  (0 → unlimited; evicts the oldest rather than refusing a login). Construction
  errors on a nil store, negative timeouts, negative `MaxPerUser`, and an idle
  timeout exceeding the absolute one.
- **The seam is declared in `cookieauth`**, at the consumer: `Registry` is a
  three-method interface (`Create`, `Access`, `Destroy`) declared in
  `auth/cookieauth`, satisfied structurally by `*session.Service` so neither
  package imports the other. `userauth.Session` lives in the root because both
  subtrees need it and neither may import the other — placement rule 1.
- **The session identifier is stored hashed** (SHA-256 of a 256-bit bearer
  credential). `Create` mints 43 base62 characters, returns it once for the
  cookie, and stores only the digest. So a database dump is inert even if the
  cookie keys leak with it, which is the realistic case since keys usually sit
  beside the database credentials. `Record.ID` / `userauth.Session.ID` is the
  digest — safe to render in a page, to log, and to put in a URL. This is
  `verificationcode.CodeStore.ConsumeCode`'s consume-by-hash pattern, deliberately
  *not* `pat`'s `<prefix>_<id>_<secret>` split: `pat` needs a public token ID
  because `VerifyMatch` must find a token without the secret in hand; a session is
  only ever presented whole.
- **`Access` validates and records the access in one call**, so the deadlines are
  read and written in one place and cannot drift, and there is one round trip per
  request. Unknown, expired and revoked sessions all return `(zero, false, nil)` —
  errors are reserved for store I/O — and a row found past either deadline is
  deleted on the way out. A `Touch` that fails with `ErrSessionNotFound` means the
  session was revoked mid-request and yields not-authenticated; any other `Touch`
  error is logged and the request still succeeds. That write-on-a-read-path is
  `pat.Verify`'s throttled last-used touch, same precedent.
- **The `Store` contract** is `Insert`, `Get`, `ListByUser` (oldest first, ties by
  ID), `Touch`, `Delete`, `DeleteByUser(userID, exceptID)` and
  `PurgeExpired(now)`. `Delete` of an absent row is **not** an error (logout races
  itself across tabs); `Touch` of an absent row **is** `ErrSessionNotFound`.
  `RevokeAllExcept` is a store method rather than a service loop because it is one
  `WHERE user_id = ? AND id <> ?` — a list-then-delete loop would let a session
  created mid-loop survive a "log out everywhere". `PurgeUser` is deliberately
  **not** on the store: it is `DeleteByUser(userID, "")` on the service, so each
  implementation has one deletion statement instead of two that can disagree.
- **Two implementations**, `store/memory` and `store/db` (GORM, owns the
  `user_sessions` table and its `AutoMigrate`, indexed on `user_id` and
  `absolute_expires_at`), both held to `service/session/storetest.Run`.
- **The library starts no janitor goroutine**; `PurgeExpired` is a method the
  consumer schedules.

Registry methods beyond the seam: `List(userID)`, `Revoke(userID, id)`,
`RevokeAll(userID) (int, error)`, `RevokeAllExcept(userID, id) (int, error)`,
`PurgeUser(userID) error`, `PurgeExpired() (int, error)`.

`user.Service` gained `OnCredentialChange []SessionRevoker` (`RevokeAll(userID
string) (int, error)`, declared at the consumer, matched structurally). It fires
on `SetPasswordHash` and on `SetEnabled(false)`; deliberately **not** on
`UpgradePasswordHash`, `SetEnabled(true)`, `SetLoginID` (whose doc comment
already promises sessions survive a rename, and they do) or `Delete` (covered by
the `OnDelete` cascade → `PurgeUser`). Every revoker runs even after one fails;
failures are joined, logged at warn, and returned wrapped in
`ErrSessionRevocationFailed`, whose doc states plainly that the credential change
**is committed** — the error never means "nothing happened". The current session
is revoked too, not spared: the hook has only a user ID, and rotating the session
on a credential change is the right behaviour anyway.

Other credential-adjacent paths that deliberately do **not** fire the hook:
- **`totp.Disable`** — a 2FA change is not a credential change; the password
  still works.
- **`recoverycodes.Issue` / `Clear`** — same reasoning.
- **`pat.Mint`** — PATs have their own revocation surface and do not affect
  sessions.
- **`flow/emailchange`, `user.SetPrimaryEmail`, `flow/register`** — an email
  change does not invalidate the session of the person making it (though a
  consumer's profile handler should require re-authentication before allowing
  the change — see [migration-verified-code-recipient.md](migration-verified-code-recipient.md)),
  and registration has no prior session to revoke.

The consumer wires it by registering the service in both `user.Opts.OnDelete`
and `user.Opts.OnCredentialChange` — forgetting either silently loses
invalidation, which is why `demo/setup.New` (the reference wiring) registers
both and a test pins it.

Deliberately deferred: session **metadata** (IP / user-agent / device, via a
consumer-supplied extractor) is v2 — `UserData.DeviceID` is still the unfilled
hook; library **HTTP handlers** are v3, and their placement is genuinely
unresolved; the **admin** cross-user surface is v3. A **per-request owner check**
is a documented **non-goal**: a session is not re-authenticated per request, and
`SetEnabled(false)` firing the hook is what closes that gap instead.

## Hashing strategy (`internal/hashutil`)

- **Passwords and recovery codes: bcrypt** — slow hash for low-entropy secrets
  (recovery codes moved off SHA-256 deliberately; see TODO.md review items).
  Password cost and policy are owned by `service/password`; `hashutil` is
  plumbing and picks no cost of its own beyond the default in the root helpers.
- **Verification codes: SHA-256** — short-lived (10 min default), needs
  deterministic lookup for the store's consume-by-hash.
- **TOTP secrets: optional AES-256-GCM at rest**, owned by `service/totp` via
  `Opts.Cipher` (`service/cipher.AESGCM` validates the 32-byte key). The store
  keeps ciphertext plus the key id and never decrypts.

## Session lifecycle (`auth/cookieauth.Manager`)

Three time windows, defaulted in `cookieauth.New(Cfg)` (stateless flavour) or
`session.NewService(store, Opts)` (registry flavour):

- **Rolling expiry** (`SessionDur` / `session.Opts.IdleTimeout`, default 1h) —
  idle timeout, renewed per request when `AllowRenew` is true.
- **Absolute deadline** (`MaxSessionDur` / `session.Opts.AbsoluteTimeout`,
  default 24h) — never renewed; forces re-login.
- **Write throttle** (`MinWriteSpace` / `session.Opts.TouchInterval`, default
  2min) — skips session-store writes that would land closer together than this.

`cookieauth.New` errors when both flavours are set or when the registry is
combined with the stateless-flavour window fields — setting them in both places
is silent config drift. On success the manager puts `UserData` into the request
context. Stateless stores: `NewFsStore` (filesystem) or `NewCookieStore`
(client-side), both gorilla/sessions. Registry stores: see **Sessions** above.

### Cookie attribute policy (`auth/cookieauth/cookieattrs.go`)

Changed 2026-08-23. One file owns the browser-visible attributes of every
session cookie the package issues — `Path: "/"`, `HttpOnly`, `Secure`,
`SameSite=Lax` — because the two flavours must be indistinguishable in a
browser, and that only holds if a single place defines what that means. It feeds
`NewCookieStore`, `NewFsStore` and the registry flavour's hand-built
session-identifier cookie alike.

- **`SameSite=Lax`, not `None`.** The old `None` was a security bug, not a
  preference: the library ships no CSRF protection, and its own logout and
  session-revocation endpoints are bodyless POSTs, so a cookie that travels on
  cross-site POSTs let any site log a visitor out everywhere. `Lax` still
  arrives on top-level cross-site navigation, so following a link into the app
  keeps the user logged in. The rest of the library (`attemptstore/cookie`,
  `pendingstore/cookie`) was already on `Lax`; `cookieauth` was the outlier.
- **`Cfg.SameSite` is the registry flavour's escape hatch**, zero value → `Lax`.
  It exists for parity of *configurability*: a stateless-flavour consumer can
  already reach these attributes through its `Store.Options`, whereas the
  registry flavour's cookie is built by the Manager and had no knob at all.
  Setting it in the stateless flavour is a construction error rather than a
  silently ignored value, matching how `HashKey`/`BlockKey` are handled.
- **`NewFsStore` no longer inherits gorilla's bare defaults**, which carried no
  `HttpOnly`, no `Secure` and no `SameSite` — weaker than either of the two
  sites the TODO named.
- **One builder, one literal.** `clearSID` routes through `sidCookie` with a
  past expiry instead of writing its own literal: a browser only replaces a
  cookie when the replacement agrees on name, path and domain, so deriving the
  deletion cookie from the builder is what keeps logout working. It also leaves
  exactly one `//nolint:gosec` (G124 cannot prove a non-constant `SameSite`).

## Dependencies

- `gorilla/mux`, `gorilla/sessions`, `gorilla/securecookie` — HTTP + sessions
- `pquerna/otp` — TOTP generation/validation
- `golang.org/x/crypto` — bcrypt
- `gorm.io/gorm` + `gorm.io/driver/sqlite` — every `store/db` package, `flow/login/attemptstore/db`
- `go-bumbu/http` — sibling module, **local `replace ../http` directive** in go.mod

## Known debt

The 2026-08-23 cookie-attribute change closed the `SameSite=None` item. The
2026-08-18 modular-store split closed the schema-coupling item,
`service/user` + `service/password` the same day closed the store-owns-policy,
password-policy and cost-migration items, and `service/session` closed session
listing and revocation. The error-vocabulary consolidation landed the same day (policy and
what changed in [errors.md](errors.md)). Still open: `AttemptStore` leaking
HTTP concerns, audit hooks, session metadata (IP / user-agent / device,
v2 in the session spec), session HTTP handlers (v3, placement unresolved),
session admin cross-user surface (v3), and the email-change *engine*
(`flow/emailchange` ships only its store).

TODO.md carries the full 2026-04-03 architecture review. Check it before adding
a capability — the gap may already be catalogued with a chosen direction.
