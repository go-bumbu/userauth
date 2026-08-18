# Architecture — layering, interfaces, design decisions

`userauth` (module `github.com/go-bumbu/userauth`) is a Go **library** for user
authentication: pluggable user stores, multiple auth strategies, multi-factor
login, and session management. It is consumed by applications like Persona.

This file distills the design decisions made across the documents in
[`../superpowers/`](../superpowers/) so they can be consulted without re-reading
them. The superpowers docs are historical records — where they contradict this
file or the code, the code wins (naming in particular has moved on; see below).

Related agent docs: [loginflow.md](loginflow.md) (the login engine internals),
[register.md](register.md) (the registration engine and invites),
[features.md](features.md) (feature status), [testing.md](testing.md),
[releasing.md](releasing.md).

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
userstore/staticusers/   read-only user store from YAML/JSON; no lifecycle, no service
service/user/            identity lifecycle: login-ID format, UUID minting, defaultEnabled,
  store/{memory,db}/       Bootstrap, list caps, delete cascade, Registrar
  storetest/               db owns user_models + user_groups
service/password/        password policy and crypto: cost, Hash, ValidatePassword,
                         Verify, rehash-on-login. No store — a password is a field
                         of a user
flow/emailchange/        pending email change store (the engine is still missing)
  store/{memory,db}/
preset/                  one-call bundle of every GORM store plus the user and
                         password services, with the delete cascade wired
service/secondfactor/    composes SecondFactorProvider from per-factor availability;
  store/{memory,db}/       Flags store for factors that are a user preference
service/totp/            authenticator-app service
  store/{memory,db}/
service/recoverycodes/   one-time recovery code service
  store/{memory,db}/
service/pat/             personal access tokens
  store/{memory,db}/
service/verificationcode/  shared one-time-code service
  store/{memory,db}/       db is one instance per channel over one table
service/throttle/        brute-force backoff policy: Backoff + Store, consumed by the
  store/{memory,db}/       login engine (verifier throttle, guard, resend limit) and basicauth
service/cipher/          Secret interface + single-key AESGCM, shared by pat and totp
internal/hashutil/       crypto plumbing (bcrypt, SHA-256, AES-GCM) — not public API
demo/                    consumer of the library; never imported by it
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

- **`userauth.go` is the domain core**: `User`, `TOTPData`, `SecondFactor`, all
  capability interfaces, `ErrUserNotFound`/`ErrUserDisabled`. No HTTP.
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
- **Read/write split**: login uses read-only interfaces (`UserGetter`,
  `TOTPGetter`, `RecoveryCodeVerifier`, `CodeVerifier`, `SecondFactorProvider`);
  user configuration uses separate write interfaces (`UserRegistrar`,
  `UserUpdater`) so read-only stores can still participate in login. Credential
  *lifecycles* (TOTP enrolment, recovery codes, PATs, verification codes) are
  not store interfaces at all — they are services with their own persistence
  interfaces.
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
  - `FromGetter(userauth.TOTPGetter, skew)` adapts read-only stores
    (`staticusers`) that hold a secret and have no enrolment lifecycle.
- **`service/recoverycodes` owns the recovery factor**: generation, bcrypt
  hashing, how many a user gets (`Opts.Count`, default 6, max 20 — verification
  cost is linear in the count), and single-use consumption. `Issue` replaces the
  whole set, so it doubles as regenerate. It implements
  `userauth.RecoveryCodeVerifier`, so `login.RecoveryMethod` consumes it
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
  interfaces. `TOTPData` / `TOTPGetter` remain for read-only stores, and
  `RecoveryCodeVerifier` remains as the login-side interface.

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
  `ConsumeCode(userID, hash, maxAttempts)` — consume is atomic (one-time
  use); stores count wrong guesses and delete the code at maxAttempts, but
  never decide the limit (the service does).
  `service/verificationcode/store/memory` is the in-repo implementation; one instance backs
  one channel (email or SMS).
- **`CodeVerifier`** (`Verify(userID, code)`) is the channel-neutral login-side
  interface; the service implements it. It replaced the identical
  `EmailCodeVerifier`/`SMSCodeVerifier` pair.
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
| Static users | `userstore/staticusers` | `UserGetter`, `TOTPGetter` (wrap in `totp.FromGetter`), `RecoveryCodeVerifier`, `SecondFactorProvider` | In-memory from YAML/JSON, read-only |
| DB users | `service/user` + `service/user/store/db` | `UserGetter`, `UserUpdater` (service), `UserRegistrar` (`user.Registrar`), `List`, `Bootstrap` | GORM; owns `user_models`, `user_groups` |
| In-memory users | `service/user/store/memory` | the same `user.Store` contract | map; lets a consumer test a lifecycle without SQLite |

Factor and token persistence is **not** in the user store: each service ships its own
GORM store, and each owns one table plus its migration
(`service/totp/store/db` → `user_totp`, `service/recoverycodes/store/db` →
`user_recovery_codes`, `service/pat/store/db` → `user_pats`,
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
`preset.Full` wires all of it in one call — every store plus the user and password
services — for consumers who want the full feature set.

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
  Password}` is the single adapter that turns a plaintext password into a hash, and
  it is what implements `userauth.UserRegistrar`.
- **Groups stayed data.** They are identity facts, never policy — what a membership
  permits is the consuming application's business — so the service only normalizes
  (dedupe, drop empties, sort) and passes them through. A listing deliberately
  leaves `Groups` empty: it maps to `userauth.User`, which has none.
- **`userstore/staticusers` still implements the root interfaces directly**, with no
  service in front: read-only, no lifecycle. Same asymmetry as `TOTPGetter` +
  `totp.FromGetter`, and deliberate.
- **Guard tests** parse each package's own imports: `service/user` must not import
  `service/password` (the `Hasher`/`HashSetter` seam), and neither may import a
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
  `Opts.Rehash` (`HashSetter`), replacing a hash it has just verified.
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
  `password.HashSetter` is satisfied by the user store's `SetPasswordHash`, and
  the user side's `Hasher` is satisfied by `password.Service.Hash`. Wiring order
  is user store → password service → registrar.
- **`Flow.Hasher` in `flow/register` is required**, and `basicauth.New(Cfg)`
  requires `Password`. Both are deliberate compile breaks: a nil verifier that
  fell back to a default cost is exactly the bug above.
- **The root helpers stay** (`userauth.HashPassword`, `MustHashPassword`,
  `VerifyPassword`) for hashes with no service behind them — seeding a
  `staticusers` file or a fixture — and their doc comments now say so.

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

Three time windows, all defaulted in `cookieauth.New(Cfg)`:

- **Rolling expiry** (`SessionDur`, default 1h) — idle timeout, renewed per
  request when `AllowRenew` is true.
- **Absolute deadline** (`MaxSessionDur`, default 24h) — never renewed; forces
  re-login.
- **Write throttle** (`MinWriteSpace`, default 2min) — skips session-store
  writes that would land closer together than this.

On success the manager puts `UserData` into the request context. Cookie stores:
`NewFsStore` (filesystem) or `NewCookieStore` (client-side), both
gorilla/sessions.

## Dependencies

- `gorilla/mux`, `gorilla/sessions`, `gorilla/securecookie` — HTTP + sessions
- `pquerna/otp` — TOTP generation/validation
- `golang.org/x/crypto` — bcrypt
- `gorm.io/gorm` + `gorm.io/driver/sqlite` — every `store/db` package, `flow/login/attemptstore/db`
- `go-bumbu/http` — sibling module, **local `replace ../http` directive** in go.mod

## Known debt

The 2026-08-18 modular-store split closed the schema-coupling item, and
`service/user` + `service/password` the same day closed the store-owns-policy,
password-policy and cost-migration items. Still open: `AttemptStore` leaking HTTP
concerns, coarse error types elsewhere, audit hooks, session listing/revocation,
and the email-change *engine* (`flow/emailchange` ships only its store).

TODO.md carries the full 2026-04-03 architecture review. Check it before adding
a capability — the gap may already be catalogued with a chosen direction.
