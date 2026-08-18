## Braindump of todos


### session handler
* session http to implement login/logout handlers
* session admin should allow extra features

### Authentication
* allow multiple user stores? use-case in db users + predefined static ones

### register
* [x] invite code — `register/invite/` package + `register.InviteCheck`
* [x] email verification — `register.EmailCheck` on top of VerificationCodeService

## session store
* [x] Closed 2026-08-18: `service/session` ships the registry store contract
  (`session.Store`) with two implementations (`store/memory`, `store/db` over
  `user_sessions`), so sessions can be listed and revoked. `auth/cookieauth` now
  supports both a stateless flavour (unchanged) and a registry flavour
  (`Cfg.Registry`). See `docs/agents/migration-service-session.md`.

### Other
allow API middle ware
* add a function that checks the request context and returns information about the user
  * should also allow to run without any authentication, e.g. fe26
* rename package to userauth
* JWT middleware?

### food for thought

instead of having severeal user implementaitons, use one with several storage and retrieval interfaces

---

## Coverage gate exclusions

- **preset** (excluded 2026-08-18; the package moved from
  `userstore/userdb/preset` to top-level `preset/` the same day, when it grew the
  user and password services): Sits below the
  80% gate and structurally cannot reach it. `Full` is a run of sequential
  constructor calls each with its own error return, and over one shared
  `*gorm.DB` only the first is reachable. The alternative — collapsing those
  returns into one site via a table of constructor closures — was
  rejected because it lets a coverage metric dictate the shape of production
  code. **Trigger for revisiting:** if `preset` ever grows real logic beyond
  construction and error wrapping, it goes back under the gate.

---

## Release tracking

- 2026-08-18: `userdb` split into modular GORM stores (breaking). See
  `docs/agents/migration-modular-gorm-stores.md`.
- 2026-08-18: `service/password` + `service/user` landed and `userstore/userdb` was
  removed (breaking). `preset` moved to the top level, `flow/emailchange` took over
  the pending-email-change table, `basicauth` gained `New(Cfg)`, and
  `register.Flow.Hasher` became required. See
  `docs/agents/migration-service-user.md`. No data migration.
- 2026-08-18: `service/session` landed (new table, breaking changes).
  `password.HashSetter` became `password.HashUpgrader` (breaking: consumers wiring
  `password.Opts.Rehash` to their own type rename that type's `SetPasswordHash` to
  `UpgradePasswordHash`; anyone wiring it to `*user.Service` compiles unchanged).
  `cookieauth.Cfg` gained new fields `Registry`, `HashKey`, `BlockKey` and now
  validates that `Registry` is not combined with `Store`-plus-keys or with
  window fields (no existing wiring is affected — the new fields did not exist
  at the branch point). The new `user_sessions` table is created by `AutoMigrate`;
  no data to migrate because no previous version stored sessions server-side.
  Switching from stateless to registry flavour invalidates all sessions in flight
  (forced re-login). See `docs/agents/migration-service-session.md`.
- Next release must be a minor bump (pre-1.0) with **all three** migration notes
  in the release body.

---

## Architecture Review (2026-04-03)

Items identified during a full architecture review of the library.

### Construction & Validation

- [ ] **Inconsistent constructor patterns** (partially addressed)
  `basicauth` moved to `New(Cfg) (*AuthHandler, error)` on 2026-08-18, when it had to take a password verifier —
  its two positional constructors are gone. Services all use `NewService(store, Opts)`. What is left:
  `login.Flow` and `register.Flow` are bare structs validated lazily by `check()`, so a misconfiguration
  surfaces at the first request rather than at construction.

### Security

- [x] **Recovery codes use SHA-256, should use bcrypt/argon2**
  Recovery codes are short, low-entropy strings. SHA-256 is fast enough to brute-force all possible codes from a
  stolen DB. Use a slow hash like bcrypt.
- [x] **TOTP secret stored in plaintext**
  `TOTPData.Secret` is stored unencrypted in the DB. A compromised DB exposes every user's TOTP secret. Encrypt
  at rest with a server-side key.
- [x] **No rate limiting or brute-force protection hooks**
  Addressed 2026-08 (`feat/brute-force-protection`): per-code attempt caps in `verificationcode.Service`,
  verifier backoff for TOTP/recovery (`service/throttle.Backoff`), per-loginID `login.Guard` in `Flow.Submit`,
  issuance rate limiting (`Flow.Resend`), and a throttled `basicauth`. Per-IP/volumetric limiting stays the
  caller's/proxy's job. Still open: audit/event hooks so consumers can feed fail2ban/alerting.
- [ ] **No CSRF protection**
  Left entirely to the consumer with no guidance or helpers.
- [ ] **Session cookies use SameSite=None**
  Both the registry flavour's session-identifier cookie (`auth/cookieauth/sidcookie.go:28`) and `NewCookieStore`
  (`auth/cookieauth/cookiestore.go:42`) set `SameSite=None`, the weakest setting: the cookie is sent with cross-site requests.
  **This branch raised the stakes:** the library now ships endpoints where a session cookie authorizes session
  revocation (`demo/examples/profile/profile.go` routes a bodyless POST to `sessionsRevokeOthers`), and the library
  ships no CSRF protection (see *No CSRF protection* above). With `SameSite=None`, any site can cause a victim's
  browser to log them out of every device — a new capability, not a pre-existing one. This exposure applies to both
  flavours. The intent is to move both to `Lax` in the next minor. The `//nolint:gosec` suppressions stay as-is
  until that decision is made — the choice not to change cookie behaviour inside this branch stands.

### Error Handling

- [x] **Password verification errors are swallowed**
  Addressed 2026-08-18 (`service/password`): `Verify` returns `ErrUnusableHash` for an empty, truncated or
  unknown-format hash, so a caller can tell it from a wrong password. Both in-library callers still treat it as
  a failed login — the credential cannot be satisfied — but now log a warning instead of staying silent.
- [ ] **Error types are too coarse**
  Only `ErrUserNotFound` and `ErrUserDisabled` exist. Missing: `ErrInvalidCredentials`, `ErrTOTPRequired`,
  `ErrCodeExpired` vs `ErrCodeInvalid`, `ErrAccountLocked`.

### Session Management

- [x] **No session listing or revocation API**
  Closed 2026-08-18 by `service/session`: `List(userID)`, `Revoke(userID, id)`,
  `RevokeAll(userID)`, `RevokeAllExcept(userID, id)`, `PurgeUser(userID)`,
  `PurgeExpired()`. `user.Service.OnCredentialChange` fires on `SetPasswordHash`
  and `SetEnabled(false)`, so a password change or account suspension revokes every
  session. See `docs/agents/migration-service-session.md`.
- [ ] **No session metadata**
  No tracking of device, IP, user-agent, or last-active time per session. Deferred
  to v2 (metadata phase) in
  `docs/superpowers/specs/2026-08-18-service-session-design.md#phasing`.
  `UserData.DeviceID` is still the unfilled hook.

### User Lifecycle

- [x] **No `UserUpdater` / `UserDeleter` interfaces**
  Addressed 2026-08-18: `service/user` is the standard lifecycle — update (`UserUpdater` plus `SetLoginID`,
  `SetName`, `SetPasswordHash`, `SetGroups`), delete with a cascade, list, bootstrap — over a `user.Store`
  contract with two implementations. Changing a password is `service/password` (hash) plus
  `Service.SetPasswordHash` (store). Still root-level vocabulary only for reads and the small write set:
  there is deliberately no root `UserDeleter`, because deletion needs the cascade the service owns.
- [x] **No password policy enforcement**
  Addressed 2026-08-18: `service/password` owns `ValidatePassword` (`Opts.MinLength` in characters, plus
  `Opts.Validators` for breach lists, character classes, dictionaries) and returns a `*PolicyError` whose message
  is written for the end user. `register.Flow.Password` takes the same service. The last unhooked create path
  closed with #4 phase 3: `user.Service` never sees a plaintext password, and `user.Registrar` — the one place
  that does — hashes through this service. Password history is not implemented and is not planned.
- [ ] **No account recovery flow**
  Recovery codes exist but there's no email-based password reset flow.

### Design & Coupling

- [ ] **`loginflow.AttemptStore` leaks HTTP concerns**
  `Set`/`Clear` take `*http.Request` and `http.ResponseWriter` that memory and DB implementations ignore.
  The interface is shaped by the cookie implementation, not the domain. Separate storage from HTTP transport.
  `register.PendingStore` consciously repeats the same shape for consistency — redesign both together.
- [x] **Email/SMS code generation lives in `dbusers`**
  `GenerateEmailVerificationCode` and `GenerateSMSVerificationCode` are methods on `DbManager`. Code generation
  is domain logic (length, expiry, charset), not storage logic. Move to core or a dedicated service.
- [x] **TOTP enrolment lived in the demo, TOTP/recovery crypto lived in `userdb`**
  Addressed 2026-08: `service/totp` (enrolment, validation, secret encryption via `Opts.Cipher`) and
  `service/recoverycodes` (generation, bcrypt hashing, single-use consumption) own the policy;
  `service/totp/store/db` and `service/recoverycodes/store/db` are pure persistence behind the service
  interfaces, and the write-side root interfaces were removed. The AES cipher shared with `service/pat`
  moved to `service/cipher`.
- [x] **`dbusers` is coupled to GORM**
  Addressed 2026-08-18: `user.Store` is the persistence interface, owned by `service/user` (not by the root —
  it is a service contract, not vocabulary), with a GORM implementation and an in-memory one, both held to
  `service/user/storetest.Run`. A raw-SQL or non-GORM store is now ~10 methods with a suite that says whether
  it is correct. The same is true of every other satellite store.
- [x] **No graceful bcrypt cost migration**
  Addressed 2026-08-18: `password.Service.Verify` re-hashes at the configured cost when the stored hash is cheaper
  and `Opts.Rehash` is wired. It only raises the cost, and a failed write is logged rather than returned — a
  hiccup in a migration must not lock out a user who typed the right password. There is no batch re-hash: bcrypt
  needs the plaintext, so a successful login is the only moment one exists.

### Observability

- [ ] **No audit trail or event hooks**
  No mechanism for logging "user X logged in", "2FA failed for user X", "recovery code consumed". An
  `EventListener` or callback interface would allow consumers to plug in logging/alerting without modifying
  the library.

### Missing Capabilities

- [ ] Token-based auth (JWT / opaque tokens)
- [ ] **Review tokenauth Enforce policy**
  `auth/tokenauth` enforce only stops chain evaluation when a token is *presented* and invalid;
  absent tokens always fall through (unlike headerauth, which stops on absence). Revisit whether
  this asymmetry is right once real consumers exist (PAT design, 2026-08-06).
- [ ] OAuth2 / OIDC provider support
- [x] Graceful bcrypt cost migration on login — `service/password`, 2026-08-18 (see above)

---

## Move to services (2026-08-17 review)

Where policy still lives in the wrong layer, found by reviewing what remains after
`service/totp` + `service/recoverycodes` landed. The pattern to follow is
established three times now (`pat`, `verificationcode`, `totp`): **the service owns
policy and crypto, the store is pure persistence behind a narrow interface, and a
`storetest` conformance suite holds every implementation to the same contract** —
see `docs/agents/architecture.md`.

Ordered by value. #1 and #2 have landed. #3 is a new capability that deserves its own
design pass, and #4 is the structural one that re-homes what is left of `userdb` — its
first two phases landed with the modular store split on 2026-08-18, leaving only the
`service/user` extraction itself, which is in progress on `feat/user-service`
(design: `docs/superpowers/specs/2026-08-18-service-user-design.md`, plan:
`docs/superpowers/plans/2026-08-18-service-user.md`).

### 1. ~~Finish the `verificationcode.CodeStore` adapter in `userdb` (phase 2)~~

**DONE 2026-08-18.** `service/verificationcode/store/db` is the GORM `CodeStore`,
one instance per channel over the `user_verification_codes` table. The `attempts`
column exists and atomic consume-or-count is implemented. The old
`StoreEmailCode`, `VerifyEmailCode`, `StoreSMSCode`, `VerifySMSCode` methods are
deleted. `service/verificationcode/storetest` conformance suite added and run
against both `store/memory` and `store/db`.

The design question about second-factor enrolment flags was resolved:
`service/secondfactor/store/db` now owns the `user_second_factor_flags` table (one
row per factor) and the `Flags` store is composed into `secondfactor.Provider`
for email/SMS availability. The asymmetry with TOTP is deliberate: TOTP
enrolment is a secret (the TOTP store owns it), email/SMS enrolment is a
user preference (the flags store owns it).

### 2. ~~`service/password` — password crypto and policy are split five ways~~

**DONE 2026-08-18.** `service/password` owns the algorithm, the cost, the policy,
verification and rehash-on-login; nothing else in the library picks a cost. Design:
`docs/superpowers/specs/2026-08-18-service-password-design.md`.

- The reported bug is fixed and pinned by a regression test: a deployment at cost 12
  no longer gets cost-10 hashes from self-registration. `register.Flow.Hasher` is
  **required**, so no flow can quietly pick a cost again.
- `flow/login.PasswordMethod` and `auth/basicauth` verify through the service and
  log a warning for a hash nobody can check, instead of reporting it as a wrong
  password and nothing else. `basicauth` gained `New(Cfg)` in the process,
  replacing its two positional constructors.
- Closed with it: *No password policy enforcement*, *No graceful bcrypt cost
  migration* (both listings), *Password verification errors are swallowed*.
- **Still open, and it belongs to #4 phase 3:** `userdb.Create` hashes for itself at
  `Opts.BcryptDifficulty`, so it is the one site left that both hashes and stores.
  The store stops seeing plaintext when `service/user` takes over the lifecycle —
  `password.HashUpgrader` and the user side's `Hasher` are the seam, and neither
  package imports the other.

### 3. ~~`service/session` — session registry~~

**DONE 2026-08-18.** Design:
`docs/superpowers/specs/2026-08-18-service-session-design.md`. Migration:
`docs/agents/migration-service-session.md`.

What landed:

- **`service/session`** owns session policy: idle timeout, absolute deadline,
  renewal, last-seen throttling, per-user caps, eviction. `session.Store` is pure
  persistence (`Insert`, `Get`, `ListByUser`, `Touch`, `Delete`,
  `DeleteByUser(userID, exceptID)`, `PurgeExpired`). Two implementations
  (`store/memory`, `store/db` over `user_sessions`), both held to
  `service/session/storetest.Run`.
- **Session identifiers are stored hashed** (SHA-256 of a 256-bit bearer
  credential). `Create` returns it once; `Access` and `Destroy` hash on the way
  in. A database dump is inert even if the cookie keys leak with it.
- **`auth/cookieauth` now has two flavours, both first-class.** Stateless:
  `Cfg.Store` set, today's behaviour, entirely unchanged — every pre-existing test
  passes unmodified. Registry: `Cfg.Registry` set, cookie carries only the
  identifier. `cookieauth.New` errors when both flavours are set, neither is, or
  the registry is combined with a window field (`SessionDur` and friends). The
  registry seam is a three-method interface (`Create`, `Access`, `Destroy`)
  declared in `cookieauth`, satisfied structurally by `*session.Service`.
  `userauth.Session` in the root, shared vocabulary.
- **`password.HashSetter` is gone**, replaced by `HashUpgrader` satisfied by
  `user.Service.UpgradePasswordHash` — a deliberate breaking change. Why:
  `password.Opts.Rehash` was wired to `SetPasswordHash`, which is also where a
  deliberate password change writes. Hanging a revoke-all on that method would
  have signed the entire user base out as the bcrypt cost migrated, one login at a
  time.
- **`user.Service` gained `OnCredentialChange []SessionRevoker`.** Fires on
  `SetPasswordHash` and `SetEnabled(false)`; deliberately not on
  `UpgradePasswordHash`, `SetEnabled(true)`, `SetLoginID` or `Delete`. Every
  revoker runs even after one fails; failures are joined, logged, and returned
  wrapped in `ErrSessionRevocationFailed` — the credential change is committed.
- **Registry methods** beyond the seam: `List(userID)`, `Revoke(userID, id)`,
  `RevokeAll(userID)`, `RevokeAllExcept(userID, id)`, `PurgeUser(userID)`,
  `PurgeExpired()`. `preset.Full` wires the service into both `OnDelete` and
  `OnCredentialChange`.
- **The library starts no janitor**; `PurgeExpired` is a method the consumer
  schedules.
- **Opting into the registry is a forced re-login**: the two flavours are
  incompatible cookie formats.

Assumptions worth remembering:

- **The rehash trap**: `password.Opts.Rehash` and `service/user`'s credential
  change hook must fire on different methods, or a cost upgrade signs everyone
  out. The rename from `HashSetter` to `HashUpgrader` is what makes the wiring
  safe — a mis-wiring stops compiling.

### 4. ~~`service/user` — the last store that still owns its own policy~~

**DONE 2026-08-18.** All three phases have landed; `userstore/userdb` no longer
exists. Design: `docs/superpowers/specs/2026-08-18-service-user-design.md`.
Migration: `docs/agents/migration-service-user.md`.

Phase 3 delivered:

- **`service/user`** owns the identity lifecycle — login-ID format (on create *and*
  on `SetLoginID`), UUIDv7 minting, `DefaultEnabled`, list default/cap, `Bootstrap`,
  and the delete cascade (`user.Purger`, `Opts.OnDelete`). `user.Store` is pure
  persistence with two implementations (`store/db` over `user_models` +
  `user_groups`, `store/memory` for SQLite-free tests) held to
  `service/user/storetest.Run`.
- **`user.Registrar`** is the single adapter that turns a plaintext password into a
  hash, and the thing that implements `userauth.UserRegistrar`. The service itself
  rejects a plaintext password (`ErrPlaintextPassword`), so nothing in it picks a
  cost. The two services never import each other: `Hasher` and
  `password.HashUpgrader` are declared at their consumers.
- **`flow/emailchange`** took over `user_pending_email_changes` — contract, memory
  and GORM stores, conformance suite, sentinel errors. The *engine* is still open;
  see *Belongs in a flow* below.
- **`preset` moved to the top level** and now bundles the user and password services
  with every store and the cascade. Coverage-gate exclusion path updated.
- **Guard tests** parse each package's imports: `service/user` must not import
  `service/password`, and neither it nor its GORM store may import a factor service.
  That closes the "nothing guards it" note from phases 1-2.
- **The root vocabulary did not move.** `userauth.User`, `UserGetter`,
  `UserUpdater`, `UserRegistrar`, `UsernameFormat`, `ValidateLoginID` are unchanged,
  so consumers typed against the interfaces compile as before; the break is wiring.
- **No data migration**: `user_models`, `user_groups` and
  `user_pending_email_changes` kept their names, columns and indexes — only the Go
  package owning each `AutoMigrate` changed. Pinned by tests that read rows written
  under the old schema.

How the design pass answered its own open questions:

| Question | Answer |
|---|---|
| Does the service own `SetLoginID`? | Yes — format is policy. The store gets `Patch{LoginID}` and knows nothing about formats. |
| Do `CreateUser` / `CreateUserWithHashedPassword` / the YAML-tagged struct move? | Moved as `user.Draft` (YAML tags kept for config-driven bootstrap); `PwIsHashed` is gone — `Password` and `PasswordHash` are separate fields, and only `Registrar` accepts the former. |
| Does `Bootstrap` belong on the service or in a preset? | On the service, over a new atomic store primitive `InsertIfEmpty` — the `ConsumeCode` precedent: the store does the one atomic step, the service decides what it means. |
| Where does `user_pending_email_changes` go? | Its own store package under `flow/emailchange`, now, so the table is re-homed once instead of twice. |
| Does the `Purger` contract move to the service? | Yes: `user.Purger` in `user.Opts.OnDelete`. Satellites needed no change — the method is matched structurally. |

Two things worth remembering from the execution:

- **The two store implementations diverged where the contract was silent.** The
  memory store's `InsertIfEmpty` wrote records as it went, so a collision mid-batch
  left a half-seeded store — which never bootstraps again. Found by cross-checking
  the deleted tests, fixed, and now pinned by the conformance suite. A contract
  clause nobody tests is a clause the implementations will disagree about.
- **`basicauth` gained `New(Cfg)`** while it was being rewired for
  `service/password`, which partially closes *Inconsistent constructor patterns*
  above: `cookieauth.Cfg`, `basicauth.Cfg` and the `Cfg`-shaped handler presets now
  agree. `login.Flow` and `register.Flow` are still bare structs validated lazily.

#### What phases 1-2 delivered (2026-08-18), kept for the record

- Satellite `store/db` packages for `totp`, `recoverycodes`, `pat`,
  `verificationcode` and `secondfactor`, each owning one table and its own
  `AutoMigrate`. `userdb` now creates three tables instead of nine, and imports none
  of the five services — which was true but unguarded at the time. Phase 3 added the
  `go/parser` import guards, so a stray import now fails a test instead of regressing
  silently.
- The delete cascade became `userdb.UserPurger` (`PurgeUser(userID string) error`) in
  `Opts.OnDelete`, non-atomic delete-then-purge, exactly as this item proposed.
- `AvailableSecondFactors` became composable: it is gone from `userdb`, and
  `secondfactor.Provider` composes one `Availability` per factor. The flags question
  raised in #1 was resolved — `service/secondfactor` owns a row-per-factor table, and
  the asymmetry with TOTP is deliberate (TOTP enrolment is a secret, email/SMS
  enrolment is a user preference).
- One-call ergonomics kept via `userstore/userdb/preset.Full`, which lives in a
  subpackage precisely so `userdb` does not import the factor services.
- The naming note held: every nested `db` package is import-aliased (`totpdb`,
  `patdb`, `recoverydb`, `codedb`, `flagsdb`).

#### Two assumptions this item got wrong — do not repeat them in phase 3

- **"Zero data migration" was only true for the tables that moved.** `user_totp`,
  `user_recovery_codes` and `user_pats` moved untouched. But
  `user_email_verification_codes` / `user_sms_verification_codes` were *replaced* by a
  generic `user_verification_codes` table, and the boolean-per-factor
  `user_second_factor_flags` by a row-per-factor table of the same name — which needs
  a real data migration. Skipping the flags migration silently downgrades every
  email/SMS 2FA user to password-only, because an empty factor list reads as "policy
  satisfied". The justification for not migrating ("`SetEmailCodeEnabled` has zero
  consumers") was a claim about *this repo*; it was public API of a published library.
- **"UUIDs are never reused, so an orphaned row is inert" does not hold universally.**
  It holds for satellites keyed on the canonical user UUID. `flow/login/guard.go`
  deliberately keys the throttle store on the raw **login identifier**, which is the
  one identifier that does recycle — so `login_throttle` rows survive deletion and are
  inherited by the next account with the same login ID. Consequence is availability
  (an inherited failure counter), not confidentiality. Scope the guarantee when you
  restate it.

### Belongs in a flow, not a service

- [ ] **Pending email change** — the *store* was extracted 2026-08-18 into
  `flow/emailchange` (contract + `store/{memory,db}` + `storetest`, sentinel errors,
  `PurgeUser` in the cascade). It still deliberately takes a code hash and never
  hashes. What is missing is the **engine**: a multi-step request → verify → apply
  composing `verificationcode` for the code lifecycle, so nobody has to hand-roll the
  hashing. The package already sits in `flow/` for it, and the interface is declared
  where that engine will live.
- [ ] **Password reset / account recovery** (open item above) — `flow/passwordreset`
  composing `verificationcode` for the code and `service/password` (#2) for the
  new hash. Not a service.

### Explicitly *not* services

Recorded so the next pass does not re-litigate them:

- **Audit / event hooks** (open item above) — a thin `EventListener` / `Recorder`
  interface consumed by the engines. No policy, no store: a service here would be
  pure ceremony.
- **Groups** (`service/user/store/db/groups.go`) — identity facts, never policy; what a
  membership permits is the consuming application's business.
- **`userdb.List` pagination** and **`staticusers`** — storage and read-only
  data respectively. Nothing to extract.
- **`AvailableSecondFactors`** — a derived read. `staticusers` implements
  `SecondFactorProvider` directly; compose a `secondfactor.Provider` from the
  satellite stores for the full setup. Not a service.
- **`login.AttemptStore` / `register.PendingStore`** — correctly engine-scoped;
  their real problem is the HTTP leak listed under *Design & Coupling*.

### Placement judgment call

- [ ] **`flow/register/invite` → `service/invite`?** It is already
  `Service` + `Store` + `Opts` with two backends (`flow/register/invite/invite.go:64-158`),
  i.e. service-shaped, and is nested only because registration is its single
  consumer. Placement rule 4 says multiple consumers ⇒ top level, so move it when
  a second consumer appears (an admin UI issuing invites, or a second flow) — not
  before.
