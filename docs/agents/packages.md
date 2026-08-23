# Packages — one-line map of every package

A complete index of the module's packages (`github.com/go-bumbu/userauth`), one
line each, grouped by the five roles defined in
[architecture.md](architecture.md). This file answers *where does X live*; for
*why* a package is shaped the way it is, follow the links into
[architecture.md](architecture.md), [loginflow.md](loginflow.md) and
[register.md](register.md).

Patterns that repeat across subtrees (stated once here, not on every line):

- `store/db` — GORM persistence; owns one table plus its `AutoMigrate`.
- `store/memory` — in-memory persistence for tests and lifecycle demos.
- `storetest` — shared conformance suite both stores of a service must pass.
- `handlers` — HTTP transport over an otherwise transport-agnostic engine.

## Root — vocabulary only

- `userauth` — domain types (`User`, `Session`), capability interfaces, sentinel errors; no logic, no HTTP.

## `auth/` — per-request authentication (decide fresh each request)

- `auth/basicauth` — HTTP Basic Auth middleware; enforce mode or browser prompt.
- `auth/chain` — evaluates authenticators in order, first success wins, `stopEvaluation` short-circuits.
- `auth/cookieauth` — session-cookie authentication (`Manager`), stateless and registry flavours, plus `LogoutHandler`.
- `auth/headerauth` — grants access from a header set by a trusted upstream proxy (Authelia, mod_auth_mellon).
- `auth/tokenauth` — authenticates a request from a bearer/PAT token in a header.

## `flow/` — engines (remember state between requests)

- `flow/emailchange` — persistence contract for a pending email change; the engine itself is not built yet.
  - `flow/emailchange/store/db` — `user_pending_email_changes` table.
  - `flow/emailchange/store/memory`
  - `flow/emailchange/storetest`
- `flow/login` — the only login engine: multi-factor, transport-agnostic (see [loginflow.md](loginflow.md)).
  - `flow/login/attemptstore/cookie` — in-progress attempt state in a cookie.
  - `flow/login/attemptstore/db` — in-progress attempt state in the DB.
  - `flow/login/attemptstore/memory` — in-progress attempt state in memory.
  - `flow/login/handlers` — JSON login / verify / request-code endpoints.
- `flow/pat` — binds `service/pat` to a request identity so a user manages only their own tokens.
  - `flow/pat/handlers`
- `flow/register` — self-registration engine: checks accumulate, then the account is created once (see [register.md](register.md)).
  - `flow/register/handlers`
  - `flow/register/invite` — admin-facing invite-code service (issue / list / revoke / consume).
    - `flow/register/invite/db`
    - `flow/register/invite/memory`
  - `flow/register/pendingstore/cookie` — pending registration in a cookie.
  - `flow/register/pendingstore/db` — pending registration in the DB.
  - `flow/register/pendingstore/memory` — pending registration in memory.

## `service/` — credential services (each owns policy, delegates persistence)

- `service/cipher` — `Secret` interface + single-key AES-256-GCM; keys injected by the consumer; used by pat and totp.
- `service/password` — password cost/policy, verification, rehash-on-login; has no store (a password is a field of a user).
- `service/pat` — personal-access-token policy: format, secret hashing, expiry, scopes, recoverable secrets.
  - `service/pat/store/db` — `user_pats` table.
  - `service/pat/store/memory`
  - `service/pat/storetest`
- `service/recoverycodes` — one-time recovery codes: generate, bcrypt-hash, single-use consume.
  - `service/recoverycodes/store/db` — `user_recovery_codes` table.
  - `service/recoverycodes/store/memory`
  - `service/recoverycodes/storetest`
- `service/secondfactor` — composes `login.SecondFactorProvider` from one availability check per factor.
  - `service/secondfactor/store/db` — `user_second_factor_flags` table (per-user factor preferences).
  - `service/secondfactor/store/memory`
- `service/session` — server-side session registry: lifetime, renewal, last-seen throttle, per-user caps.
  - `service/session/store/db` — `user_sessions` table.
  - `service/session/store/memory`
  - `service/session/storetest`
- `service/throttle` — escalating brute-force backoff keyed by identifier + method.
  - `service/throttle/store/db`
  - `service/throttle/store/memory`
- `service/totp` — authenticator-app factor: secret, `otpauth://` URI, two-phase enrolment, validation, at-rest encryption.
  - `service/totp/store/db` — `user_totp` table.
  - `service/totp/store/memory`
  - `service/totp/storetest`
- `service/user` — identity lifecycle: login-ID format, UUIDv7 minting, bootstrap, list caps, delete cascade.
  - `service/user/store/db` — `user_models` + `user_groups` tables.
  - `service/user/store/memory`
  - `service/user/storetest`
- `service/verificationcode` — one-time numeric codes (generate / hash / expire / attempt-cap) with pluggable delivery.
  - `service/verificationcode/deliver/file` — one file per code, for dev.
  - `service/verificationcode/deliver/smtp` — HTML-templated email.
  - `service/verificationcode/store/db` — `user_verification_codes` table, one instance per channel.
  - `service/verificationcode/store/memory`
  - `service/verificationcode/storetest`

## `internal/` — not public API

- `internal/hashutil` — crypto plumbing: bcrypt, SHA-256, AES-256-GCM, random/numeric code generation.

## `demo/` — a consumer of the library; never imported by it

- `demo` — `main`; boots and serves the demo on `:8084`.
- `demo/setup` — the demo's composition root and the reference wiring for the full GORM setup: every store plus the user, password and session services, with the delete cascade, credential-change hook and second-factor provider connected. Copyable example code; its tests pin the wiring guarantees (cascade completeness, session revocation, the 9-table schema).
- `demo/examples` — `Section` descriptor types each example uses to mount itself and render the index.
  - `demo/examples/admin` — initial-admin provisioning example.
  - `demo/examples/auth` — examples of the per-request auth methods (basic, chain, header, token, recoverable PAT).
  - `demo/examples/login` — examples of the login flow (password, TOTP, recovery, email code).
  - `demo/examples/profile` — authenticated self-service: login plus password / email / 2FA management.
  - `demo/examples/register` — self-registration examples (HTML form and JSON API).
- `demo/internal/deliver` — demo verification-code deliverers (on-page board and server log).
- `demo/internal/demotest` — test helpers shared by the demo example tests.
- `demo/internal/mfa` — wires the demo's shared TOTP + recovery-code services.
- `demo/internal/passwords` — builds the demo's single shared password service.
- `demo/router` — assembles the demo: mounts every example `Section` and renders the index.
- `demo/web` — renders the demo's embedded templates and static assets.
