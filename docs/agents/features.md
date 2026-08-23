# Features — status and where each lives

Status of every user-facing capability. Before implementing something "missing",
check here and in TODO.md — several gaps are known and have a chosen direction.

## Authentication strategies (`auth/`)

| Feature | Status | Where |
|---|---|---|
| Cookie/session auth | Implemented | `cookieauth.Manager` — two flavours: stateless (entire session in cookie, unchanged) and registry (server-side records, enumerable, revocable); see architecture.md |
| Cookie attribute policy | Implemented | `auth/cookieauth/cookieattrs.go` — one source of truth for `Path`/`HttpOnly`/`Secure`/`SameSite` across `NewCookieStore`, `NewFsStore` and the registry flavour's own cookie. `SameSite=Lax` by default; `Cfg.SameSite` overrides it in the registry flavour (stateless: use `Store.Options`) |
| Session listing/revocation | Implemented | `service/session` — list, revoke, revoke-all, revoke-all-except, purge-user, purge-expired; registry flavour only |
| Session metadata | Not implemented | Deferred to v2 — IP, user-agent, device name. `UserData.DeviceID` is the unfilled hook |
| HTTP Basic Auth | Implemented | `basicauth` — optional enforce mode (`WWW-Authenticate`), no sessions, per-request verify |
| Header auth | Implemented | `headerauth` — trusts upstream header (default `X-User-Auth`), no verification; for reverse proxies like Authelia |
| Auth chain | Implemented | `chain.Authenticator` — in-order evaluation, first success wins, `stopEvaluation` short-circuits |

## Login (`flow/login/`, see [loginflow.md](loginflow.md))

| Feature | Status | Where |
|---|---|---|
| Multi-factor login engine | Implemented | `login.Flow` — policies, methods, attempt stores |
| JSON API login | Implemented | `flow/login/handlers.JSON` — login/verify/request-code; presets `NewPasswordTOTP`, `NewEmailCode` |
| Form-based login | DIY by design | caller-owned transport over `Flow.Submit`; pattern in `demo/examples/login/password.go` |
| Logout | Implemented | `handlers/login.LogoutHandler(UserLogout, redirect)` |
| Attempt stores | Implemented | `flow/login/attemptstore/{memory,cookie,db}` |
| Code delivery address | Implemented | `login.CodeMethod.Recipient`; when nil, the **verified** primary email only — an unverified address yields no code (see [migration-verified-code-recipient.md](migration-verified-code-recipient.md)) |

## Self-registration (`register/`, see [register.md](register.md))

| Feature | Status | Where |
|---|---|---|
| Registration engine | Implemented | `register.Flow` — pluggable checks, pending stores, single creation point |
| Email verification | Implemented | `register.EmailCheck` over `VerificationCodeService` + `Deliverer` |
| Invite codes | Implemented | `flow/register/invite` (issue/list/revoke/consume, multi-use, expiry, email binding) + `register.InviteCheck` |
| Password policy hook | Implemented | `password.Service.ValidatePassword` (`MinLength` + `Validators`), consumed by `register.Flow.Password` and by any caller before `Hash` |
| JSON API registration | Implemented | `register/handlers.JSON` — register/verify/request-code; preset `New(Cfg)` |
| Form-based registration | DIY by design | caller-owned transport over `Flow.Start`/`Flow.VerifyCheck`; pattern in `demo/examples/register/register.go` |
| Pending stores | Implemented | `register/pendingstore/{memory,cookie,db}` |
| Invite stores | Implemented | `register/invite/{memory,db}` — atomic consume |

## Multi-factor authentication

| Feature | Status | Notes |
|---|---|---|
| TOTP (authenticator app) | Implemented | `service/totp` — enrolment (`Enroll`/`Confirm`/`Pending`/`Disable`), validation (`Verify`, `Opts.Skew`), `otpauth://` URI + `QRPNG`, secrets optionally AES-256-GCM at rest via `Opts.Cipher`. Stores: `store/memory`, `service/totp/store/db`. |
| Recovery codes | Implemented | `service/recoverycodes` — `Issue` (default 6, bcrypt-hashed, plaintext once), `VerifyRecoveryCode` (single use), `Remaining`, `Clear`. Stores: `store/memory`, `service/recoverycodes/store/db` |
| Email 2FA | Implemented | `service/verificationcode` — issue/verify; `service/secondfactor/store/db` — per-user enable flag; `service/verificationcode/deliver/smtp` + `deliver/file` — code delivery; consumer wires the service + delivery + frontend. Delivery requires a verified address for email; SMS resolves through Opts/Recipient. |
| SMS 2FA | Implemented | same shape: `service/verificationcode` for codes, `service/secondfactor/store/db` for the flag; consumer wires delivery + frontend. Delivery requires a verified address for email; SMS resolves through Opts/Recipient. |

TOTP enrolment ships as a service, not as HTTP handlers: the ceremony is
session-authenticated self-service, so the transport stays with the consumer —
see `demo/examples/profile/totp.go` for the four-handler pattern.

`login.SecondFactorProvider.AvailableSecondFactors` feeds the `SecondFactorAfter`
policy: it reports which of totp/email/sms a user has enabled. Compose a
`secondfactor.Provider` from the satellite stores (pattern in `demo/setup`).

## Users (`service/user/`)

| Feature | Status | Notes |
|---|---|---|
| DB users (GORM) | Implemented | `service/user` + `service/user/store/db` — lifecycle (`userauth.UserGetter`, `user.Registrar` for plaintext registration), paginated `List`, `Bootstrap`, delete cascade. Owns `user_models` + `user_groups`; factor persistence lives in each service's own `store/db` |
| In-memory users | Implemented | `service/user/store/memory` — the same `user.Store` contract, so a consumer can test a lifecycle without SQLite |
| User registration | Implemented | `user.Registrar` hashes through `service/password` and delegates to `service/user`, which enforces the username format. The store never sees a plaintext password |
| Password policy | Implemented | `service/password` — `Opts.MinLength` (characters) + `Opts.Validators` for breach lists and the like; `register.Flow.Password` and the profile example render the message |
| bcrypt cost migration | Implemented | `service/password` re-hashes on a successful `Verify` when the stored hash is cheaper than `Opts.Cost`, writing through `Opts.Rehash`; only ever raises the cost, and a failed write never fails the login |
| Username format policy | Implemented | `user.LoginIDFormat` (any/email/plain), owned by `service/user` and enforced on create **and** on `SetLoginID`; `register.Flow.LoginID` consumes it as a validator (`*user.Service` or a `user.LoginIDFormat` value) |
| Pending email change | Store only | `flow/emailchange` — `Store.Set`/`Get`/`Consume` over `user_pending_email_changes` (caller hashes the code), with memory and GORM implementations. The request → verify → apply **engine is not implemented** |

## Verification codes and delivery

| Feature | Status | Notes |
|---|---|---|
| `VerificationCodeService` | Implemented | policy owner: generate, SHA-256 hash, expiry, defaults (6 digits / 10 min); `Verify` (login-facing collapsed bool) + `Consume` (self-service: `ErrCodeMismatch`/`ErrNoCode`, see [errors.md](errors.md)) |
| `CodeStore` backends | Implemented | `service/verificationcode/store/memory` and `service/verificationcode/store/db` (one instance per channel over the `user_verification_codes` table, with the `attempts` column the `CodeStore` contract needs) |
| SMTP delivery | Implemented | `service/verificationcode/deliver/smtp` — HTML template (embedded default or custom path), `@/path` password-from-file |
| File delivery | Implemented | `service/verificationcode/deliver/file` — one `<timestamp>-<to>.txt` per code; dev/testing |

## Personal Access Tokens (`service/pat/`)

| Feature | Status | Notes |
|---|---|---|
| PAT storage modes | Implemented | `service/pat` — `Mint(..., Storage)`: `HashOnly` (SHA-256 only, verified whole via `Verify`) or `Recoverable` (secret additionally encrypted via `Opts.Cipher` `SecretCipher`; verified via `VerifyMatch(tokenID, match)` for challenge-style credentials). `ErrNotRecoverable` distinguishes "hash-only token presented as challenge" from bad credentials. Token IDs are lowercase base36 so they can serve as virtual usernames; `ParseToken` splits plaintext into (tokenID, secret). Key management is the consumer's: the lib ships single-key `AESGCMCipher`. |
| Token stores | Implemented | `TokenStore` interface — in-memory (`service/pat/store/memory`) and GORM (`service/pat/store/db`) |
| Token management | Implemented | `Service.Mint` (create, per-user limit enforced), `List` (user's tokens), `Revoke` (delete), throttled last-used tracking |

## Not implemented (catalogued in TODO.md)

CSRF helpers (`SameSite=Lax` is the only mitigation the library provides — see
the cookie attribute policy in architecture.md), session metadata (v2 in the
session spec), session HTTP handlers
(v3, placement unresolved), email-based password reset, audit/event hooks,
JWT/OAuth2/OIDC. Rate limiting is covered by `service/throttle` for
per-credential backoff; per-IP/volumetric limiting stays the caller's job.
