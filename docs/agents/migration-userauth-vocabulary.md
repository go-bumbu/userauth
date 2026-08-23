# Migrating to the leaned-out root vocabulary

Breaking change, 2026-08-22 (pre-1.0). The root `userauth` package had accreted
into a grab-bag — value types, behavioural interfaces, login-ID policy functions
and a `Session` type, held together only to dodge import cycles. It now holds
**core vocabulary only**, and the behavioural interfaces live where they are
consumed.

> **Superseded in part:** the `loginid` leaf package this migration created was
> itself [dissolved into `service/user`](migration-loginid-into-user.md) — the
> service owns the constraint and `flow/register` consumes it through the
> `register.LoginIDValidator` interface. Rows below naming `loginid` describe
> this migration's state, not the current one.
>
> **Superseded in part:** the read-only user path was later removed entirely —
> `userstore/staticusers`, `userauth.TOTPData`, `service/totp.TOTPGetter` and
> `totp.FromGetter` are gone. Out-of-band/file-provisioned users are no longer
> supported: use `service/user` (with `store/db` or `store/memory`) and, for TOTP,
> `service/totp` enrolment. The rows below mentioning `TOTPData`/`TOTPGetter` name
> them as they were at this migration.

## The governing rule

> **One consumer → define the interface at that consumer. Many consumers across
> unrelated package trees + a small implementer set → keep it as shared
> vocabulary. Value types are always shared vocabulary. Producers return concrete
> types.**

This is the `io.Reader` precedent stated precisely: a genuinely universal read
role lives once, in a common package; everything with a single natural consumer
lives at that consumer. It is the rule to apply to any future addition to
`userauth` — not a case-by-case taste call.

## What `userauth` holds now

Core vocabulary: the value types (`User`, `Session`, `TOTPData`), the sentinel
errors (`ErrUserNotFound`, `ErrUserDisabled`), and the one cross-cutting
capability interface `UserGetter`.

## What moved or went away

| Symbol | Before | After |
|---|---|---|
| `UserGetter` | `userauth` | **unchanged** — the one shared interface (4 consumer trees, one real implementer) |
| `User`, `Session`, `TOTPData` | `userauth` | **unchanged** — shared value types |
| `SecondFactor` (+consts) | `userauth` | moved to `service/secondfactor` (the concept's owner) as `secondfactor.Kind` / `KindTOTP` / `KindEmail` / `KindSMS` — only `service/secondfactor` and `flow/login` used it, and no import cycle kept it in the root |
| `ErrUserNotFound`, `ErrUserDisabled` | `userauth` | **unchanged** |
| `hash.go` helpers (`HashPassword`, `MustHashPassword`, `VerifyPassword`, `ErrUnknownAlgorithm`) | `userauth` | **removed** — nothing consumed them and their docs already deferred to `service/password`; hash through `password.Service.Hash`, verify through `password.Service.Verify` |
| `TOTPGetter` | `userauth` | moved to `service/totp` (its only consumer, `FromGetter`) |
| `SecondFactorProvider` | `userauth` | moved to `flow/login` (its only consumer, `SecondFactorAfter`) |
| `RecoveryCodeVerifier` | `userauth` | moved to `flow/login` (its only consumer, `RecoveryMethod`) |
| `UsernameFormat` (+consts, `String`), `ParseUsernameFormat`, `ValidateLoginID` | `userauth` | moved to the new leaf `loginid` package, de-stuttered |
| `UserRegistrar` | `userauth` | **removed** — nothing consumed it; use the concrete `user.Registrar` |
| `UserUpdater` | `userauth` | **removed** — nothing consumed it; use the concrete `*user.Service` |

The `loginid` renames: `UsernameFormat`→`loginid.Format`, `UsernameFormatAny/Email/Plain`→
`loginid.Any/Email/Plain`, `ParseUsernameFormat`→`loginid.ParseFormat`,
`ValidateLoginID`→`loginid.Validate`.

## What a caller changes

- Replace `userauth.UsernameFormat*` with `loginid.*` and import
  `github.com/go-bumbu/userauth/loginid`. (The `Opts.UsernameFormat` **field** name
  is unchanged; only its type is now `loginid.Format`.)
- If you named `userauth.TOTPGetter` / `SecondFactorProvider` /
  `RecoveryCodeVerifier` in your own code, name `totp.TOTPGetter` /
  `login.SecondFactorProvider` / `login.RecoveryCodeVerifier` instead.
  Implementations need no change — they satisfy these structurally.
- If you referenced `userauth.UserRegistrar` / `userauth.UserUpdater`, use the
  concrete `user.Registrar` / `*user.Service` (or declare the one-method interface
  you actually need at your call site).
- Replace `userauth.SecondFactor` with `secondfactor.Kind` and the
  `userauth.SecondFactorTOTP/Email/SMS` consts with
  `secondfactor.KindTOTP/KindEmail/KindSMS`, importing
  `github.com/go-bumbu/userauth/service/secondfactor`. The string values are
  unchanged, so nothing stored or serialized moves.
- Replace `userauth.HashPassword` / `MustHashPassword` with
  `password.Service.Hash` and `userauth.VerifyPassword` with
  `password.Service.Verify(user, plaintext)`. If you matched
  `errors.Is(err, userauth.ErrUnknownAlgorithm)`, match
  `password.ErrUnusableHash` instead — it no longer wraps the root sentinel.

## Note on the assertions

The producer-side `var _ userauth.X = ...` interface-satisfaction assertions were
dropped rather than repointed: making a producer (e.g. `service/secondfactor`,
`userstore/staticusers`) import a consumer to name its interface is the coupling
this refactor removes. Satisfaction is enforced where the concretes are wired
(the demo, `demo/setup`) and in the consumers' example/`_test` packages.
