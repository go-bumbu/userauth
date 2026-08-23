# Migrating off the `loginid` package

Breaking change, 2026-08-23 (pre-1.0). The `loginid` leaf package is dissolved
into `service/user`, and `register.Flow` consumes the policy through a new
`register.LoginIDValidator` interface instead of holding its own copy of it.
**No data migration** — nothing stored changes.

Why: the leaf solved the import problem (both `service/user` and
`flow/register` named the enum without depending on each other) but not the
drift problem — the format was a knob configured twice, and a flow set to
`Email` with a service set to `Plain` passed the flow's check only to be
rejected at creation with a non-uniform error. Password constraints already had
the right shape: `service/password` owns the policy, `flow/register` consumes
it via the `PasswordValidator` interface. Login-ID constraints now work the
same way — a constraint is owned by a service and consumed via a validator
interface, which is also the recipe for any future constraint (email domain
allowlist, display-name rules, …).

## Renames

| Before | After |
|---|---|
| `loginid.Format` | `user.LoginIDFormat` |
| `loginid.Any` / `Email` / `Plain` | `user.LoginIDAny` / `LoginIDEmail` / `LoginIDPlain` |
| `loginid.ParseFormat` | `user.ParseLoginIDFormat` |
| `loginid.Validate(id, f)` | `f.ValidateLoginID(id)` (method on the format) |

The config strings (`"any"`, `"email"`, `"plain"`, `"0"`–`"2"`), numeric values
and user-facing error messages are unchanged.

## What a caller changes

- `user.Opts.UsernameFormat` keeps its name; only its type is now
  `user.LoginIDFormat`. If you passed `loginid.Email`, pass
  `user.LoginIDEmail` and drop the `loginid` import.
- `register.Flow.UsernameFormat` and `handlers.Cfg.UsernameFormat` are
  **removed**. Set the `LoginID register.LoginIDValidator` field instead:
  - pass the deployment's `*user.Service` (it satisfies the interface via its
    new `ValidateLoginID` method) so registration rejects exactly what account
    creation would reject; or
  - pass a `user.LoginIDFormat` value directly (`LoginID: user.LoginIDEmail`)
    when the flow needs a **stricter** format than the service's — e.g. an
    email-verified flow over a service that accepts any login ID; or
  - leave it nil: the flow only requires a non-empty login ID, mirroring the
    `Password` field's default.
- The service still enforces the format on `CreateUser`, `Bootstrap` and
  `SetLoginID` regardless of what the flow was wired with — the flow-side
  validator is early UX, not the authority.

## Behaviour change: email defaulting

`register.Flow` used to default `StartInput.Email` from the login ID only when
`UsernameFormat == loginid.Email`. It now defaults it whenever the login ID
parses as an email address and no email was supplied. For `Email`-format flows
this is identical; for `Any`-format flows an email-shaped login ID now feeds
the email check instead of failing with "email is required".
