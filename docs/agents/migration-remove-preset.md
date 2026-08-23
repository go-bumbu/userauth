# Migrating off the `preset` package

Breaking change, 2026-08-23. The `preset` package is removed. Nothing else
changed: every store and service constructor it called is public and untouched,
so this is a wiring-only migration. **No data migration** — the same stores
create the same tables.

Why: a one-call bundle hides decisions the consumer should own. It created all
nine tables whether used or not, and wired the second-factor provider with
email and SMS unconditionally — wrong for any deployment that does not offer
every factor. The use-cases are covered instead by the README recipes and the
demo, where the wiring is visible and copyable.

## Fastest path: keep the full feature set

Copy [`demo/setup`](../../demo/setup/setup.go) into your application — it is
`preset.Full` made explicit (stores first, then `user.Service` with the
delete cascade and credential-change hook, then `password.Service` with
rehash-on-login, plus `user.Registrar` and a composed
`secondfactor.Provider`). Its tests (`demo/setup/setup_test.go`) pin the
guarantees the bundle used to give: the cascade reaches every satellite,
sessions are revoked on password change, and the full setup costs exactly the
nine known tables.

```go
// before
stores, err := preset.Full(db, preset.Opts{Cost: 12, DefaultEnabled: true})

// after (setup = your copy of demo/setup)
stores, err := setup.New(db, setup.Opts{Cost: 12, DefaultEnabled: true})
```

## Where the removed `preset.Opts` fields went

`demo/setup`'s `Opts` keeps only `Cost`, `DefaultEnabled`, `Session` and
`Logger`; the rest were pass-throughs — set them on the owning service when you
copy the wiring:

| `preset.Opts` field | Set instead |
|---|---|
| `Cost`, `MinLength`, `Validators` | `password.Opts` |
| `UsernameFormat`, `DefaultEnabled`, `ListLimit`, `ListMax`, `OnDelete` | `user.Opts` |
| `Session` | `session.Opts` (pass to `session.NewService`) |

`preset.ChannelEmail` / `preset.ChannelSMS` moved verbatim to
`setup.ChannelEmail` / `setup.ChannelSMS`; they are part of the
`user_verification_codes` row key, so keep the same strings.

## Partial setups

Construct only what you use — what you never construct never creates a table.
The README's use-case recipes cover the common subsets (password login only,
stateless cookie sessions, TOTP-only 2FA, …).
