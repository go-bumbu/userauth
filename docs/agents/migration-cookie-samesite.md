# Cookie attributes tighten to `SameSite=Lax`

Behaviour change, 2026-08-23 (pre-1.0). Every session cookie `auth/cookieauth`
issues now carries `SameSite=Lax` instead of `SameSite=None`, and `NewFsStore`
stops inheriting gorilla's bare defaults. **No API is removed and no data
migration is needed** — nothing stored changes, and code compiles unchanged.
What changes is what the browser does with the cookie.

Why: `SameSite=None` was a security bug rather than a preference. This library
ships no CSRF protection, and its own logout and session-revocation endpoints
are bodyless POSTs, so a cookie that travels on cross-site POSTs let any site
act on a visitor's session — logging them out everywhere, at minimum. The rest
of the library (`flow/login/attemptstore/cookie`,
`flow/register/pendingstore/cookie`) was already on `Lax`; `cookieauth` was the
outlier.

## What changed

| Site | Before | After |
|---|---|---|
| `NewCookieStore` | `SameSite=None`, `HttpOnly`, `Secure` | `SameSite=Lax`, `HttpOnly`, `Secure` |
| `NewFsStore` | gorilla defaults: **no** `SameSite`, `HttpOnly` or `Secure` | `SameSite=Lax`, `HttpOnly`, `Secure` |
| registry session-id cookie (`sidcookie.go`) | `SameSite=None`, `HttpOnly`, `Secure` | `SameSite=Lax`, `HttpOnly`, `Secure` |

The policy now lives in one place, `auth/cookieauth/cookieattrs.go`, which all
three read from.

## New: `Cfg.SameSite`

```go
mgr, err := cookieauth.New(cookieauth.Cfg{
    Registry: sessionSvc,
    HashKey:  hashKey,
    SameSite: http.SameSiteNoneMode, // opt back into cross-site, CSRF is yours
})
```

Registry flavour only, zero value → `Lax`. The stateless flavour's cookie
belongs to its `Store`, so set `store.Options.SameSite` there; passing
`Cfg.SameSite` alongside `Cfg.Store` is now a **construction error**, in line
with how `HashKey`/`BlockKey` are rejected in that flavour. An out-of-range
value is rejected too, rather than silently producing a cookie with no
`SameSite` attribute at all.

## Do I need to do anything?

- **Same-site deployment** (app and API on one site): no. This is a pure
  hardening; a link from another site into your app still keeps the session.
- **Cross-site deployment** (SPA on a different site than the API, third-party
  embed, iframe): yes — the cookie will no longer be sent, and users appear
  logged out. Set `Cfg.SameSite: http.SameSiteNoneMode` (registry flavour) or
  `store.Options.SameSite = http.SameSiteNoneMode` (stateless), and add CSRF
  protection, which the library still does not provide.
- **`NewFsStore` over plain HTTP**: yes — its cookies are now `Secure`, so a
  browser will not send them over `http://` (localhost excepted). Terminate TLS,
  or override `store.Options.Secure` for a local-only setup.
