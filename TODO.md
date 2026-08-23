<!-- todo:guide — managed by todo; this block is rewritten on save. Docs: https://github.com/andresbott/todo
This file is a todo list managed by "todo", a terminal TODO app:
https://github.com/andresbott/todo

todo watches this file and reloads it automatically when it changes on disk, so
you — human or agent — can edit it directly in any editor. Keep to this format
so todo can parse what you write:

  # Heading           Headings ("#" to "######") are categories; they nest by
                      heading level.
  - [ ] Open task     A "- [ ]" line is an open task; "- [x]" marks it done.
  - [x] Done task     Tasks must live under a category heading.
    - [ ] Subtask     Indent by two spaces to nest a subtask under a task.
    Description text  An indented, non-checkbox line is the task's description.

Notes for editors:
- Text above the first heading (this block included) is preserved on save.
- todo rewrites the file into the canonical form above on every change, so any
  other free-form markdown placed between items is not kept.
-->

# Review items

- [x] why do we need userstore/static user
  Resolved by removal: userstore/staticusers is gone; "reintriduce static users" under Food for thought is the surviving question.
- [x] review the present package
  Resolved: the preset package was removed; reference wiring lives in demo/setup (docs/agents/migration-remove-preset.md).
- [x] Review the root userauth package
  Resolved: root leaned to core vocabulary, hash.go facade removed; the governing rule is in docs/agents/migration-userauth-vocabulary.md.

# Sessions

- [ ] session http: implement login/logout handlers
- [ ] session admin: allow extra features
- [ ] No session metadata
  No per-session device / IP / user-agent / last-active tracking; deferred to v2 (metadata phase). UserData.DeviceID is the unfilled hook.

# Authentication & tokens

- [ ] allow multiple user stores (use-case: DB users + predefined static ones)
- [ ] API middleware: a function that inspects the request context and returns info about the user
  - [ ] also allow running with no authentication (e.g. fe26)
- [x] Opaque token auth (personal access tokens)
  service/pat + flow/pat (with handlers) + auth/tokenauth cover the opaque-token path end to end.
- [ ] JWT-based auth
- [ ] OAuth2 / OIDC provider support
- [ ] Review tokenauth Enforce policy
  tokenauth enforce stops chain evaluation only when a token is presented and invalid; absent tokens fall through (unlike headerauth, which stops on absence). Revisit this asymmetry once real consumers exist.

# Security

- [ ] No CSRF protection
  Left entirely to the consumer, with no guidance or helpers. SameSite=Lax (auth/cookieauth/cookieattrs.go) is now the only mitigation the library provides; it withholds the cookie from cross-site POSTs but is not a substitute for tokens.
- [x] Session cookies use SameSite=None
  Fixed: auth/cookieauth/cookieattrs.go is now the single source of truth for Path/HttpOnly/Secure/SameSite, applied by NewCookieStore, NewFsStore (previously gorilla's bare defaults) and the registry session-id cookie alike. Default SameSite=Lax; Cfg.SameSite opts the registry flavour back into None. One //nolint:gosec remains, on the single cookie literal, because G124 cannot prove a non-constant value. See docs/agents/migration-cookie-samesite.md.

# Error handling & observability

- [x] Error vocabulary: bring the code to the errors.md policy
  Done 2026-08-23 in one breaking pass (policy + what changed: docs/agents/errors.md). The six backend sentinel sets collapsed into login.ErrNoAttempt / register.ErrNoPendingRegistration, ErrNoCipher merged into service/cipher, messages normalized, store failures log at Error; verificationcode gained Consume (ErrCodeMismatch/ErrNoCode over a three-state CodeStore Outcome — the prerequisite for the email-change engine and password reset), throttle.Allow returns retry-after. The old "add ErrInvalidCredentials/ErrTOTPRequired/ErrAccountLocked" scope was rejected — see the policy's Rejected section.
- [ ] No audit trail or event hooks
  No mechanism to log "user X logged in", "2FA failed", "recovery code consumed". An EventListener/callback interface would let consumers plug in logging/alerting without modifying the library.

# Construction & validation

- [ ] Inconsistent constructor patterns (partially addressed)
  basicauth and the services use New/NewService now. Still open: login.Flow and register.Flow are bare structs validated lazily by check(), so a misconfiguration surfaces at the first request rather than at construction.

# Design & coupling

- [ ] loginflow.AttemptStore leaks HTTP concerns
  Set/Clear take *http.Request and http.ResponseWriter that the memory and DB implementations ignore — the interface is shaped by the cookie implementation, not the domain. register.PendingStore repeats the shape; redesign both together.

# Flows to build

- [ ] Pending email change engine
  The store exists (flow/emailchange: contract + store/{memory,db} + storetest). Missing is the engine: a multi-step request → verify → apply composing verificationcode, so nobody hand-rolls the code hashing.
- [ ] Password reset / account recovery flow
  Recovery codes exist but there is no email-based password reset. Proposed as flow/passwordreset composing verificationcode (the code) + service/password (the new hash) — a flow, not a service.

# Placement & structure

- [x] rename package to userauth
  Already true since the initial import: module github.com/go-bumbu/userauth, root package userauth.
- [ ] flow/register/invite → service/invite?
  Already Service + Store + Opts with two backends, i.e. service-shaped; nested only because registration is its single consumer. Move it when a second consumer appears (an admin UI issuing invites, or a second flow) — not before.

# Food for thought

- [ ] one user implementation with several storage/retrieval interfaces, instead of several user implementations
- [ ] reintriduce static users
