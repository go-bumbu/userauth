# Errors — when to export, where they live, what never becomes one

Policy adopted 2026-08-23, distilled from the 2026-04-03 review item "error
types are too coarse" (TODO.md) — whose proposed fix was largely rejected; see
**Rejected** below. Read this before exporting, matching, or renaming any
error. The code was brought to compliance the same day; **What changed** at
the bottom records the consolidation.

Related: [architecture.md](architecture.md) (design principles),
[loginflow.md](loginflow.md) (the enumeration-safety invariant this policy
protects).

## The governing rule

**Every exported sentinel is API.** Adding one later is non-breaking; removing
or re-homing one is breaking. So export the minimum, and add only under
evidence — a real call site that branches on it — never speculatively.

## Three tiers — every failure is exactly one of these

1. **Values, not errors** — login-facing credential outcomes.
   Verifiers return `(false, nil)` for a wrong credential; `login.Flow`
   returns a uniform `Result{OK:false}` for unknown user, disabled user, wrong
   code, method not offered, and throttle denial alike. This uniformity is a
   **security property** (enumeration safety, documented in `flow/login`), not
   a style choice — no "richer" error may erode it.
2. **Sentinels** — exported only when a consumer acts differently on it
   (e.g. `user.ErrLoginIDTaken` → 409; `password.ErrUnusableHash` → log a
   broken record instead of a silent failed login). One concept, one sentinel,
   owned by the package that owns the contract.
3. **Wrapped internal failure** — everything else:
   `fmt.Errorf("pkg: context: %w", err)`, rendered as 5xx, never matched.

## Placement: a sentinel lives with the contract, never in a backend

The package that declares the interface declares its sentinels (the same
consumer-side rule as the interfaces themselves). Backends return the owning
package's sentinel and wrap for detail:

```go
return login.Attempt{}, fmt.Errorf("%w: expired", login.ErrNoAttempt)
```

Identity (`errors.Is`) is for matching; the message carries the detail for
logs. A backend-local sentinel means swapping `store/memory` for `store/db`
silently breaks a consumer's `errors.Is` — the exact bug the six duplicated
backend sentinel sets caused before the 2026-08-23 consolidation.

## Collapse by user action, split by consumer need

Distinctions whose user action is identical collapse into one sentinel. The
precedent is `emailchange.ErrNoPendingChange`, which folds absent and expired
together with the reason in its doc comment ("distinguishing them would only
invite a caller to try"). Split only for a concrete consumer that must branch,
and record the why in the doc comment the way `emailchange` does.

Applied to one-time codes, the actionable cut is **not** expired-vs-invalid
but *retry the same code* vs *request a new one*: `ErrCodeMismatch` (typo, the
code is still live) vs `ErrNoCode` (never issued / expired / attempts
exhausted). That pair is the `verificationcode.Consume` surface for
authenticated self-service flows (email change engine, password reset); the
login-facing `Verify` stays a collapsed bool per tier 1.

## Data travels as values, not inside errors

When a condition carries data, return the data: `throttle.Backoff.Allow`
returns a retry-after duration, it does not become `ErrAccountLocked`.
Login-path callers drop it (tier 1); self-service transports may surface it.
No structured error types until an error must both carry data *and* be
matched across a package boundary — which has not happened.

## Identity is API, messages are not

Consumers match with `errors.Is`; message strings may change in any release.
Format: `"pkg: lowercase message"`, package prefix matching the import name.

## The checklist — before exporting any error

1. Does a real consumer branch on it? → no: don't export (tier 3).
2. Does it leak account or credential existence at a login-facing seam?
   → yes: it's a value (tier 1).
3. Does the contract-owning package already have an equivalent? → reuse, wrap.
4. Could it be a return value instead? → then it is one.

## Rejected (do not re-add — each was proposed and refused 2026-08-23)

- **`ErrInvalidCredentials`** — violates tier 1 at the flow seam; at the
  verifier seam `(false, nil)` already says it.
- **`ErrTOTPRequired`** — `login.Result.Next []string` already expresses
  "more factors needed", generically for any factor.
- **`ErrAccountLocked`** — a throttle denial is deliberately
  indistinguishable from a credential failure at login (tier 1); the honest
  gap is the discarded retry-after, which is a value.
- **A generic root `userauth.ErrNotFound`** wrapped by every domain's
  not-found — cross-domain `errors.Is` matching mistakes a wrapped inner
  not-found for the outer one, and no consumer handles "any not-found"
  uniformly. Per-domain sentinels stay per-domain. Revisit only if a generic
  admin/API layer over the services materialises.

## What changed — the 2026-08-23 consolidation (breaking)

The pass that brought the code to this policy, for consumers upgrading past
it:

- **Backend sentinels are gone.** `ErrAttemptNotFound`/`ErrAttemptExpired`
  (declared three times across `flow/login/attemptstore/{memory,cookie,db}`,
  plus the cookie store's `ErrUserIDMismatch`) collapsed into
  `login.ErrNoAttempt`; `ErrRegistrationNotFound`/`ErrRegistrationExpired`/
  `ErrLoginIDMismatch` across `flow/register/pendingstore/{memory,cookie,db}`
  collapsed into `register.ErrNoPendingRegistration`. Backends wrap the
  detail; match with `errors.Is` against the contract sentinel.
- **`ErrNoCipher` merged.** `totp.ErrNoCipher` and `pat.ErrNoCipher` are gone;
  the one sentinel is `cipher.ErrNoCipher` (`service/cipher`).
- **`CodeStore.ConsumeCode` returns `(Outcome, error)`** instead of a
  collapsed bool (`Consumed`/`Mismatch`/`NoCode`; zero value `NoCode`), and
  `verificationcode.Service` gained `Consume` with
  `ErrCodeMismatch`/`ErrNoCode`. `Verify`'s signature is unchanged.
- **`throttle.Backoff.Allow` returns `(ok, retryAfter, err)`**; the delay it
  used to discard is now available. `login.ThrottleGuard`, the login verifier
  throttle and `basicauth` drop it deliberately (tier 1).
- **Message prefixes normalized** to `"pkg: message"` (`pat`, `invite`, root
  `userauth` errors). Identity unchanged — only strings moved, which are not
  API (see above).
- **Log-level fix:** `login.Flow.loadAttempt` and `register.Flow` now log
  expected misses at Debug and real store failures at Error.
