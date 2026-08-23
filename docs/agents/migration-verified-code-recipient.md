# Delivered login codes require a verified primary email

Breaking behaviour change, 2026-08-23. `login.CodeMethod` no longer delivers a
one-time code to an address nobody has proven control of.

## What changed

`CodeMethod.recipient` used to resolve `user.PrimaryEmail`, falling back to
`user.LoginID`, and never consulted `PrimaryEmailVerified`. It now resolves
**only a verified primary email**, and there is no `LoginID` fallback. A user
without one gets no code: `Flow.Initiate` logs the skip at Debug and returns nil,
so the client sees exactly the response it saw before — the skip is
enumeration-safe, like the unknown-user and rate-limited cases.

The code is now also generated *after* the recipient is resolved. Previously a
user with no deliverable address still consumed a fresh code, which replaced any
live one and reset its attempt count.

## Why

The primary email was a credential-delivery channel with no proof requirement
behind it. Any path able to write an unverified address — `user.SetPrimaryEmail`
from a profile handler, or registration without an email check
(`flow/register/register.go` sets `EmailVerified` only when the email check ran) —
could redirect every future login and second-factor code for an account. With a
session-authenticated profile form and no re-authentication, a stolen cookie was
enough to turn a transient compromise into a durable credential.

## Do I need to change anything?

**Yes, if your users' addresses are unverified.** Codes stop being delivered
until the address is verified. Check for affected users:

```sql
-- Users with an unverified address:
SELECT COUNT(*) FROM user_models
WHERE primary_email <> '' AND primary_email_verified = 0;

-- Users with no address at all (relied on the removed LoginID fallback):
SELECT COUNT(*) FROM user_models
WHERE primary_email = '';
```

**If email is a user's only enrolled second factor, they cannot complete login
at all** until the address is verified or a `Recipient` hook is set. The flow
offers email as a required second factor (availability comes from
`service/secondfactor`, which knows nothing about verification), but delivery
resolves no recipient, so the login never reaches Done. This fail-closed
behaviour is deliberate and correct: making availability depend on verification
would be a second-factor bypass.

Options, in order of preference:

1. **Verify the addresses.** Until `flow/emailchange` ships (Phase 3 of the
   email-change design), `user.Service.SetPrimaryEmailVerified(userID, true)` is
   the manual route. Only do this for addresses you have independent grounds to
   trust.
2. **Backfill trust you already have.** If your addresses came from a source that
   already proved control (an IdP, a prior verified system), set the flag in a
   one-off migration.
3. **Restore the old behaviour explicitly**, accepting the risk, by supplying the
   `Recipient` hook — which is why the fallback was removed rather than made a
   flag:

   ```go
   login.CodeMethod{
       MethodID:  login.MethodEmail,
       Verifier:  codes,
       Issuer:    codes,
       Deliver:   deliverer,
       Recipient: func(u userauth.User) string { return u.LoginID },
   }
   ```

   Note that `EmailCodeMethod(codes, deliver)` does not set `Recipient`, so a
   consumer using that constructor must build the struct literally to opt out.

**If you keep the delivery address somewhere else entirely** (a phone number, a
messaging handle), you were already setting `Recipient` and nothing changes.

## Related

`demo/examples/profile/profile.go` now requires the current password to change an
email, because the same reasoning applies to any consumer's profile form. The
full design this is Phase 0 of is
`docs/superpowers/specs/2026-08-23-emailchange-engine-design.md`.
