# userauth — What this library is for

`userauth` (module `github.com/go-bumbu/userauth`) is a Go library for user
authentication. It provides pluggable user stores, multiple auth strategies
(cookie sessions, basic auth, header auth), multi-factor authentication (TOTP,
recovery codes, email/SMS codes), and a delivery interface for verification
codes. It is consumed by applications like Persona.

The compacted implementation decisions live in [docs/agents/](docs/agents/) —
read the file that matches your task:

| Task | Read |
|---|---|
| Layering, interfaces, stores, sessions, hashing, design decisions | [docs/agents/architecture.md](docs/agents/architecture.md) |
| What each package does / where a package lives | [docs/agents/packages.md](docs/agents/packages.md) |
| Upgrading a consumer past the 2026-08-18 breaking changes | [docs/agents/migration-service-user.md](docs/agents/migration-service-user.md), [docs/agents/migration-modular-gorm-stores.md](docs/agents/migration-modular-gorm-stores.md) |
| Upgrading a consumer of the removed `preset` package (2026-08-23) | [docs/agents/migration-remove-preset.md](docs/agents/migration-remove-preset.md) |
| Upgrading a consumer of the removed `loginid` package (2026-08-23) | [docs/agents/migration-loginid-into-user.md](docs/agents/migration-loginid-into-user.md) |
| Session cookies tightened to `SameSite=Lax` (2026-08-23) | [docs/agents/migration-cookie-samesite.md](docs/agents/migration-cookie-samesite.md) |
| Delivered login codes now need a verified primary email (2026-08-23) | [docs/agents/migration-verified-code-recipient.md](docs/agents/migration-verified-code-recipient.md) |
| Anything under `flow/login/` (engine, policies, methods, attempt stores, JSON transport) | [docs/agents/loginflow.md](docs/agents/loginflow.md) |
| Exporting, matching, or adding errors — the error-handling policy | [docs/agents/errors.md](docs/agents/errors.md) |
| Upgrading a consumer past the 2026-08-23 error consolidation (removed sentinels, `ConsumeCode`/`Allow` signatures) | [docs/agents/errors.md](docs/agents/errors.md) — "What changed" |
| "Is X implemented?" — feature status and gaps | [docs/agents/features.md](docs/agents/features.md) |
| Writing/running tests, `make verify`, coverage, lint | [docs/agents/testing.md](docs/agents/testing.md) |
| Releases, tagging, versioning | [docs/agents/releasing.md](docs/agents/releasing.md) |

## Commands

```bash
go test ./...                    # run all tests
go test ./... -cover             # with coverage
go test ./service/user/...      # one subtree
go test ./... -run TestName      # single test
make lint                        # run golangci-lint
make verify                      # tests + lint + benchmark + license-check + coverage
make run-demo                    # run demo app on :8084
```

## Architecture

- **Core**: `userauth.go` — vocabulary only: domain types (`User`), capability interfaces (`UserGetter`, `TOTPGetter`, etc.), errors
- **Auth handlers**: `auth/` — per-request authentication: `cookieauth` (sessions + `LogoutHandler`), `basicauth`, `headerauth`, `chain`
- **Engines**: `flow/` — multi-step flows that establish credentials: `flow/login` (multi-factor login; attempt stores under `flow/login/attemptstore/`) and `flow/register` (registration; `pendingstore/`, `invite/`)
- **Users**: `service/user` — the identity lifecycle over a `user.Store` (`store/db` on GORM, `store/memory` for tests)
- **Credential services**: `service/` — `password` (cost, policy, verify, rehash-on-login), `verificationcode` (one-time codes + `Deliverer`), `totp` (enrolment + validation), `recoverycodes`, `pat` (personal access tokens), `throttle` (brute-force backoff), `cipher` (secret encryption); each owns policy and delegates persistence to its own store interface
- **Composition**: consumers wire the services directly — construct only what you use, and only those tables are created. The reference full wiring is `demo/setup`; the README carries the use-case recipes
- **Hashing**: `internal/hashutil/` — bcrypt, SHA-256, AES-256-GCM, numeric code generation
- **Local dependency**: `go.mod` has `replace` directive for sibling module `go-bumbu/http`

Placement rules: root = shared vocabulary; adapters live next to the interface
they implement; nest under a package only if it owns your interface; multi-step
= `flow/`, per-request = `auth/`. Full model in
[docs/agents/architecture.md](docs/agents/architecture.md).

### Key flows

- **Login with 2FA**: `login.Flow.Submit` verifies one factor per call, persisting progress in an `AttemptStore` until the `Policy` is satisfied, then creates the session; `flow/login/handlers.JSON` exposes this as POST login/verify/request-code endpoints
- **Session lifecycle** (`cookieauth.Manager`): rolling expiry (1h default), absolute deadline (24h), write throttle (2min) to limit store writes

## Code Conventions

- **Interface-driven**: small interfaces defined at the consumer, not the implementer
- **Read/write split**: login uses read-only interfaces; configuration uses write interfaces
- **Transport-agnostic**: the `flow/login` engine operates on IDs/passwords/codes; HTTP lives in transports
- **Tests**: table-driven, `go-cmp` for comparisons

