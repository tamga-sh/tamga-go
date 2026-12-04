# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`tamga-go` is the official Go SDK for Tamga (license activation, offline verification, machine
fleet management). Single module, flat top-level `tamga` package — import path equals module
path (`github.com/tamga-sh/tamga-go`, no `pkg/` nesting). The protocol source of truth is the
Tamga API protocol specification — every field name, endpoint path, and enum value in this SDK
is transcribed from it, not paraphrased. Where it disagrees with anything else, it reflects
actual runtime behavior and wins.

**Current state: feature-complete and released (latest: `v1.2.0`).** Client/transport, license
validate/check-in, machine/component/process management + heartbeats, machine and policy reads,
the auto-update check, the health probe, entitlements, error model, policy enums,
license/machine checkout crypto, offline proof, HTTP 429 retry/backoff, docs/examples, and
CI/release automation are all implemented and tested.

Resource/relationship IDs are plain Go `string`s throughout, not a dedicated UUID type — see
`license.go`'s `License` doc comment for why (this repo's single-external-dependency constraint
on `golang.org/x/crypto`).

## Architecture

```
tamga-go/
├── go.mod                     # module github.com/tamga-sh/tamga-go, go 1.26.0
├── go.sum
├── doc.go                      # package doc comment + file map
├── client.go                   # Client struct, functional options, 429 retry/backoff
├── transport.go                # AuthTransport + 5 concrete transports
├── license.go                  # License resource, Validate*/CheckIn, Scope
├── machine.go                  # Machine/Component/Process CRUD + heartbeats
├── machine_read.go             # Machine get/list/update, fingerprint lookup, re-activation
├── process_read.go             # Machine process listing, process delete, scheduler disposal
├── validation.go               # ValidationCode string enum (24 values)
├── entitlement.go              # Entitlement resource, HasEntitlement + cache
├── policy.go                   # LicenseScheme/OverageStrategy/heartbeat enums
├── policy_read.go              # Policy/license reads + policy-derived heartbeat window
├── release.go                  # Release resource + auto-update check
├── health.go                   # Unauthenticated /v1/health probe
├── checkout_license.go         # .lic parse/verify — Ed25519 + HKDF AES key, format v2
├── checkout_machine.go         # .machine parse/verify — multi-scheme + HKDF, format v2
├── signing_key.go              # signing-keys resource, KeyID(kid) derivation, SigningKeySet
├── checkout_key_set.go         # VerifyWithKeySet for both file types — survives key rotation
├── proof.go                    # offline proof generate/verify — byte-exact RSA
├── errors.go                   # JSON:API Error/ErrorResponse, APIError Is/As
│
├── internal/crypto/            # not importable outside this module
│   ├── ed25519.go, rsa.go, ecdsa.go, aesgcm.go   # stdlib wrappers
│   └── hkdf.go                                   # golang.org/x/crypto/hkdf wrapper —
│                                                 # both license- and machine-file keys
│
├── *_test.go                    # co-located per Go convention, one per root file
├── internal/crypto/*_test.go
├── testdata/                    # fixtures land alongside real implementation
│
├── .golangci.yml, justfile
├── README.md / CONTRIBUTING.md / LICENSE
├── release-please-config.json / .release-please-manifest.json
└── .github/workflows/ci.yml, release.yml, dependabot.yml
```

**Why `internal/crypto/` and not root-level crypto helpers:** none of these primitives are meant
to be part of the public API — a consumer calls `LicenseFile.Verify()`, never a primitive
directly. Go's `internal/` import restriction enforces that boundary at compile time.

## Dev Commands

```bash
just test    # go test ./ ./internal/... -race -cover (excludes examples/, which has no tests)
just lint    # golangci-lint run ./...
just fmt     # gofmt -l -w . && goimports -w .
just build   # go build ./...
just check   # fmt-check + lint + test — run before opening a PR
```

**`just check` is weaker than CI.** CI additionally runs the full floor/stable × ubuntu/macos/
windows matrix (floor = the `go` directive, stable = newest stable Go, both under
`GOTOOLCHAIN=local`; `-race` only on the ubuntu leg) and gates on `go-test-coverage@v2
-fail-under=80` reading `coverage.out` — a locally green `just check` does not guarantee CI is
green if you've only run one Go version or skipped `-race`.

**First-time setup**: `go mod download` — no external services, no Docker, no database. This SDK
is a pure HTTP client library; it never talks to anything but the Tamga API it's configured
against (and in tests, an `httptest.Server`).

## GOTCHAS

Pulled from the Tamga API protocol specification's "Known Server-Side Gaps" section — only the
items that actually constrain this repo's scope are listed; several gaps there are
server-internal (analytics storage, edition gating) and don't apply to any SDK.

- **The auto-update/release-checking endpoint works and is now wrapped** (`release.go`,
  `CheckUpgrade`). Four **required** query params: `product` (the product UUID, not its code),
  `platform`, `filetype` (one word, not a filename), `version`; optional `channel` (omitting it
  matches **every** channel including alpha/dev) and `constraint` (omitting it means
  patch-only). The `204` carries **two** meanings the server deliberately refuses to
  distinguish — "no newer release" and "a newer release exists but this licence is not entitled
  to it" — so `CheckUpgrade` returns `(release, offered, error)` and its doc comment forbids
  reporting `offered == false` as "up to date". A suspended licence 403s before the 204 branch;
  an unknown product 404s; a malformed query yields a plain-text `400`, not JSON:API, which is
  why `UpgradeOptions.validate` refuses an incomplete query locally. `ReleaseAttributes` is
  camelCase (`productId`) **except** `created`/`updated`, which carry per-field renames that
  override the struct rule — derive any fixture from `releases/serializer.rs`, never from the Go
  struct tags.
- **Artifact read/download IS reachable under a licence key; this file used to say it was not.**
  The old entry claimed the download route was "blocked by a server-side permission gap (no role
  holds `artifact.download`)". That was true when measured and is false now: tamga-api's
  `e6d317b` added `artifact.read` and `artifact.download` to `Role::LicenseToken`
  (`authz/mod.rs:264-265`) and routed a real `download_artifact` handler. `artifact.go` wraps the
  three reachable routes. `artifact.create`/`update`/`delete` are still absent from that role, so
  create/update/delete/upload stay out of scope. Three things the wrapper has to get right:
  the download answers **`303`** to a presigned storage URL and the licence key must never
  follow it (`?redirect=false` plus a redirect-suppressing client — see `noRedirectClient`);
  `ArtifactAttributes` is camelCase **except** `created`/`updated`, exactly like
  `ReleaseAttributes`; and the handler runs `enforce_release_access` on top of the permission, so
  a `403` there can mean a CLOSED release rather than a bad token.
- **`CanonicalFingerprint` must never grow hardware-identifier reading.** (Hardware detection exists since the
  hardware-fingerprint feature, but as a separate API in `hardware_*.go` — `Detector`, per-OS readers, parsers —
  with its own vectors; the function below stays pure.) It is a pure function
  over caller-supplied labelled components (`fingerprint.go`). What identifies a machine is a
  product decision — a cloned VM template shares its serials, a container has none, a replaced
  motherboard changes them — and eight SDKs each guessing would disagree silently, which is
  double-billing rather than a visible failure. For the same reason values are **not**
  Unicode-normalised: NFC is a rule the eight ports cannot implement identically. Invalid input
  is an error, never a silent repair, because stripping a control character or deduplicating a
  repeated label maps two different inputs onto one seat — the exact bug the function exists to
  prevent. `testdata/fingerprint-vectors.json` is the cross-SDK vector set and was **not**
  generated by any SDK; do not regenerate it from this implementation.
- **Hardware detection is pinned by `testdata/hardware-vectors/`, not by this SDK.** The folder is a
  byte-for-byte copy of the contract's frozen `tamga-hw-v1` vectors (`PROVENANCE.md` has the manifest
  hash; `shasum -a 256 -c MANIFEST.sha256` verifies it). Every test in `hardware_vectors_test.go`
  iterates the files; never name a case inline, never edit or regenerate a vector here — a change
  needs a new scheme string and the owner. All text rules are ASCII-only and byte-based (no
  `strings.TrimSpace`/`ToLower`, no `unicode`, no regexp). `metadata.fingerprint` is reserved:
  `CreateMachine` stamps `{"scheme":"custom"}` and refuses a caller's own key. The two gosec G103
  findings in `hardware_windows.go` are the unavoidable pointer casts of two Windows calls; a
  file-scoped G103 exclusion for that one file in `.golangci.yml` is an owner decision of 2026-12-02
  (the file's comment records the reason and the condition to revisit). Do not widen it.
- **The server rates the fingerprint; the SDK only reads the rating** (`tamga-api` 0.5.2). A machine
  carries `FingerprintScheme`, `FingerprintSource`, `FingerprintStrength` and `FingerprintBelowMinimum`;
  a policy carries `FingerprintMinStrength`; `GET /machines` takes `filter[fingerprint_strength]` as ONE
  CSV value (`ListMachinesOptions.FingerprintStrengths`, empty sends nothing). `FingerprintStrength`
  (`fingerprint_strength.go`) is the **server's** upper-case spelling (`HARDWARE`, `HARDWARE_WEAK`,
  `OS_INSTALL`, `CUSTOM`, `UNREPORTED`), not `Strength` (the lower-case label this SDK *claims* in
  `metadata.fingerprint`; the server ignores that claim and rates from the source). It is a plain string
  type like `HeartbeatStatus`/`ValidationCode`, so an unknown level keeps its string and never breaks
  decoding; there is no ordering on purpose, `FingerprintBelowMinimum` is the server's verdict against the
  policy's *current* minimum and only flags, never refuses. An older server and a `.machine` issued before
  it omit all of these: `MachineAttributes.UnmarshalJSON` defaults the strength to `UNREPORTED` (scheme and
  source nil, flag false) and `PolicyAttributes.FingerprintMinStrength` is a pointer (nil = no minimum).
  Keep both: a bare string field would decode a missing strength to `""`. The proof and machine-file
  signatures cover the raw payload bytes (`MachinePayload.Raw`), not a re-marshalled
  `MachineAttributes`, so adding fields cannot change what verifies.
- **`GET /v1/health` must be sent with NO credential** (`health.go`, `Health`).
  `require_authentication` resolves the request's bearer *before* it consults the public-route
  list and propagates a resolution error either way, so a suspended/expired/policy-refused
  licence key 401s the one call whose purpose is to rule the credential out. Singleplayer — the
  server's **default** mode — takes the account id from config, so the lookup really runs there;
  multiplayer short-circuits harmlessly. It is also the only path built without the
  `/v1/accounts/{account_id}` prefix, and its body is flat, not JSON:API. Diagnostic value: if
  every call 403s with "The Host header does not match any configured host" while `Health`
  succeeds, the fault is the server's `TAMGA_ALLOWED_HOSTS`, not the caller's token.
- **`GET /policies/{id}` 403s under licence-key auth.** `policy.read` is not in the
  `LicenseToken` role's default permission set (`authz/mod.rs`). `GetLicensePolicy`
  (`GET /licenses/{id}/policy`, gated on `license.read`) returns the identical `policies`
  resource and is the one an embedded client must call. Both are exposed and each doc comment
  points at the other; don't "simplify" by deleting either.
- **Nothing server-side reaps a process row.** The reaper is dead code and `ProcessAttributes`
  has no heartbeat status, so a `CreateProcess` row lives until a client deletes it and keeps
  counting against `policy.max_processes`. `DeleteProcess` and
  `(*ProcessHeartbeatScheduler).Dispose` are the only cleanup — pair every create with one.
- **429 handling already ships — extend it, don't re-invent it.** `client.go`'s `do()` retries a
  throttled request transparently: `parseRetryAfter` reads `Retry-After` as delta-seconds,
  `retryDelay` caps it at 60s and otherwise falls back to jittered exponential backoff, and
  `isRetryable` scopes auto-retry to `GET` plus the safe `POST` actions in
  `retryablePOSTSuffixes` (`validate`, `validate-key`, `check-in`, `check-out`, `ping`,
  `ping-heartbeat`, `reset-heartbeat`). Creates are deliberately excluded — retrying
  `POST /machines` can burn a second seat. Budget is `DefaultMaxRetries` (3), overridable with
  `WithMaxRetries`; `0` hands the `*APIError` straight back to the caller. **`ping-heartbeat`
  must stay in that list**: it does not end in `/actions/ping` (that suffix is the *process*
  ping), the rate limiter buckets per route pattern so a whole fleet shares one bucket here, and
  a silently-dropped heartbeat drops the machine into `DEAD` rather than surfacing as a visible
  error (and gets it culled outright under a `require_heartbeat` policy).
- **A heartbeat loop must never stop on a `HeartbeatStatus` — state the rule that way, not as a
  rule about `DEAD`.** The only terminal signal is a **404 `NOT_FOUND` from the ping**
  (`ErrNotFound`); hang re-activation off that. A `Run` loop that returns or short-circuits on
  any status is a bug, not a safety feature. Do not reintroduce "re-activate rather than retry
  ping" guidance anywhere in this repo.
- **`DEAD` is route-dependent. Never write that a ping can return it — and never write that it
  is unreachable from this SDK either.** Both errors have shipped here; the second replaced the
  first. `ping-heartbeat` writes `last_heartbeat_at = NOW()` and *then* derives the status from
  that same timestamp, so its response is always `ALIVE`/`RESURRECTED`; `reset-heartbeat` nulls
  the column and `POST /machines` never sets it, so both answer `NOT_STARTED`. So: no
  `case DEAD` branch hung off a heartbeat tick (dead code), and `machine_test.go`'s three
  consecutive `DEAD` responses are a **fixture** proving the loop tolerates an unexpected status
  — not a claim the server produces them on that route. But `DEAD` **does** reach callers here,
  through five routes: `GetMachine`, `ListMachines`, `CheckOutMachine` → `MachineFile.Verify` →
  `MachinePayload.Data`, `GenerateOfflineProof`'s returned `*Machine`, and `UpdateMachine`. The
  first four resolve the machine by *reading* a row and join `policies`, so their
  `heartbeat_status`/`next_heartbeat_at` use the policy's real window instead of the 600s
  fallback. `UpdateMachine` (`PATCH`) is the counterexample that stops this being restated as a
  write-vs-read rule: it is a write, but it touches none of the heartbeat columns, so it judges
  an untouched timestamp and **can** say `DEAD` — and its `UPDATE … RETURNING` omits the
  `policies` join, so it lands on the fallback for both fields. The durable form of the rule is
  *whether the response was built off a `last_heartbeat_at` this same request just wrote*. This is **not** the "modeled but unreachable" class the ⛔ `ValidationCode` values
  below belong to — the `HEARTBEAT_DEAD` *validation code* is unreachable, the `DEAD` *heartbeat
  status* is not. Do **not** delete `HeartbeatDead` or `MachineAttributes.HeartbeatStatus`; both
  are live today on those two routes.
- **Wherever `DEAD` appears it reports staleness, never culling.**
  `Machine::heartbeat_status*` computes it from `last_heartbeat_at` versus the window and never
  reads `require_heartbeat`, so a stale machine reports `DEAD` *forever* with its row and its
  seat intact. The culling job early-returns unless the policy sets `require_heartbeat`, and that
  column **defaults to `FALSE`** — so on a default policy nothing is ever culled and
  `heartbeat_cull_strategy`/`heartbeat_resurrection_strategy` never take effect at all. A ping
  against a `DEAD` machine succeeds and revives it (bare `last_heartbeat_at = NOW()`, no
  resurrection check).
- **The heartbeat window is readable now — read it, don't hardcode 600s.**
  `HeartbeatIntervalForLicense` (or `GetLicensePolicy` + `PolicyAttributes.HeartbeatInterval`)
  returns the policy's own window / 3, ready for `NewHeartbeatScheduler`.
  `DefaultHeartbeatInterval` is still the 600s-fallback figure and is still wrong for any policy
  that sets a shorter `heartbeat_duration`. **Never** derive the interval from
  `MachineAttributes.NextHeartbeatAt`: `CreateMachine`/`PingHeartbeat`/`ResetHeartbeat`/
  `UpdateMachine` compute it against the 600s fallback while
  `GetMachine`/`ListMachines`/`CheckOutMachine`/`GenerateOfflineProof` compute it against the
  policy, and a caller holding a `Machine` cannot tell which it has — the route a scheduler
  naturally calls is the wrong one. `PolicyAttributes.EffectiveHeartbeatWindow` falls back for a
  non-positive `heartbeat_duration` (the column has no `CHECK`), and the server does not rescue
  it either — the cull job's `COALESCE(p.heartbeat_duration, 600)` replaces NULL only, so a
  stored `0` really is judged as a zero-length window that no ping rate can hold.
- **Heartbeat intervals are floored at one second, and the floor is not a panic guard.** All
  three clamps — `PolicyAttributes.HeartbeatInterval`, `NewHeartbeatScheduler`,
  `NewProcessHeartbeatScheduler` — raise any *positive* sub-second value to `minHeartbeatInterval`
  (1s); non-positive still means "use the default". Do **not** narrow this back to the old
  `interval <= 0` rule on the grounds that `time.NewTicker` only panics on non-positive values.
  That sorts inputs by whether the runtime rejects them, which is a fact about where a number came
  from, not about what it does: measured through `NewHeartbeatScheduler` against an `httptest`
  server, a 1ms interval issues **999** ping requests/second and a 1ns interval **8593**, while
  `0` — the one value the old guard caught — issues none. The range is reachable by ordinary
  mistake because the parameter is a `time.Duration` while `heartbeat_duration` counts whole
  *seconds*. The floor costs only the divisor's two-tolerable-losses promise, and it degrades
  gracefully (`heartbeat_duration` 3 → 2 losses, 2 → 1, 1 → 0 but still served) because the
  server's `num_seconds()` **truncates**, putting `DEAD` at `window+1` seconds and giving every
  window one free second. The single window the floor cannot hold is **`0`**, not `1`. Do not add
  a window-aware floor to chase it — a ~333ms ping would tie this SDK's request rate to that
  truncation, a server implementation artifact rather than a protocol guarantee. The standing
  caveat lives in `TestPolicyHeartbeatInterval_LossesTolerablePerWindow`'s comment: if the server
  ever compares sub-second, every row there loses one from its count and window `1` becomes a
  genuine boundary case.
- **Model all 24 `ValidationCode` values, but only 16 are reachable today** (`validation.go`
  already encodes this — see its doc comment for the exact split). Do not write example code or
  documentation implying `BANNED`, `HEARTBEAT_DEAD`, or the other ⛔ values can come back from a
  live call — they can't, yet. `ENTITLEMENTS_MISSING` and `FINGERPRINT_SCOPE_MISMATCH` are no
  longer in that set; both are reachable now.
- **`Scope.Entitlements` and `Scope.Fingerprint` ARE enforced; `Scope.Version`/`Checksum` are
  worse than ignored.** Entitlements takes entitlement **codes** (not the UUIDs attach/detach
  use), compared case-insensitively and de-duplicated, satisfied by direct *or* policy-inherited
  rows; an empty slice asserts nothing. Fingerprint matches any machine on the license
  regardless of heartbeat status. Version/Checksum, however, make the server reject the entire
  validate call with `422 SCOPE_NOT_SUPPORTED` before validation runs — `Scope.MarshalJSON`
  therefore drops both, and they are kept on the struct for source compatibility only. Do not
  re-add them to the serializer.
- **Auth IS enforced, and license-key auth is off by default.** The policy's
  `authentication_strategy` column defaults to `TOKEN`, and a raw license key is only accepted
  under `LICENSE` or `MIXED` — otherwise every request 401s with `LICENSE_NOT_ALLOWED`
  (`ErrLicenseNotAllowed`). Treat that as a configuration precondition, not a retryable failure.
  Two sibling 401s come from the same gate: `LICENSE_SUSPENDED`, and `LICENSE_EXPIRED` (only
  under the `REVOKE_ACCESS` expiration strategy — the other three still authenticate and report
  `EXPIRED` from a validate call instead). A license key also authenticates as a narrower role
  than a bearer token: `ResetHeartbeat` and `GenerateOfflineProof` are **role**-gated above it
  and return 403 unconditionally.
- **Machine `memory`/`disk` are MEGABYTES, not bytes.** Both the resource attributes and
  `CreateMachineOptions`. Reporting 16 GiB as `17179869184` instead of `16384` inflates the
  license's `machines_memory_count` by 1048576× and trips `MEMORY_LIMIT_EXCEEDED` on the next
  activation against that license.
- **`GET /licenses/{id}/entitlements` cannot be paginated.** The listing unions direct and
  policy-inherited rows, so the server accepts `page[after]` for wire compatibility and ignores
  it — looping "until the page is short" never terminates. `ListEntitlements` therefore never
  sends `page[after]` and always returns `NextCursor == nil`; a license with >100 effective
  entitlements cannot be enumerated in full, so `HasEntitlement`'s `false` is only authoritative
  below that ceiling. `/machines/{id}/components` is different — keyset pagination genuinely
  works there, don't "fix" it to match.
- **`GET /machines` is OFFSET-paginated; its own sub-collections are keyset.** It returns
  `meta.page{number,size,total,totalPages}` (`MachinePage.Page`) and takes
  `page[number]`/`page[size]`; `/machines/{id}/components` and `/machines/{id}/processes` take a
  bare `limit` + `page[after]` and return no `meta` at all. That disagreement is real server
  behaviour — do not unify the two shapes in either direction.
- **`GET /machines` has NO filter on the fingerprint VALUE.** `ListMachinesFilters` accepts
  `filter[license|owner|group|platform]` plus `filter[fingerprint_strength]` (the server's
  *rating*, not the value; see the provenance bullet); `filter[q]` is a case-insensitive
  `%term%` ILIKE across name/hostname/fingerprint, trimmed and truncated to 200 chars.
  `FindMachineByFingerprint` therefore narrows with `filter[q]` and then compares for exact
  equality client-side — containment is a strict superset of equality, so the pair can miss a
  machine but can never return the wrong one. **Keep that search scoped to the caller's own
  licence.** All three uniqueness strategies include the caller's own rows, so a genuine
  re-activation is found licence-scoped under all three; widening to the account adds only the
  cross-licence seat-sharing case the wider strategies exist to refuse (adopting that row would
  attach the caller to a seat its licence does not own). `ActivateMachineIdempotent` re-raises
  the 409 for that case instead of resolving it.
- **Both list routes default to 25 rows when no `limit` is sent**, with no page metadata and no
  links to reveal the truncation. `ListComponents`/`ListEntitlements` send an explicit
  `limit=100` (`serverMaxPageLimit`) when `ListOptions.Limit` is unset.
- **`QuickValidate` skips its `last_validated_at` write when the request carries `Origin`**, and
  the response is identical either way. This SDK never sets `Origin`, but a proxy can; if the
  write must be guaranteed, use `ValidateByID`, whose POST route has no `Origin` branch.
- **Policy `overage_strategy`/`heartbeat_resurrection_strategy` defaults are not real enum
  values.** Freshly created policies default to `"DENY_ACCESS"` / `"NO_RESURRECTION"` — neither
  matches a real `OverageStrategy`/`HeartbeatResurrectionStrategy` variant. The
  `EffectiveOverageStrategy`/`EffectiveResurrectionStrategy` helpers (`policy.go`, once
  implemented) must fall back to `NO_OVERAGE`/`NO_REVIVE` for these, matching server behavior —
  do not surface the raw string as if it meant "deny everything," which is what the field name
  implies and is not what actually happens.
- **`kid` hashes the base64 STRING, not the decoded key bytes.** `key_id`
  (`shared/crypto/license_file.rs:70`) digests the stored base64 `&str` and keeps the first 8
  bytes as lowercase hex. Decoding first is the natural assumption and it is wrong — it yields
  an id matching nothing the server emits, and every rotation-aware verification then reports
  authentic files as signed by an unknown key. `testdata/signing-key-ids.json` (generated by an
  independent SHA-256 implementation, **not** by any SDK) pins both the correct value and the
  wrong one for the same key; `signing_key_test.go` asserts against both, because the positive
  vector alone cannot tell a correct port from a lucky one.
- **`GET /signing-keys` 403s under licence-key auth.** It authorizes on `account.read`, which is
  not in the `LicenseToken` role's permission set (`authz/mod.rs`) — same shape as
  `GET /policies/{id}`, but unlike that one there is **no** equivalent route reachable through a
  permission the role does hold. An embedded client must pin public keys in its binary
  (`NewSigningKeySetFromPublicKeys`) or proxy the call through its own backend.
- **A `.machine` file's `kid` names the account's Ed25519 key whatever scheme signed it.**
  `check_out_machine.rs:127` derives the claim from `account.ed25519_public_key` unconditionally,
  while `:86-99` picks the *signing* key by scheme. So an RSA/ECDSA machine file carries a real
  `kid` pointing at a published key that cannot possibly verify it — looking that key up would
  report an authentic file as forged. `(*MachineFile).VerifyWithKeySet` therefore refuses any
  scheme but `Ed25519Sign` up front with `ErrNoUsableSigningKey`. Those keys are never published
  and never rotated (`rotate_ed25519` is the only rotation), so the rotation defect cannot arise
  for them anyway. The regenerated fixture set in `testdata/server-machine-file-fixtures/` shows
  it: the RSA and ECDSA entries' `kid` is the account's Ed25519 key id, which differs from
  `KeyID(public_key_b64)` of their own scheme key; only the Ed25519 entries pin the hash rule
  (`signing_key_test.go`).
- **Signed validation responses (RFC 9421 subset, Ed25519) ARE implemented** —
  `response_signing.go`, `WithResponseSigning`. The server contract is the 2026-11 hardening
  contract (Part A5, revised 2026-12-01 to bind the request body): the `Signature-Input` form is
  chosen by whether this client sent a body (5-component with a sixth base line
  `"content-digest";req` recomputed from the exact request bytes, or the 4-component form for
  GET quick-validate), the verification order and the 11 golden vectors in
  `testdata/hardening-vectors/` (byte-identical copies of the cross-SDK set, not generated by
  this SDK) are binding. The old note that no response is ever signed was true
  before that contract and is now wrong; do not delete the feature on its strength.
- **Trust anchor.** Offline verification trusts whatever key set it is handed. An app installed
  on a customer's machine must use `NewSigningKeySetFromPublicKeys` with keys compiled into the
  build and must never merge keys fetched with `GetSigningKeySet`/`ListSigningKeys` into it.
  Never write docs presenting "pinned" and "fetched" as equivalent, and never add "on
  `UnknownSigningKey`, fetch again" advice for client apps.
- **Offline checks are layered and the order is fixed** (`checkout_license.go::payloadFrom`):
  signature, encryption requirement, decrypt, payload shape, plain-key compare, product/policy,
  exp/iat, license state, entitlements (exact, case-sensitive). Product/policy come BEFORE
  exp/state so an expired file of another product never reaches a grace-period handler.
  `QuickValidate` is flat and not product-bound (it is not rerouted for a pinned client); the
  scope assertion fails closed on 2xx replies; `ActivateMachine` keeps the machine on
  `HEARTBEAT_NOT_STARTED` and rolls back on every other non-VALID verdict. Plain `.machine` files are bound to a machine
  only by the fingerprint compare. `license_id` and `policy_id`
  are REQUIRED on every verified `.machine` at every entry point (absent => `ErrInvalidPayload`;
  the server has signed both since 2026-09-06). There is no seam that skips the requirement: the
  server fixtures now carry the ids, and the public-API tests for absent ids use files from the
  test signer (`machine_ids_test.go`).
- **Redirects and body size.** Every API response is size-capped (`http_hardening.go`) and API
  calls refuse redirects to another host or from https to http; the artifact download path keeps
  its own `noRedirectClient`/credential-free fetch.
- **Do not implement a `Tamga-Environment` request header.** Planned EE feature; no server code
  path reads it yet.

## Critical Dependency Notes

**stdlib covers every cryptographic scheme this SDK verifies except HKDF.** `crypto/ed25519`,
`crypto/rsa`, `crypto/ecdsa`, and `crypto/cipher`+`crypto/aes` are all sufficient for the
Ed25519/RSA-PKCS1/RSA-PSS/ECDSA-P256/AES-256-GCM surface in `checkout_license.go`,
`checkout_machine.go`, and `proof.go`. Only HKDF — which derives *both* the license-file and the
machine-file AES key (`internal/crypto/hkdf.go`) — has no stdlib implementation, so
`golang.org/x/crypto/hkdf` is the only dependency of the *crypto* surface. Hardware-fingerprint
detection adds two, both low-level bindings and nothing else: `golang.org/x/sys` (Windows
syscalls/registry; the official Go project) and `github.com/ebitengine/purego` (macOS IOKit without
cgo, so `CGO_ENABLED=0` cross-builds work; Apache-2.0). Never add an all-in-one device-id library
(gopsutil, ghw, machineid): they spawn processes or return OS-install ids. Do not add a second dependency for a primitive stdlib already covers; if a future
change seems to need one, that's a signal to re-check whether stdlib already has it under a
name that isn't obvious (e.g. `crypto/subtle` for constant-time comparisons).

`golang.org/x/crypto` is at **v0.59.0** (released; its `go` directive is 1.26.0, which is this
module's floor — Go 1.25 is end-of-life upstream). v0.59.0 clears GO-2026-6355 and GO-2026-6354
(`x/crypto/ssh`) and GO-2026-5932 (`openpgp`, whose fix first appeared as the pseudo-version
v0.58.1-0.20261009181718-2f1f834330b2 and is in v0.59.0), as `govulncheck` confirms. The SDK
imports only `hkdf`. A bump past a version whose `go` directive exceeds the module's raises every
consumer's minimum Go version: decide it deliberately, never as a routine Dependabot merge. The
`toolchain` line in `go.mod` pins the patch toolchain CI and local builds use for stdlib fixes; it
does not affect consumers.

For context on how the sibling Tamga SDKs handle their own crypto dependency, each hand-written
SDK has made — or will make — its own explicit, documented exception here rather than reaching
for the ecosystem default: `tamga-rust`/`tamga-c` use `aws-lc-rs` (the `rsa` crate is banned in
that repo — RUSTSEC-2023-0071, an unpatched Marvin timing attack); `tamga-js` uses
`@noble/curves` + `@noble/hashes` for an audited, zero-dependency-tree pure-JS implementation
rather than Node's `crypto` module (which lacks Ed25519 PSS/some scheme coverage in older
runtimes); `tamga-dotnet` is expected to carry an `NSec.Cryptography` exception rather than
`System.Security.Cryptography` for the same class of gap-coverage reason. Go's own stdlib being
sufficient here — minus HKDF — is this repo's version of that same design conversation; it just
resolves differently because Go ships more of the relevant primitives natively than the other
runtimes do. The takeaway that generalizes across all of them: don't assume a language's
"default" crypto library covers this SDK family's full scheme list — verify per algorithm before
committing to it, the way this file's own note on `golang.org/x/crypto` pinning above does.

## Testing

- Coverage gate: **80%**, enforced by CI via `vladopajic/go-test-coverage@v2
  -fail-under=80` reading `go test -coverprofile=coverage.out -covermode=atomic`. Run the same
  locally with `just test` (add `-coverprofile=coverage.out` manually to inspect the exact
  number `just test`'s plain `-cover` summary doesn't show).
- Table-driven tests are the house style (see `~/.claude/rules/testing.md` / `ecc:golang-testing`
  — RED/GREEN/REFACTOR, write the test before the implementation).
- **Never generate a `.machine` fixture in this repo.** `testdata/server-machine-file-fixtures/`
  holds certificates produced by the tamga-api server's own encoder and serializer (the
  regenerated set of 2026-12-01; provenance README at
  `docs/plans/2026-11-30-security-hardening/vectors/machine-files/README.md` in the workspace
  root), with a `manifest.json` giving each one's `alg`, `scheme`, `public_key_b64`, `kid`,
  `license_key`, `fingerprint`, `machine_id`, `license_id`, `policy_id` and `expired` flag. Copy a
  regenerated set over as a WHOLE (files + manifest): every scheme group has its own keys. `machine_file_v2_test.go` **iterates that manifest** rather
  than naming files, so dropping a new fixture into the directory extends coverage with no code
  change — and that is the only supported way to add one. A self-generated fixture proves
  nothing: it reproduces whatever the verifier believes, which is exactly how the M1/M2/M3
  machine-file defects stayed green here for two years while nothing the server emitted could
  be opened. `testdata/pre_v2_selfgenerated_*.machine` are the retired self-generated files,
  kept only as negative fixtures for the `+v2` rule.
  Because the "valid" fixtures carry a real `exp` an hour after they were minted, the suite
  drives `MachineFile.Now` explicitly instead of relying on the wall clock — each fixture's own
  `meta.iat` (`atIssue`) when expiry is not what is under test, an `exp`-relative timestamp when
  it is. The "expired" fixtures have `exp` an hour BEFORE `iat`, so at `iat` they must come back
  as `*ExpiredError` (see `verifyFixtureAtIssue`).
- `checkout_license_test.go`, `checkout_machine_test.go`, and `proof_test.go` each carry a
  **negative regression test that is more important than its happy-path counterpart**: a test
  that deliberately reintroduces that file's central bug (signing over decoded bytes instead
  of the base64 string; accepting `RSA_2048_JWT_RS256`; reconstructing the offline-proof JSON
  with a different field order) and asserts `Verify()` still rejects it. A green test suite that
  is missing these regression cases has not actually proven the verifier is correct — a
  self-authored fixture that repeats the same bug as the implementation will pass a naive
  round-trip test while silently accepting forged real-world files.
- Run one file: `go test -run TestX ./...` or scope by package: `go test ./internal/crypto/...`.

## Branch & Commit Convention

Branches: `feat/*`, `fix/*`, `chore/*`, `refactor/*`, `docs/*`
Commits: [Conventional Commits](https://www.conventionalcommits.org/) (`feat: …`, `fix: …`,
etc.) — `release-please` (`.github/workflows/release.yml`) derives version bumps and the
changelog directly from these, and for a Go module the resulting tag *is* the entire release
(no separate publish step).
