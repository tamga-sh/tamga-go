# github.com/tamga-sh/tamga-go

[![CI](https://github.com/tamga-sh/tamga-go/actions/workflows/ci.yml/badge.svg)](https://github.com/tamga-sh/tamga-go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/tamga-sh/tamga-go.svg)](https://pkg.go.dev/github.com/tamga-sh/tamga-go)
[![coverage](https://codecov.io/gh/tamga-sh/tamga-go/branch/main/graph/badge.svg)](https://codecov.io/gh/tamga-sh/tamga-go)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Official Go SDK for Tamga. Integrate license activation, offline verification, and machine
management into your Go applications.

## Install

```bash
go get github.com/tamga-sh/tamga-go
```

The import path is the module path — there is no `pkg/` nesting, and the package name is
`tamga`:

```go
import "github.com/tamga-sh/tamga-go"
```

Requires Go 1.27 or newer (the `go` directive in `go.mod`): signatures are verified with the
standard library's `crypto/mldsa`, which first shipped in Go 1.27. The one external dependency is
`golang.org/x/crypto`, for HKDF.

## Upgrading to 1.7.0 (ML-DSA-87)

Tamga signs everything with **ML-DSA-87** (FIPS 204, the post-quantum lattice signature) and
nothing else, and this SDK now verifies only that. The Ed25519, RSA and ECDSA P-256 verifiers of
1.6.x are removed, not deprecated, and an old `alg`, proof or scheme is a verification error,
never a fallback. Upgrade the SDK together with the server release that moved to ML-DSA-87.

- **Go 1.27 or newer is required** (it was 1.26): `crypto/mldsa` is new in Go 1.27.
- **Embed the account's new ML-DSA-87 public key** in your application. Read it once from
  `GET /v1/accounts/{id}/signing-keys` (the `publicKey` of the `ml_dsa_87` entry, base64 of a
  2614-byte SPKI DER) and build the set with `NewSigningKeySetFromPublicKeys`, or pass the parsed
  `*mldsa.PublicKey` from `tamga.ParsePKIXPublicKey` to `Verify`. Your old Ed25519, RSA or P-256
  key verifies nothing any more.
- **Files, proofs and keys made before the server upgrade no longer verify.** Check out fresh
  `.lic` and `.machine` files after it; cached ones fail with `ErrUnsupportedAlgorithm`. Offline
  proofs are `v3.` only (`VerifyOfflineProofV3`, `OfflineProofResult.Proof`); `v1x0.` and `v2.`
  proofs and `meta.proof_v2` are gone.
- **Signed validation replies moved into the body.** `WithResponseSigning` asks with
  `Tamga-Accept-Signature: algorithm="ml-dsa-87"; nonce="…"`; a signed 2xx reply is
  `{"meta":{"signed":{…}}}` and the SDK hands you the verified inner body. The response no longer
  carries `Content-Digest` / `Signature-Input` / `Signature` headers.
- **Source changes:** `MachineFile.Verify`, `VerifyWithOptions`, `VerifyWithKeySet` and
  `VerifyWithKeySetOptions` no longer take a scheme argument. Public keys are `*mldsa.PublicKey`.
  New: `AlgBase64MLDSA87`, `AlgAES256GCMMLDSA87`, `SchemeMLDSA87Sign`, `ResolveScheme`,
  `LicenseScheme.Supported`, `KeyIDFromSPKI`, and `VerifyOfflineProofV3` with `ProofV3Prefix`,
  `ProofV3Expectation` and `ProofV3Payload` (the `ProofV2*` names). Removed: `AlgBase64Ed25519`,
  `AlgAES256GCMEd25519`, every other `Scheme*` constant, `VerifyOfflineProof`,
  `VerifyOfflineProofV2`, `ParseProof`, `ProofPrefix`, `OfflineProofResult.ProofV2`
  (`OfflineProofResult.Proof` now holds the `v3.` proof), `UnpublishedSigningKeyID` and
  `ErrSigningKeyNotPublished`. `KeyID` hashes the decoded SPKI DER with SHA-384.
- **One failure verdict for key sets.** When no key in the set verifies a file or proof,
  `VerifyWithKeySet` and `VerifyOfflineProofV3` return `ErrInvalidSignature` (its message lists the
  set's kids) and never decode the unverified payload. `ErrUnknownSigningKey` and
  `UnknownSigningKeyError` are removed; code that matched them should match
  `ErrInvalidSignature`. Signed validation replies verify only under a live key: a fetched key
  whose status is exactly `active` with no `retired` value, or a key you pinned with
  `NewSigningKeySetFromPublicKeys`. New: `ErrCertificateLabel`, returned when a certificate's `BEGIN`/`END` label is not
  the kind the parser expects.
- A policy or license `scheme` is `ML_DSA_87_SIGN` or null (null means the same). Reading one with
  any other value never fails; `tamga.ResolveScheme(scheme).Supported()` tells you whether it is
  one this SDK can verify.

### What is verified, and with which context

Every ML-DSA-87 signature is made and verified with a FIPS 204 **context string** that names the
format, so a signature made for one format never verifies as another. The context is chosen by the
function you call, never read from the file: `(*LicenseFile).Verify*` always uses the licence-file
context and `ParseLicenseFile` accepts only a `LICENSE FILE` label, and likewise for machine files,
so a genuine machine file handed to the licence-file verifier is rejected.

| Format | Context string | Verified by |
|---|---|---|
| `.lic` licence file | `tamga/license-file/v1` | `(*LicenseFile).Verify`, `VerifyWithOptions`, `VerifyWithKeySet[Options]` |
| `.machine` machine file | `tamga/machine-file/v1` | `(*MachineFile).Verify`, `VerifyWithOptions`, `VerifyWithKeySet[Options]` |
| `v3.` offline proof | `tamga/offline-proof/v3` | `VerifyOfflineProofV3` |
| signed validation reply | `tamga/validation-response/v1` | `WithResponseSigning` |

Public keys are a 2614-byte SPKI DER (the fixed 22-byte ML-DSA-87 prefix plus the 2592-byte raw
key), signatures exactly 4627 bytes, and a key's `kid` is the first 8 bytes of SHA-384 over its SPKI
DER in lower-case hex. A file's `alg` is not signed, so it is matched exactly against
`base64+ml-dsa-87` / `aes-256-gcm+ml-dsa-87` before any signature work.

## Quickstart

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/tamga-sh/tamga-go"
)

func main() {
	client, err := tamga.New("your-account-id", tamga.WithLicenseKey("YOUR-LICENSE-KEY"))
	if err != nil {
		log.Fatal(err)
	}

	// A license key is valid for whichever product issued it: always name yours.
	productID := "YOUR-PRODUCT-UUID"
	license, meta, err := client.ValidateByKeyWithScope(context.Background(), "YOUR-LICENSE-KEY",
		&tamga.Scope{Product: &productID})
	if err != nil {
		log.Fatal(err)
	}
	// A nil error is NOT a valid license — the verdict is in meta.
	if !meta.IsValid() {
		log.Fatalf("license not valid: %s (%s)", meta.Code, meta.Detail)
	}

	fmt.Printf("valid=%v code=%s license=%s\n", meta.Valid, meta.Code, license.ID)
}
```

Better still, pin the whole client to the product once with `tamga.WithProductID(productID)`:
every scoped validation then carries `scope.product`, and the client re-checks the reply's
`product_id` itself — failing **closed**: a reply for another product, or one that does not show
its product at all, is `valid=false` with `PRODUCT_SCOPE_MISMATCH` (likewise `POLICY_SCOPE_MISMATCH`
for a policy scope). A server that silently drops the scope therefore cannot pass another
product's license.

> **`QuickValidate` is not product-bound.** GET quick-validate takes no scope and replies with a
> flat `{ts, valid, detail, code}` that names no product, so neither the pin nor the scope
> assertion can apply to it. A pinned client, or any caller with a scope, must use `ValidateByID`.
> The SDK does not refuse the call — that is your choice to make.

Activating a machine is `ActivateMachine`, which creates the machine and then validates the
license. On **any** verdict other than `VALID` — over a limit, `SUSPENDED`, `EXPIRED`, another
product — it deletes the machine again and returns a `*tamga.ActivationRejectedError`; if that
cleanup delete fails, the failure is carried in `RollbackErr`, the error matches
`tamga.ErrActivationRollbackFailed`, and the delete's own error stays reachable through
`errors.Is`/`errors.As`. The one exception is `HEARTBEAT_NOT_STARTED`: a machine created a moment
ago cannot have pinged yet, so that verdict keeps the machine (check `meta.Code`) and you start
the heartbeat:

```go
machine, _, err := client.ActivateMachine(ctx, tamga.CreateMachineOptions{
	LicenseID:   license.ID,
	Fingerprint: "this-machine-fingerprint",
}, nil)
var rejected *tamga.ActivationRejectedError
if errors.As(err, &rejected) {
	log.Fatalf("activation refused: %s (%s); rollback error: %v", rejected.Code, rejected.Detail, rejected.RollbackErr)
}
if err != nil {
	log.Fatal(err)
}
fmt.Println(machine.ID, machine.Attributes.HeartbeatStatus)
```

Keep it alive with `NewHeartbeatScheduler(client, machine.ID, interval)` and
`(*HeartbeatScheduler).Run(ctx)`, which pings until the context is canceled. Size `interval`
from the policy rather than from `DefaultHeartbeatInterval`, which assumes the server's 600s
fallback window:

```go
interval, err := client.HeartbeatIntervalForLicense(ctx, license.ID)
if err != nil {
	interval = tamga.DefaultHeartbeatInterval // 600s fallback / 3
}
```

> **The loop must not stop on any `HeartbeatStatus`.** The only terminal signal from a ping is a
> **404 `NOT_FOUND`**, which means the row is gone — hang re-activation off
> `errors.Is(err, tamga.ErrNotFound)` and off nothing else. `Run` is written that way: it never
> inspects the status, and only context cancellation ends its loop.
>
> **`DEAD` is not reachable from the heartbeat routes.** `PingHeartbeat` writes
> `last_heartbeat_at = NOW()` and then derives the status from that same timestamp, so its
> response is always `ALIVE` or `RESURRECTED`; `ResetHeartbeat` and `CreateMachine` both answer
> `NOT_STARTED`. A `case DEAD` branch written against a ping is dead code. It **is** reachable
> from five routes — `GetMachine`, `ListMachines`, `CheckOutMachine` (on `MachinePayload.Data`,
> after `MachineFile.Verify`), `GenerateOfflineProof` (on the `*Machine` it returns) and
> `UpdateMachine` — so handle `DEAD` there. The durable rule is not write-versus-read but
> whether the response was built off a `last_heartbeat_at` the same request just wrote:
> `UpdateMachine` is a write that touches none of the heartbeat columns, which is exactly why it
> can report `DEAD`. Wherever it appears it means only that the last ping is
> older than the window, **not** that the machine was culled: the server never looks at the
> policy's `require_heartbeat` flag when computing it, and the culling job early-returns unless
> that flag is set — which it is **not**, by default. A machine can report `DEAD` forever with
> its row and its seat intact.
>
> ```go
> hbCtx, cancel := context.WithCancel(ctx)
> defer cancel()
> scheduler := tamga.NewHeartbeatScheduler(client, machine.ID, 0,
> 	tamga.WithHeartbeatOnTick(func(m *tamga.Machine, err error) {
> 		if errors.Is(err, tamga.ErrNotFound) {
> 			// The row is genuinely gone — this, and only this, is the
> 			// re-activation trigger.
> 			cancel()
> 			return
> 		}
> 		// Log m.Attributes.HeartbeatStatus if you like, but never branch
> 		// the loop on it — no status is a stop condition.
> 	}))
> go scheduler.Run(hbCtx)
> ```

`examples/` holds runnable programs for validation, check-in, license/machine file verification,
the machine lifecycle, entitlement checks and a [secure integration](#secure-integration-checklist)
— `go run ./examples/validate -h` to start.

## Secure integration checklist

An account has **one** ML-DSA-87 signing key set for **all** its products, so a license file of
product A verifies, signature and all, inside product B unless you say which product you are.
Every item below closes a gap that a default, minimal integration leaves open. The complete,
compiling program is [`examples/secure_integration`](examples/secure_integration/main.go).

1. **Embed the public key set; never fetch it at runtime** (trust anchor, below).
2. **Verify the pair** — `VerifyLicenseAndMachine` — with `WithExpectedProductID`,
   `WithRequireEncrypted`, `WithRequireExpiry` and a trusted clock.
3. **Pin the client to your product** — `WithProductID`, or `Scope.Product` on every call.
4. **Require signed validation replies** — `WithResponseSigning(keys, true)`.
5. **Gate features on signed data only** — the signed `entitlements` and `metadata`, never a
   JSON:API `included` block, which the signature does not cover.
6. **Use offline proofs v3** with a verifier nonce in the dataset and a `maxAge`.

```go
// 1. Trust anchor: keys compiled into the build, current and retired.
keys, err := tamga.NewSigningKeySetFromPublicKeys(currentPubKeyB64, previousPubKeyB64)
if err != nil {
	log.Fatal(err)
}

// 3 + 4. Product-pinned client; replies must carry a valid signature.
client, err := tamga.New(accountID,
	tamga.WithLicenseKey(licenseKey),
	tamga.WithProductID(productID),
	tamga.WithResponseSigning(keys, true),
)
if err != nil {
	log.Fatal(err)
}
_, meta, err := client.ValidateByKeyWithScope(ctx, licenseKey, &tamga.Scope{Fingerprint: &fingerprint})
if err != nil {
	log.Fatal(err) // includes RESPONSE_SIGNATURE_INVALID / _MISSING
}
if !meta.IsValid() { // a nil error is not a valid license
	log.Fatalf("not valid: %s", meta.Code)
}

// 2 + 5. Offline: both files, bound to each other, against the pinned keys.
pair, err := tamga.VerifyLicenseAndMachine(licPEM, machPEM, licenseKey, fingerprint, keys,
	tamga.WithExpectedProductID(productID),
	tamga.WithRequireEncrypted(),
	tamga.WithRequireExpiry(),
	tamga.WithRequiredEntitlements("export"),
	tamga.WithClock(trustedNow),
)
if err != nil {
	log.Fatal(err)
}
fmt.Println(pair.License.Payload.Data.Attributes.Entitlements)
```

Offline proofs (6) are shown under [Offline proofs](#offline-proofs).

**Trust anchor rule.** A key set fetched at runtime (`ListSigningKeys`, `GetSigningKeySet`) is
only trustworthy inside a backend **you** control. An application installed on a customer's
machine or site must verify only against keys compiled into its build, and must **never merge
fetched keys into that set**: doing so lets a rogue host, a TLS-intercepting proxy or an edited
config inject the attacker's own key and sign any license. Handle rotation by shipping the new
public key in a release *before* rotating, and keep retired keys in the set. The fetch methods
are unchanged and remain for vendor tooling.

**Bound the offline period yourself.** The server caps a file's `exp` at the license's own
expiry, but a perpetual license checked out without a `ttl` yields a file that never expires —
deliberately, so an on-premises site that cannot reach Tamga keeps its license for the whole
term. If you want a bounded offline window, request a `ttl` at checkout and verify with
`WithRequireExpiry`.

### Reads, cleanup and the rest of the surface

| Call | Route | Notes |
|---|---|---|
| `GetMachine(id)` | `GET /machines/{id}` | Joins the policy, so `HeartbeatStatus` and `NextHeartbeatAt` are real. Can report `DEAD`. |
| `ListMachines(opts)` | `GET /machines` | **Offset**-paginated (`MachinePage.Page`). Filters: license/owner/group/platform, the server's fingerprint rating (`FingerprintStrengths`), plus free-text `Query`. **No filter on the fingerprint value itself.** |
| `UpdateMachine(id, opts)` | `PATCH /machines/{id}` | Enveloped body. Omitted fields are unchanged and cannot be cleared to NULL. Heartbeat fields on the response use the 600s fallback. |
| `FindMachineByFingerprint(licenseID, fp)` | — | `filter[q]` narrowing plus a client-side exact match, scoped to one license. |
| `ActivateMachineIdempotent(opts, scope)` | — | `ActivateMachine`, but a `409 FINGERPRINT_TAKEN` is recovered into the existing machine instead of raised. |
| `ListMachineProcesses(id, opts)` | `GET /machines/{id}/processes` | Keyset, unlike its parent collection. |
| `DeleteProcess(id)` | `DELETE /processes/{id}` | The only cleanup there is — nothing reaps process rows server-side. |
| `GetLicense(id)` | `GET /licenses/{id}` | A read, not a verdict; does not touch `last_validated_at`. |
| `GetLicensePolicy(id)` | `GET /licenses/{id}/policy` | The policy read that works under a license key. |
| `GetPolicy(id)` | `GET /policies/{id}` | Needs `policy.read`; **403s under a license key**. |
| `HeartbeatIntervalForLicense(id)` | — | The policy's window / 3, ready for `NewHeartbeatScheduler`. |
| `CheckUpgrade(opts)` | `GET /releases/actions/upgrade` | Patch releases only unless `Constraint` is set; `offered == false` is **not** "up to date". |
| `ListReleases(opts)` | `GET /releases` | Offset pages. A license sees only the releases it may reach. |
| `GetRelease(id)` | `GET /releases/{id}` | One release. |
| `ListReleaseArtifacts(releaseID, opts)` | `GET /releases/{id}/artifacts` | Keyset. Applies the release read gate. |
| `GetArtifact(id)` | `GET /artifacts/{id}` | Metadata only; `RedirectURL` is always nil here. |
| `ArtifactDownloadURL(id, opts)` | `GET /artifacts/{id}/actions/download` | Sends `?redirect=false` and never follows a redirect. Returns the presigned URL. |
| `DownloadArtifact(id, opts)` | — | The URL above, fetched from storage with **no** credentials attached. |
| `CanonicalFingerprint(components...)` | — | Pure function. Canonicalises caller-chosen components into a stable fingerprint. |
| `Health()` | `GET /v1/health` | Sent with **no credential** and no account prefix; flat body, not JSON:API. |
| `PingHeartbeatWithSequence(id, identity)` | `POST /machines/{id}/actions/ping-heartbeat` | Clone detection; see [Licensing in containers](#licensing-in-containers). |
| `NewInstallationIdentity(state)` | — | Persistent random identity usable as a fingerprint. |
| `DownloadArtifactFile(id, path, opts)` / `DownloadArtifactTo(id, w, opts)` | — | Checksum- and size-verified download. |

Re-activating a machine that is already registered is a `409 FINGERPRINT_TAKEN` from
`ActivateMachine`, because the server checks uniqueness before its quota limits so that a
re-activation is not misreported as a limit failure. `ActivateMachineIdempotent` turns that into
a no-op:

```go
machine, meta, err := client.ActivateMachineIdempotent(ctx, opts, nil)
```

It looks the existing machine up scoped to the caller's own license and returns it. When the
fingerprint is taken on a **different** license — possible under `UNIQUE_PER_POLICY` or
`UNIQUE_PER_ACCOUNT` — the lookup finds nothing and the original `409` is re-raised rather than
resolved: adopting that row would attach the caller to a seat its license does not own. Unlike
`ActivateMachine`, an over-limit verdict on the recovery path does **not** delete the machine —
it was already there.

## Machine fingerprints

The server stores `fingerprint TEXT NOT NULL` — no length limit, no `CHECK`, no normalisation —
unique per `(license_id, fingerprint)`. Sent raw, `"ABC-123"`, `"abc-123"` and `" ABC-123 "` are
three machines holding three seats against the same policy limit. Every Tamga SDK used to send
the caller's string byte-for-byte, this one included.

`CanonicalFingerprint` is a pure function that turns caller-chosen, labelled components into a
stable 64-character hex digest:

```go
fp, err := tamga.CanonicalFingerprint(
    tamga.FingerprintComponent{Label: "machine-id", Value: machineID},
    tamga.FingerprintComponent{Label: "disk", Value: diskSerial},
)
if err != nil {
    return err // errors.Is(err, tamga.ErrInvalidFingerprintComponent)
}
machine, meta, err := client.ActivateMachine(ctx, tamga.CreateMachineOptions{
    LicenseID:   licenseID,
    Fingerprint: fp,
}, nil)
```

Component order does not matter, leading and trailing ASCII whitespace is trimmed, and case is
**preserved** — lowercasing a base64 or hex identifier corrupts it, so `"ABC123"` and `"abc123"`
are deliberately different machines.

**`CanonicalFingerprint` itself reads no hardware identifiers, and it never will.** It stays a
pure function over the components you give it, so a vendor that wants its own rule (a deployment
id for Kubernetes, say) keeps it. Hardware detection is a separate, opt-in API described in
[Hardware fingerprints](#hardware-fingerprints) below.

Values are **not** Unicode-normalised, and that is a constraint rather than an oversight: NFC
needs a new dependency in Go and Rust and ICU or hand-rolled tables in C11, and a rule the eight
ports cannot implement identically would yield two fingerprints for one machine depending on
which SDK the application was written in. Normalise before calling if your values can arrive in
more than one form.

Invalid input is an **error**, never a silent repair — an empty or repeated label, a non-ASCII
or `=`-bearing label, a control character in a value, or no components at all. Stripping a
control character or deduplicating a repeated label would map two different inputs onto one
canonical string, and therefore two machines onto one seat, which is the bug the function exists
to prevent.

The algorithm is pinned by [`testdata/fingerprint-vectors.json`](testdata/fingerprint-vectors.json),
a cross-SDK vector set produced by an independent SHA-256 implementation — not by any SDK — so a
port cannot pass merely by agreeing with itself.

### Hardware fingerprints

`NewDetector` reads one hardware identifier of the machine it runs on and returns the
fingerprint to send. It is available by default and optional: a program that never calls it is
unaffected, and `CanonicalFingerprint` remains the way to send a vendor-chosen ("custom")
fingerprint.

```go
fp, err := client.DetectFingerprint(ctx, nil) // namespace = the client's account UUID
if err != nil {
    var none *tamga.NoUsableSourceError
    if errors.As(err, &none) {
        // none.Tried lists every source and why it failed; use a custom fingerprint.
    }
    return err
}
machine, meta, err := client.ActivateMachineWith(ctx, fp, tamga.CreateMachineOptions{
    LicenseID: licenseID,
}, nil)
// fp.Source() and fp.Strength() are also written to metadata.fingerprint.
```

`ActivateMachineWith` accepts a `HardwareFingerprint` or a `tamga.CustomFingerprint`. For
`CreateMachine` or `ActivateMachineIdempotent`, call `opts, err := opts.WithFingerprint(fp)`
first. Both refuse to run when your own `Metadata` already holds the reserved key
`"fingerprint"`; every other metadata key passes through unchanged.

**One source per fingerprint, namespaced by your account.** The fingerprint is a SHA-256 over
the scheme (`tamga-hw-v1`), your account UUID, the source label and the value, so a hardware
change in an unrelated component costs no seat, the same machine gets the same fingerprint
across all your products, and two vendors cannot correlate one machine. Only that hash and the
source label leave the machine. Raw serials, UUIDs and MACs are never logged, never persisted and
never part of an error message or of `fmt` output. The namespace must be the account UUID in
lowercase hyphenated form; a slug is refused (`ErrInvalidNamespace`).

| Source label | Strength | Read from | Needs root (observed) |
|---|---|---|---|
| `smbios-system-uuid` | `hardware` | Windows: SMBIOS table. Linux: `/sys/class/dmi/id/product_uuid` (pinned only) | Linux: yes |
| `smbios-serial` | `hardware` | Windows: system then baseboard serial. macOS: `IOPlatformSerialNumber`. Linux: pinned only | Linux: yes |
| `platform-uuid` | `hardware` | macOS `IOPlatformUUID` | no |
| `boot-disk-serial` | `hardware` | Linux: udev data or `/sys/class/nvme`. Windows: storage query on the system volume's disk | no |
| `permanent-mac` | `hardware-weak` | Linux: first physical NIC with a permanent address. Windows: first Ethernet or Wi-Fi adapter by adapter GUID | no |
| `os-machine-id` | `os-install` | Linux `/etc/machine-id`, Windows `MachineGuid` | no |

The "Needs root" column is research, not a guarantee: the Linux entries come from measurements on one
Ubuntu VM (`product_uuid` is mode 0400; udev data and sysfs NIC addresses were world-readable), and
the Windows entries from one run on a GitHub-hosted `windows-latest` runner, which probably runs with
administrator rights. Test the sources on your own target machines and accounts.

Default order: Windows `smbios-system-uuid`, `smbios-serial`, `boot-disk-serial`,
`permanent-mac`; macOS `platform-uuid`, `smbios-serial`; Linux `boot-disk-serial`,
`permanent-mac`. The first usable source wins. On any other OS nothing is tried and `Detect`
returns a `*NoUsableSourceError` with an empty `Tried` list and `Reason` `not-on-this-platform`.

- **Root Linux services:** the default order never depends on privilege, so a root run and a
  user run give the same value. A service that runs as root and wants the firmware UUID pins it:
  `NewDetector(ns).WithSources(tamga.SourceSMBIOSSystemUUID)`.
- **Pin what you first detected.** On first activation store `fp.Source()` in your configuration
  and detect with `WithSources(saved)` from then on, so a disk that later gains a serial cannot
  switch the source under you. The value is still re-read from the hardware every time, so this
  does not weaken clone resistance.
- **OS install ids are refused by default.** `/etc/machine-id` and `MachineGuid` are copied with a
  disk image, so a clone would present the same fingerprint as the original. Opt in with
  `AllowOSInstallIDs(true)`; the result then says `os-install`.
- **No usable source is an error, not a fallback.** An unprivileged process in a VMware guest
  without disk serials has only `permanent-mac`; a container usually has none. `Detect` then
  returns `*NoUsableSourceError`. For containers, Kubernetes and auto-scaled fleets use
  `CanonicalFingerprint` with a deployment id and `CustomFingerprint`. The same applies to CI and
  to per-user licensing.
- **Offline caveat.** A cloned machine that keeps a cached `.machine` file can run offline until
  that file's `exp`. Give cached files a bounded lifetime, for example 7 to 30 days.
- **Blocking call.** Detection takes a few milliseconds and cannot be cancelled. Call it before
  the hot path, or from its own goroutine.
- **What it does not protect against:** a patched binary can send any string. The server only
  flags a fingerprint below the policy minimum; it does not refuse one.

- **Windows virtual adapters.** Hyper-V, VMware and TAP adapters report themselves as Ethernet and
  may be the one selected. `permanent-mac` is `hardware-weak` by design; prefer a stronger source.

### Adopting detection on an installed base

Nothing here changes a fingerprint that is already registered. The one way to break an existing
activation is to start sending a *different value* for a machine that is already activated: the
server then sees a new machine, takes a second seat, and a full license answers
`MACHINE_LIMIT_EXCEEDED`.

1. **Existing installs keep their stored fingerprint.** Do not replace it with `Detect()` output on
   upgrade. Persist the fingerprint you activated with, and reuse it.
2. **Use `Detect()` for new activations only.**
3. **To migrate an installed base** (for example to close the cloning hole for machines already in
   the field), activate the new fingerprint first and delete the old machine after it succeeds, so
   the license never drops to zero seats. This briefly needs one free seat: raise the overage
   allowance or release a seat beforehand.
4. The SDK never rewrites or upgrades a fingerprint silently, and `Detect()` never reads a stored
   one. The fingerprint is always your explicit input.

### Behaviour change: `metadata.fingerprint` is reserved

`CreateMachine`, `ActivateMachine` and `ActivateMachineIdempotent` now record how the fingerprint
was produced in `metadata.fingerprint`: a plain string is stamped `{"scheme": "custom"}`, a
fingerprint applied with `WithFingerprint` / `ActivateMachineWith` carries its source and
strength. The top-level key `fingerprint` of your own `Metadata` is therefore reserved: a
`Metadata` map that already holds it (any value, `nil` included) is refused with
`ErrReservedMetadataKey` before any request is sent. Other keys, including `Fingerprint`,
`fingerprints` and nested `fingerprint` keys, pass through unchanged.

macOS uses [purego](https://github.com/ebitengine/purego) to call IOKit without cgo, so
`CGO_ENABLED=0` cross-builds keep working. With `CGO_ENABLED=0` the macOS binary links purego's
cgo-free runtime shim (`fakecgo`). `golang.org/x/sys` and purego are now in every consumer's module
graph and vendor directory, even on platforms that never call them. No process is ever started to read an identifier.

### Reading how the server rated a fingerprint

The server records the descriptor above on the machine and rates it **itself**, from the
source label alone, so a patched client cannot talk its way up. Read it back:

```go
machine, err := client.GetMachine(ctx, machineID)
if err != nil {
	return err
}
a := machine.Attributes
// a.FingerprintScheme ("tamga-hw-v1", "custom" or nil) and a.FingerprintSource are *string;
// a.FingerprintStrength is the server's rating.
fmt.Println(a.FingerprintStrength) // HARDWARE, HARDWARE_WEAK, OS_INSTALL, CUSTOM or UNREPORTED
if a.FingerprintBelowMinimum {
	// The policy asked for a stronger fingerprint than this machine has. Warn-only:
	// the machine is still activated and validates.
}

// The weak machines of one license, whatever their policy says.
weak, err := client.ListMachines(ctx, tamga.ListMachinesOptions{
	LicenseIDs: []string{licenseID},
	FingerprintStrengths: []tamga.FingerprintStrength{
		tamga.FingerprintStrengthHardwareWeak,
		tamga.FingerprintStrengthOSInstall,
		tamga.FingerprintStrengthCustom,
		tamga.FingerprintStrengthUnreported,
	},
})
```

`FingerprintStrength` is a string type with the constants `FingerprintStrengthHardware`,
`FingerprintStrengthHardwareWeak`, `FingerprintStrengthOSInstall`, `FingerprintStrengthCustom` and
`FingerprintStrengthUnreported`. A level a newer server adds decodes to its own string rather
than failing the machine, so compare against the constants and treat anything else as unknown.
It is not the `Strength` type, which is what this SDK *claims* in `metadata.fingerprint`. A
policy's weakest accepted level is `PolicyAttributes.FingerprintMinStrength` (`nil` = no
minimum). Machines created before the server tracked this, and every response from an older
server, read as `FingerprintStrengthUnreported` with no scheme and no source. A signed `.machine`
file carries the same four attributes when the server that issued it knew them.

## Licensing in containers

A container, a cloned virtual machine template or a serverless worker has no hardware worth
fingerprinting. `InstallationIdentity` generates a random id once, keeps it in storage you choose,
and derives the machine fingerprint from it (rated `INSTALLATION` by the server):

```go
state, err := tamga.NewInstallationStateBackend("/var/lib/myapp/license") // a persistent volume
identity, err := tamga.NewInstallationIdentity(state)

machine, meta, err := client.ActivateMachineWith(ctx, identity, tamga.CreateMachineOptions{
    LicenseID: licenseID,
}, nil)
```

`state` is any `StateBackend` (the interface the offline activator uses), so a database row or a
secret store works too. A record that is not an installation record is refused with
`ErrInstallationState` and never overwritten, so do not share one `NewFileStateBackend` with the
offline activator; `NewInstallationStateBackend` uses its own file name.

### Heartbeat sequence

Give the scheduler the identity and each heartbeat presents the value the server issued last time,
and stores the next one before the call returns. A copy of the data ends up presenting a value that
another process has already used up, and that conflict is what the server detects:

```go
scheduler := tamga.NewHeartbeatScheduler(client, machine.ID, interval,
    tamga.WithHeartbeatSequence(identity),
    tamga.WithHeartbeatOnSequence(func(seq tamga.HeartbeatSequence) {
        if !seq.OK() {
            log.Printf("heartbeat sequence: %s", seq.Status)
        }
    }))
```

Without the scheduler, call `PingHeartbeatWithSequence`. A status other than `ENROLLED` or `OK` is
information, never a reason to stop pinging. `ErrHeartbeatSequenceNotSaved` means the ping worked
but the value was not stored; the next ping recovers. Each process also sends a random boot nonce
that lives in memory only. Without `WithHeartbeatSequence` the heartbeat is unchanged.

### What counts as a clone

A restart is not a signal, and neither is the boot nonce changing back and forth on its own. The
server detects a sequence **conflict**: a `DUPLICATE` or `REGRESSED` value presented by a process
other than the one that advanced the sequence. The first conflict makes
`MachineAttributes.CloneStatus` `SUSPECTED`, which clears by itself after the policy's grace
period; sustained conflicts make it `CONFIRMED`. What happens then is the policy's choice:
`CLONE_DETECTED` is answered only by a validation scoped to the machine's fingerprint, under a
policy with `clone_response: RESTRICT`. A license key cannot delete a `CONFIRMED` machine: the
server answers `409 CLONE_STATUS_LOCKED`, so releasing that seat takes a vendor credential. The
dead-heartbeat cull does not remove a `CONFIRMED` machine either.

### Replicas and stateless workloads

- **Replicas** should each have their own identity and storage (and so their own seat). Copies of
  one record are exactly what gets detected.
- **Sharing one identity** between processes works only through storage they really share, with a
  cross-process lock that works there, held over the whole load, ping and save. The SDK does not
  do that for you: it locks the storage around the load and around the save, not across the
  request. Take a lock of your own (a different file from the backend's) around each
  `PingHeartbeatWithSequence` call, and do not use the scheduler for a shared identity.
- **Stateless workloads** (no persistent volume) should lease the seat: activate on start,
  heartbeat while running, `DeleteMachine` on shutdown, under a policy with a heartbeat window and
  culling so a killed container frees its seat. Keep the identity in `MemoryStateBackend`; each
  start is a new machine, so the policy's `max_transfers_per_year` must allow the deletions.

## Releases and artifacts

`ListReleases` and `GetRelease` read releases; `CheckUpgrade` asks whether a newer one is on offer.
With no `Constraint` the server offers **patch releases only** (`~x.y.z` of `Version`); a
constraint such as `>=1.0.0` widens that. `Version` is plain semver (a `v` prefix is
`422 INVALID_VERSION`), and `204` (`offered == false`) means nothing newer is on offer.

```go
release, offered, err := client.CheckUpgrade(ctx, tamga.UpgradeOptions{
    ProductID: productID, Platform: "linux", Filetype: "tar.gz",
    Version: "1.2.0", Constraint: ">=1.0.0",
})
if err != nil || !offered {
    return err
}

// A release holds artifacts for several platforms, so choose by platform, arch and
// status. Follow page.NextCursor if a release can have more than 100.
page, err := client.ListReleaseArtifacts(ctx, release.ID, tamga.ListOptions{})
if err != nil {
    return err
}
var artifact *tamga.Artifact
for i, a := range page.Items {
    at := a.Attributes
    if at.Status == "UPLOADED" && at.Platform != nil && *at.Platform == "linux" &&
        at.Arch != nil && *at.Arch == "amd64" {
        artifact = &page.Items[i]
        break
    }
}
if artifact == nil {
    return errors.New("no artifact for this platform")
}
_, err = client.DownloadArtifactFile(ctx, artifact.ID, "update.tar.gz", tamga.DownloadArtifactOptions{})
```

For a container image, `Filetype: "oci"` offers releases that bind one; pull it from the
registry by tag or digest.

```go
release, offered, err := client.CheckUpgrade(ctx, tamga.UpgradeOptions{
    ProductID: productID, Filetype: "oci", Package: "api", Platform: "linux/amd64",
    Version: "1.2.0", Constraint: ">=1.0.0",
})
```

A download URL is valid for at most 300 seconds for a license key (vendor and product tokens may
ask for up to a week with `TTL`), so fetch it straight away.

```go
body, err := client.DownloadArtifact(ctx, artifact.ID, tamga.DownloadArtifactOptions{})
if err != nil {
    return err
}
defer body.Close()
```

**Do not follow the download redirect yourself.** `GET /artifacts/{id}/actions/download` answers
`303 See Other` pointing at a short-lived presigned storage URL, and an HTTP client that follows
it can carry the request's `Authorization` header — your raw license key — to a host that is not
the Tamga API. Go's standard library drops `Authorization` only when the redirect leaves the
original *domain*, and still forwards it to a subdomain; every other header, `Tamga-OTP`
included, is forwarded unconditionally. `ArtifactDownloadURL` sends `?redirect=false` **and**
routes the request through a redirect-suppressing copy of the configured HTTP client, so a
server or proxy that redirects anyway cannot cause one to be followed. `DownloadArtifact` then
fetches the returned URL with no credentials at all.

Nothing in that path authenticates the bytes, so use the verifying helpers to install anything:

```go
// Temporary file next to the destination; it replaces the destination only after
// the checksum and size match, and is removed on any failure.
artifact, err := client.DownloadArtifactFile(ctx, artifactID, "update.bin", tamga.DownloadArtifactOptions{})
if errors.Is(err, tamga.ErrArtifactIntegrity) {
    // wrong bytes: never install them
}
```

`DownloadArtifactTo` streams into an `io.Writer` instead; the bytes arrive before they can be
verified, so discard them on any error. Both check SHA-256, SHA-384 or SHA-512 (hex or base64)
and `filesize`, and return `ErrArtifactNotVerifiable` without downloading when the artifact has no
usable checksum. With the SDK's own HTTP client the transfer is bounded by an idle timeout and your
`ctx`, not by `DefaultTimeout`; `DownloadArtifact` still is. The checksum comes from the API over
TLS, so this detects corruption and a tampered storage object, not a compromised API; check
`ArtifactAttributes.Signature` with your own key for that.

A `403` from the download action is **not** necessarily an auth misconfiguration: the handler
enforces the owning release's read gate as well as the `artifact.download` permission.

`ArtifactAttributes` carries the same two-rules-at-once serialization trap as
`ReleaseAttributes`: the struct is camelCased, so `redirect_url` is `redirectUrl` on the wire,
but `created_at`/`updated_at` carry explicit per-field renames that override it and arrive as
the bare `created` and `updated`. Applying either rule uniformly breaks the other half.

## Auth transports

`tamga.New` requires exactly one auth transport, set via an `Option`. `WithLicenseKey` is the
primary transport for embedded/client SDKs and this package's own default path; use `WithAuth`
for any of the others (the server's try-order is Bearer → Basic → License → Cookie → query
param, but the SDK sends only the transport you configure).

| Transport | Wire form | Option |
|---|---|---|
| License key | `Authorization: License <key>` | `WithLicenseKey(key)` (shorthand) or `WithAuth(tamga.LicenseKeyAuth{Key: key})` |
| Bearer token | `Authorization: Bearer <token>` | `WithAuth(tamga.BearerAuth{Token: token})` |
| Basic — email/password | `Authorization: Basic base64(email:password)` | `WithAuth(tamga.NewBasicAuthEmailPassword(email, password))` |
| Basic — token | `Authorization: Basic base64(token:)` (empty password) | `WithAuth(tamga.NewBasicAuthToken(token))` |
| Basic — license key | `Authorization: Basic base64(license:<key>)` | `WithAuth(tamga.NewBasicAuthLicenseKey(key))` |
| Session cookie | `Cookie: Tamga-Session=<uuid>` plus `Origin` | `WithAuth(tamga.SessionCookieAuth{SessionID: id})` — browser/portal only, not relevant to most Go consumers |
| Query parameter | `?token=<token>` | `WithAuth(tamga.QueryParamAuth{Token: token})` |

The session cookie also carries `Origin`, because the server treats a cookie without a matching
`Origin` as no credential at all. The default is `https://console.tamga.sh`; set
`WithPortalOrigin` to your server's `TAMGA_CONSOLE_ORIGIN` (byte for byte, no trailing slash). No
other transport sends `Origin`.

Every request also carries `Tamga-Version` (`DefaultAPIVersion`, overridable with
`WithAPIVersion`) and, if set, `Tamga-OTP` via `WithOTP` and `Tamga-Environment` via
`WithEnvironment("<id-or-code>")` (environments are an Enterprise Edition feature; a server without
it answers `402 EE_REQUIRED`). The response's `ResponseInfo.TamgaEnvironment` echoes the code the
request resolved to. Requests are bounded by
`DefaultTimeout` (45s) unless you supply your own `*http.Client` via `WithHTTPClient`.

> **License-key auth is off by default server-side.** The license's policy must set
> `authentication_strategy` to `LICENSE` or `MIXED`; the column defaults to `TOKEN`, under which
> every license-key request fails `401 LICENSE_NOT_ALLOWED` (match with `errors.Is(err,
> tamga.ErrLicenseNotAllowed)`). That is a configuration precondition, not a transient failure —
> retrying or re-entering the key will not fix it. Two other 401s come from the same gate:
> `ErrLicenseSuspended`, and `ErrLicenseExpired` (only when the policy's expiration strategy is
> `REVOKE_ACCESS`; under the other three an expired license still authenticates and reports
> `EXPIRED` from a validate call). A license key also authenticates as a narrower role than a
> bearer token: `ResetHeartbeat` and `GenerateOfflineProof` are role-gated above it and return
> `403` unconditionally — use a bearer token with an admin/developer/product/environment role
> for those two.

## Offline verification

Three offline artifacts, all verifiable with no network access once you hold the account's
public key.

### License files (`.lic`)

`CheckOutLicense` downloads the certificate. Under license-key auth it asks for an **encrypted**
file by default (`CheckOutOptions.AllowPlain` opts out): a plain file is readable by anyone and
copies to any machine, and a current server answers `422 ENCRYPTION_REQUIRED`
(`tamga.ErrEncryptionRequired`) to a license key asking for one.

`(*LicenseFile).VerifyWithOptions` checks the ML-DSA-87 signature (licence-file context), decrypts if the file is
encrypted, and enforces — in this fixed order — the encryption requirement, the payload shape
(`policy_id` and `product_id` must be present), the license key (a plain file's signed key must
equal yours: `ErrLicenseKeyMismatch`), your expected product and policies (`ErrProductMismatch`,
`ErrPolicyMismatch`), the signed `exp` and `iat` (a file issued more than 60 s in the future is
`ErrFileNotYetValid`, the signature of a rolled-back clock), the license's own state, and your
required entitlements. `Verify` runs the same checks with the defaults. Product and policy come
**before** expiry and state on purpose: an expired or suspended file of another product is
`ErrProductMismatch` and never reaches a grace-period handler.

| Option | Default | Effect |
|---|---|---|
| `WithExpectedProductID(id)` | none | other product: `ErrProductMismatch` |
| `WithExpectedPolicyIDs(ids...)` | none | policy not in the set: `ErrPolicyMismatch` |
| `WithRequireEncrypted()` | off — **set it** | plain file: `ErrEncryptionRequired` |
| `WithRequireExpiry()` | off | no `exp`: `ErrExpiryRequired` |
| `WithEnforceLicenseState(bool)` | **on** | suspended: `*LicenseSuspendedError`; expiry 60 s past: `*LicenseExpiredError` |
| `WithRequiredEntitlements(codes...)` | none | `ErrEntitlementsMissing`, or `ErrEntitlementsUnavailable` if the payload has none. **Exact, case-sensitive** match: the online server's `scope.entitlements` is case-insensitive, offline is not |
| `WithClock(func() int64)` | system clock | the clock for every time check |

`*LicenseSuspendedError`, `*LicenseExpiredError` and `*ExpiredError` carry the **verified**
payload — only because the signature, key, product and policy checks already passed — so an
application with a grace period can catch the error and keep reading the signed limits.
Everything earlier in the order returns an error that exposes no payload. The first two also match `ErrLicenseSuspended` / `ErrLicenseExpired` through `errors.Is`.
`LicensePayload.Raw` keeps the verified JSON as signed, so a signed field this SDK does not
model yet is never lost.

```go
package main

import (
	"crypto/mldsa"
	"errors"
	"fmt"
	"log"

	"github.com/tamga-sh/tamga-go"
)

func verifyLicenseFile(pemText string, accountPubKey *mldsa.PublicKey, licenseKey, productID string) {
	file, err := tamga.ParseLicenseFile(pemText)
	if err != nil {
		log.Fatal(err)
	}

	// licenseKey decrypts an "aes-256-gcm+ml-dsa-87" file, and is
	// compared with the key a plain "base64+ml-dsa-87" file carries.
	payload, err := file.VerifyWithOptions(accountPubKey, licenseKey,
		tamga.WithExpectedProductID(productID), tamga.WithRequireEncrypted(), tamga.WithRequireExpiry())

	var expired *tamga.ExpiredError
	switch {
	case err == nil:
		fmt.Printf("valid until %d: status=%s\n",
			payload.Claims.ExpiresAt, payload.Data.Attributes.Status)
	case errors.As(err, &expired):
		fmt.Printf("file expired at %d — check out a fresh one\n", expired.ExpiresAt)
	case errors.Is(err, tamga.ErrUnsupportedAlgorithm):
		fmt.Println("file from a server that predates ML-DSA-87 — re-issue it, there is no fallback path")
	case errors.Is(err, tamga.ErrInvalidSignature):
		fmt.Println("forged or corrupted file")
	default:
		log.Fatal(err)
	}
}
```

Pass `WithClock` (or set `LicenseFile.Now`) with a server-supplied timestamp if you do not want to
trust the local clock — a user winding their system clock back is the obvious way to revive an
expired file.

### Machine files (`.machine`)

Same envelope and the same rules, with two differences: the signature is verified with the
machine-file context (`tamga/machine-file/v1`), and decryption needs both the license key and the
target machine's fingerprint.

`Alg` is exactly `base64+ml-dsa-87` or `aes-256-gcm+ml-dsa-87`, matched in full before any
signature work; there is no `+v2` suffix and no other algorithm.

```go
file, err := tamga.ParseMachineFile(pemText)
if err != nil {
	log.Fatal(err)
}

// accountPubKey is the account's *mldsa.PublicKey (ML-DSA-87), compiled into your build.
payload, err := file.Verify(accountPubKey, licenseKey, fingerprint)

var expired *tamga.ExpiredError
switch {
case err == nil:
	// Claims.ExpiresAt is 0 when the checkout was made without a ttl —
	// that file genuinely never expires.
	fmt.Println(payload.Data.Attributes.Fingerprint, payload.Claims.ExpiresAt)
case errors.As(err, &expired):
	fmt.Printf("file expired at %d — check out a fresh one\n", expired.ExpiresAt)
case errors.Is(err, tamga.ErrInvalidSignature):
	fmt.Println("forged or corrupted file")
default:
	log.Fatal(err)
}
```

A **plain** machine file is not bound to a machine by its key the way an encrypted one is, so
`Verify` compares the fingerprint you pass with the signed one (`ErrFingerprintMismatch`) — always
on. `VerifyWithOptions` adds `WithRequireEncrypted`, `WithRequireExpiry`, `WithExpectedLicenseID`,
`WithExpectedPolicyIDs` and `WithClock`. The machine's `license_id` and `policy_id` are modelled
on `MachineAttributes` and are **required on every verified machine file** at every entry point —
absent is `ErrInvalidPayload`, never a pass. The server has signed both since 2026-09-06, so a
machine file checked out before that date is now rejected: check it out again.

To bind a license file and its machine file to each other, use `VerifyLicenseAndMachine` (see the
[checklist](#secure-integration-checklist)): it requires the machine's `license_id` to be the
license's id (`ErrLicenseMismatch`) and the two `policy_id`s to agree (`ErrPolicyMismatch`).

`tamga.ParsePKIXPublicKey(der)` loads the account key from the 2614-byte SubjectPublicKeyInfo DER
that `GET /v1/accounts/{id}/signing-keys` publishes (base64-decode its `publicKey` first). It is
strict: it returns an `*mldsa.PublicKey` only for an ML-DSA-87 SPKI with the exact prefix and
length, and refuses everything else (another ML-DSA parameter set, any classical key, a bare raw
key, trailing bytes, a wrong length).

### Key rotation (`VerifyWithKeySet`)

When an account rotates its ML-DSA-87 signing key, a file signed **before** the rotation is still
authentic, but against the single current key it fails with `ErrInvalidSignature`. A paying
customer gets locked out.

`VerifyWithKeySet` verifies against every key in a set, so a file signed by a retired key that is
still in the set verifies. **The set must be compiled into your build** — see the trust-anchor rule
in the [checklist](#secure-integration-checklist): never build it from `GET /signing-keys` inside
an application that runs on a customer's machine. Ship the new public key in a release *before*
the account rotates, and keep the retired keys in the set.

When no key in the set verifies the file, the answer is always `ErrInvalidSignature`, and its
message lists the kids the set holds. The SDK never decodes or decrypts the unverified payload to
guess whether the file was signed by a key your build lacks or forged: the `kid` inside it is
attacker-controlled until a signature vouches for it, so both look the same.

```go
// Current and retired keys, compiled in. A rotation adds a key; it never
// invalidates the ones already there.
keys, err := tamga.NewSigningKeySetFromPublicKeys(currentPubKeyB64, previousPubKeyB64)
if err != nil {
	log.Fatal(err)
}

verified, err := file.VerifyWithKeySet(keys, licenseKey)
switch {
case err == nil:
	if verified.Key.IsRetired() {
		// Authentic, and issued before the last rotation. Nothing is wrong
		// with it — but this client is due a fresh checkout.
		log.Printf("verified under retired key %s", verified.Key.ID)
	}
	fmt.Println(verified.Payload.Data.Attributes.Status)

case errors.Is(err, tamga.ErrInvalidSignature):
	// No key in this build's set vouches for these bytes. Refuse the file;
	// the error names the kids the set holds, for a support log.
	log.Print(err)
}
```

Signed validation replies are stricter still: they are live, always signed by the account's
active key, and verified only against the key their `keyid` names, which must be live: a
fetched key counts only when its `status` is exactly `"active"` and it has no `retired` value (a
missing, unknown or differently cased status is not live), and a pinned key counts unless you
mark it retired. Every key in the set keeps verifying old files and proofs; only a live key
vouches for a fresh verdict.

`VerifyWithKeySetOptions` takes the same `VerifyOption`s as `VerifyWithOptions`.
`(*MachineFile).VerifyWithKeySet` takes the same set alongside the license key and fingerprint.

`GET /signing-keys` authorizes on `account.read`, which a license-key credential does not hold,
so an embedded client gets `403` there unconditionally — and must not work around that by
fetching through someone else's connection. `ListSigningKeys` / `GetSigningKeySet` exist for
vendor backends and tooling that control their own connection. Keys you hold are indexed
by `tamga.KeyID(publicKeyB64)`, the `kid` a file signed with that key will name — note it hashes
the **decoded SPKI DER** (SHA-384, first 8 bytes, lower-case hex), not the base64 text. `NewSigningKeySetFromPublicKeys` is strict on
purpose: a mistyped key fails at startup rather than rejecting every genuine file in the field.

Both existing entry points are untouched: `Verify` keeps its exact signature and remains the
right call when you hold one key and know it.

### Offline proofs

A lighter alternative to a full machine checkout. `GenerateOfflineProofResult` returns the
machine and its `Proof` (`"v3.<payload>.<signature>"`, ML-DSA-87 with the context
`tamga/offline-proof/v3`). A proof is signed with the same key set as license files and binds an issue time, the
license (id, policy, product, suspended state), the machine and your dataset.
`VerifyOfflineProofV3` verifies the signature **before** it decodes anything, then checks the
account, machine and fingerprint you expect, optionally the license and product, a suspended
license (`ErrLicenseSuspended`), a proof issued in the future (`ErrProofNotYetValid`), and its age
against the **required** `maxAge` (`ErrProofTooOld`; pass `tamga.ProofMaxAgeUnlimited` to accept
any age on purpose). Put a fresh verifier nonce in the dataset and require it back — that is what
stops a captured proof being replayed.

Generating a proof needs a bearer token with an admin/developer/product/environment role, not a
license key.

```go
nonce := "fresh-random-value" // one per verification
result, err := client.GenerateOfflineProofResult(ctx, machineID, map[string]any{"nonce": nonce})
if err != nil {
	log.Fatal(err)
}

// Later, entirely offline, against the keys compiled into your build.
payload, err := tamga.VerifyOfflineProofV3(result.Proof, keys, tamga.ProofV3Expectation{
	AccountID:   accountID,
	MachineID:   machineID,
	Fingerprint: fingerprint,
	ProductID:   productID,
	Dataset:     map[string]any{"nonce": nonce},
}, 10*time.Minute)
fmt.Println("proof valid:", err == nil, payload != nil)
```

Proofs of the earlier generations (`"v1x0."` and `"v2."`) are refused as malformed; there is no
fallback verifier.

## Offline activation

For a device that never reaches the Internet. The device shows a request, the customer carries it
to the **offline activation page** on any connected phone or computer (types the licence key,
downloads a `.tamga` bundle), and carries the bundle back, on a USB stick if need be. The same
exchange renews an expiring bundle and hands a seat back. `OfflineActivator` does no networking.
A bundle holds an ordinary encrypted `.lic` and `.machine`, checked by
`VerifyLicenseAndMachine` as in "Offline verification" above.

```go
keys, _ := tamga.NewSigningKeySetFromPublicKeys(compiledInPublicKey) // never fetched at runtime
// NewSigningKeySetFromPublicKeys marks EVERY key it is given active, so every one of
// them may sign an import. To keep a retired key that may still vouch for an
// already installed bundle but never for a new one, build the set with
// tamga.NewSigningKeySet and a SigningKey whose Attributes.Status is "retired".
fp, _ := tamga.NewDetector("my-app").Detect()

activator, err := tamga.NewOfflineActivator(tamga.OfflineConfig{
	AccountID:   accountID,
	ProductID:   productID,
	LicenseKey:  licenseKey,
	Fingerprint: fp,
	TrustedKeys: keys,
	PageBaseURL: "https://console.example.com", // optional: adds the page URL to a request
})

// 1. On the device: build a request. Show req.URL (a QR code is up to your UI),
//    or save req.FileBytes as req.FileName (a .req file). Look at Status() first
//    and do not make a new request on every start: while one is pending,
//    CreateRequest returns that same request, and PendingRequest() shows it again.
req, err := activator.CreateRequest(tamga.OfflineActivate, tamga.OfflineMachineInfo{Hostname: host})

// 2. The customer opens the page, pastes the request, downloads the bundle.

// 3. On the device: import it.
verified, err := activator.ImportBundle(bundleText)

// 4. At every start (and before gated features):
verified, err = activator.VerifyInstalled()
if errors.Is(err, tamga.ErrStateTampered) {
	// The sealed record is damaged, was altered, or the licence key is wrong
	// (those look the same). The only way back is a new activation request;
	// the server reuses this machine's seat. See "State" below for what it costs.
	req, err = activator.CreateRequest(tamga.OfflineActivate, tamga.OfflineMachineInfo{Hostname: host})
}
```

`CreateRequest(tamga.OfflineRenew, ...)` asks for a new bundle before the installed one ends.
While a bundle is installed, `CreateRequest(tamga.OfflineActivate, ...)` and an imported activate
bundle are refused with `ErrOfflineAlreadyInstalled` (renew or deactivate first), so a seat is never
silently stranded. `DiscardPending()` drops a waiting request so the next `CreateRequest` makes a new one; a request
also stops being answerable 30 days after it was created, and a bundle issued more than 5 minutes
before its request is refused as not an answer to it.
A request made while the clock ran more than 5 minutes ahead is treated as expired, so a wrong
clock cannot leave a request nobody can answer. `CreateDeactivationReceipt()` revokes the installed bundle locally **first**, then returns the
receipt that frees the seat once the customer submits it. Receipts are kept apart from the pending
request, **one per deactivated bundle** (two deactivations of different machines leave two,
because replacing an undelivered receipt would strand its seat). `PendingReceipts()` lists them
after a restart (oldest first, each with the `JTI` of its bundle). **Importing an activate or renew
bundle for a machine removes every pending receipt of that machine**, in the same locked write as the
import: a receipt says "this device has disabled itself", and the device just enabled itself again,
so it must not be submittable (receipts of other machines stay). Otherwise only
`ClearDeactivationReceipt(jti)` forgets one (call it once the page confirmed that seat is free). A receipt older than 7 days is re-minted when you list or re-show it (fresh nonce and
time, same `JTI`; `OfflineReceipt.Created` says when), because the server refuses a request older
than 30 days. With nothing installed, `CreateDeactivationReceipt()` shows the latest receipt again;
at most 16 may wait, and a 17th deactivation fails with `ErrOfflineReceiptLimit` and leaves the
installed bundle alone. `Status()` says whether nothing, a request, a bundle or a deactivation is
outstanding, and whether a receipt is still owed (`ReceiptOutstanding`).

The licence key never appears when an `OfflineConfig` or `*OfflineActivator` is printed, marshalled
or logged (`fmt`, `encoding/json`, `log/slog` all show `[REDACTED]`). Read it from the environment or
a secret store, not from a command-line argument.

**Trusted time.** The activator keeps a high-water mark of the highest time it has seen, sealed in
its state: it rises to the system time on every successful `VerifyInstalled` (written at most once
a minute). `TrustedNow()` is the later of the system clock and that mark, and it is the clock for
every expiry check, so setting the clock back no longer extends an offline licence. A clock more
than 5 minutes behind the mark (`OfflineConfig.RollbackTolerance`, 1 minute to 1 hour) makes
`VerifyInstalled` fail with `ErrClockRollback`; forward jumps are allowed. **Importing a renewal is
the way out of a stuck `ErrClockRollback`:** an import does not consult the mark, uses
`max(system time, bundle iat)`, and sets the mark to that, even if it lowers it. A bundle issued
more than 60 seconds ahead of the *system* clock is still refused (`ErrFileNotYetValid`): the
device clock is behind, so fix the clock and import again. Pass your own
`Clock` in `OfflineConfig` for tests.

**State.** One sealed record per (account, product): AES-256-GCM under a key derived from the licence
key, the account, the product and the fingerprint. It cannot be read, edited, or moved to another
machine. A damaged record is `ErrStateTampered`, a missing one `ErrStateMissing`; the recovery is a
new `CreateRequest(tamga.OfflineActivate, ...)` (the only call that starts over a damaged record,
and it is the same as deleting the file: the time mark, the revoked-bundle list and every owed
receipt are lost, so a lost receipt's seat has to be freed by the vendor in the console), and the
server reuses the machine's seat. **A wrong licence key looks exactly like damage**: the record
cannot be opened, which is `ErrStateTampered`, so a mis-set key followed by a new activation request
silently drops the receipts and the revoked-bundle list. Check the key before you recover. The default `FileStateBackend` writes atomically (file 0600, directory
0700, created on the first write) in the platform's data directory (`DefaultOfflineStateDir`; on iOS
and Android pass a directory) as `offline-state-go-v1.bin`: every SDK names its own file, so two SDKs
on one host for the same account and product never open each other's record (the key derivation is
the same, the record layout is not). The directory is made absolute when the backend is built. A symlink at the state path is damage that
a new activation request replaces; a directory, pipe, socket or device there is never deleted: remove
it yourself. It refuses a symlink, a directory, a named pipe or any other non-regular file, and an oversize (over
2 MiB) one, judged on the opened handle; a file replaced by another process's write is not damage. To keep it somewhere else, for
example the system keychain, implement the two-method `StateBackend` interface (`Load`, `Store`)
and set `OfflineConfig.State`. Calls inside one process are serialised. Every write is a
read-modify-write under an exclusive lock when the backend implements the optional `StateLocker`
(`FileStateBackend` locks a `.offline-state.lock` file next to the record with flock or `LockFileEx`;
`MemoryStateBackend` uses a mutex), so two processes or activators sharing one store never overwrite
each other's update; `VerifyInstalled` only raises the stored time mark, on a freshly loaded record, and
reports the bundle it verified only if that record still holds it (a renewal that lands meanwhile is
verified instead; a deactivation is `ErrOfflineBundleRevoked`). The lock file is created `0600`, never
followed through a symlink, and must be a regular file; waiting for it gives up after ten seconds, and a
file system that cannot lock (some network shares) is an error, not a silent no-op. Calls that change
nothing (`PendingReceipts` with nothing stale, `DiscardPending` with nothing pending, a
`ClearDeactivationReceipt` that matches nothing) never create the directory or the lock file, so they work
on a read-only store; and if the store cannot be locked at all (read-only directory, lock timeout, no
lock support) `PendingReceipts` and a repeated `CreateDeactivationReceipt` still return the receipts,
re-minted in memory with nothing persisted. On platforms without file locks (solaris, aix, wasm, plan9) the file backend keeps
the one-activator-at-a-time rule. `StateLocker` is not reentrant and `Load`/`Store` run under it; a
backend that wraps another must forward `LockState`, and a custom `Store` must be atomic. A custom backend
without `StateLocker` is only as safe as one activator at a time.

**Cost.** `VerifyInstalled` repeats every signature check and decryption on each call, a few
milliseconds, depending on the hardware (three ML-DSA-87 verifications and two AES-GCM decryptions;
see `BenchmarkOffline_VerifyInstalled`). Call it at start-up and before a gated feature, not per
request. If you keep the result in your application until `Bundle.ExpiresAt`, drop it when you
deactivate, and remember that the clock-rollback check only runs inside `VerifyInstalled`: a cached
result is not re-checked against a clock that was moved back.

**Order of checks on import.** The bundle's signature (ML-DSA-87, context `tamga/offline-bundle/v1`)
is verified against your compiled-in keys before anything inside is decoded; only a key the set
marks `active` may sign an import (a retired key still verifies a bundle that is already
installed). A malformed file, a forgery, a wrong context and an unknown key are all the same
`ErrOfflineBundleInvalid` with one fixed message, as is a text over 1 MiB (checked before any
decoding, trailing whitespace included). Once the signature holds, members a newer server adds are
ignored, but a bundle that is not what the spec says is `ErrOfflineBundleInvalid` too: another
`data.type`, a `data.id` that is not `meta.jti`, a nonce that is not canonical base64url of 32
bytes, a digest that is not 64 lower-case hex characters, a negative `iat`, an `exp` not after `iat`,
or an `exp` or id that disagrees with the files inside. Then the account, product and fingerprint
(`ErrFingerprintMismatch`), replay (`ErrOfflineBundleRevoked`), the pending request (nonce and
digest, constant time: `ErrOfflineNoPendingRequest`, `ErrOfflineNonceMismatch`), renewals only
newer than the installed bundle (`ErrOfflineBundleOutdated`), the time, and last the file pair
with encryption required.

**Errors and recovery.** The first two columns say where the code comes from: the offline activation
page / server (a `422` code shown to the customer), or this SDK (a sentinel for `errors.Is`).

| Code | From | What happened | What to do |
|---|---|---|---|
| `OFFLINE_REQUEST_EXPIRED` | page / server | the request is more than 30 days old | `DiscardPending()` if it still waits, then `CreateRequest` again |
| `OFFLINE_REPLAY_EXPIRED` | page / server, or an import of a bundle that has already expired (`*ExpiredError`) | the request was already answered and the bundle issued for it has expired | `DiscardPending()`, then create a **new** request and fetch a new bundle |
| `FILE_NOT_YET_VALID` (`ErrFileNotYetValid`) | SDK | the device clock is more than 60 seconds behind real time, so a freshly issued bundle looks issued in the future | fix the device clock, then import the same bundle again (a replay returns the same bundle) |
| `OFFLINE_RECEIPT_LIMIT` (`ErrOfflineReceiptLimit`) | SDK | 16 deactivation receipts are waiting | submit them, then `ClearDeactivationReceipt(jti)` each one |
| `TRANSFER_LIMIT_EXCEEDED` | page / server, and the online `DeleteMachine` | the policy's `max_transfers_per_year` is reached | not retryable; see below |

A receipt the server answers with `404` (the seat is already gone) or with a non-retryable `4xx` can
never succeed. Call `ClearDeactivationReceipt(jti)` on it: it forgets a receipt whatever the server
said, and an uncleared one keeps counting toward the 16-receipt cap (`OFFLINE_RECEIPT_LIMIT`).

**Online deactivation can be refused too.** `Client.DeleteMachine` made with a licence key can
return `422 TRANSFER_LIMIT_EXCEEDED` when the policy's yearly seat-transfer limit is used up (`0`
refuses every licence-key deactivation). It arrives as an `*APIError`, never swallowed: match it with
`errors.As(err, &apiErr)` and `apiErr.Err.Code == "TRANSFER_LIMIT_EXCEEDED"`. The rollback inside
`ActivateMachine` is not charged by the server (a machine that was never used and is minutes old),
and if that rollback delete fails the error is carried in `ActivationRejectedError.RollbackErr`.

**What this does not protect against.** Say it to your customers in plain words:

- **The sealed state stops third parties and casual edits, not the licence holder.** The holder has
  the licence key and the fingerprint, so can forge a state record (for example to move the time
  mark back) and keep an offline licence running until the bundle's `exp`. The real bounds are the
  server's `offline_ttl` and the transfer limit; a keychain- or TPM-backed `StateBackend` raises the
  bar. A vendor that needs a hard bound must set an `offline_ttl`.

- Someone who restores an older copy of the state file (a backup, a disk image) also restores its
  older time mark. A keychain-backed `StateBackend` that a user cannot copy narrows this.
- A machine cloned with its state and a weak fingerprint (`OS_INSTALL`) runs on both copies until
  the bundle's `offline_ttl` ends. Use a bounded TTL and a policy `fingerprint_min_strength`.
- A deactivation receipt cannot prove the device deleted its copy of the bundle; the seat is
  free only after the receipt is submitted, and the bundle's expiry bounds the rest.
- A forgotten receipt keeps a seat; the vendor can reclaim it.
- The request in the page URL fragment is never sent to a server, but anyone who sees the screen or
  the `.req` file sees the machine name and fingerprint.

For tests, `Key.BuildOfflineBundle` in `tamgatest` answers a request the way the server does.
A complete program is in [`examples/offline_activation`](examples/offline_activation/main.go).

## Testing your integration

Every Tamga signature is ML-DSA-87 with a context string per format, so a test cannot sign its own
fixture with a throwaway key of another type. The `tamgatest` package signs with a throwaway
ML-DSA-87 key and builds the artefacts exactly as the server sends them: licence files and machine
files (plain and encrypted), `v3.` offline proofs, signed validation responses and a signing-key
set with a retired key. Whatever it builds passes the SDK's public verifiers, so your tests
exercise your own licensing code against realistic input with no server.

> **Test only.** `tamgatest` generates private keys and signs whatever it is asked to. Import it
> from `_test.go` files or test helpers only. Never embed a test key (or its public half) in a
> shipped build: a verifier that trusts it accepts every file anyone signs with it. Never use it
> with real licence keys, fingerprints or customer data. It cannot import another private key.

```go
import (
	tamga "github.com/tamga-sh/tamga-go"
	"github.com/tamga-sh/tamga-go/tamgatest"
)

func TestActivationAcceptsAnEncryptedLicenseFile(t *testing.T) {
	key, err := tamgatest.GenerateKey() // or tamgatest.KeyFromSeed(seed) for a reproducible key
	if err != nil {
		t.Fatal(err)
	}
	pem, err := key.EncryptedLicenseFile(tamgatest.LicenseSpec{
		Key:          "MY-TEST-LICENSE-KEY",
		Entitlements: []string{"export"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Hand key.PublicKey() (or a set from tamgatest.KeySet) to the code under test
	// in place of the public key compiled into your build.
	file, err := tamga.ParseLicenseFile(pem)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Verify(key.PublicKey(), "MY-TEST-LICENSE-KEY"); err != nil {
		t.Fatal(err)
	}
}
```

What it builds, all from the zero value of a spec (every field is overridable, and a raw-payload
entry point signs any bytes you give it, for malformed-file tests):

| Artefact | Builders |
|---|---|
| Licence file | `LicenseFile`, `EncryptedLicenseFile`, `SignLicenseFile`, `SignEncryptedLicenseFile`, payload via `LicenseSpec.Payload` |
| Machine file | `MachineFile`, `EncryptedMachineFile`, `SignMachineFile`, `SignEncryptedMachineFile`, payload via `MachineSpec.Payload` |
| Offline proof | `OfflineProof`, `SignOfflineProof`, `ProofSpec.Expectation` for the verifier |
| Signed validation response | `SignedValidationResponse`, `SignedValidationResponseFor` (for an `httptest` handler), `ValidationReplyBody`, `NonceFromAcceptSignature` |
| Offline bundle | `BuildOfflineBundle` (answers a tor1 request), `OfflineBundleSpec`, `SignOfflineBundle`, `WrapOfflineBundle` |
| Key set | `KeySet(current, retired...)`, `Key.SigningKey` |

Specs default to one consistent licence, machine and account (`tamgatest.Default*`), so a licence
file, its machine file and a proof pair up under `VerifyLicenseAndMachine` and
`VerifyOfflineProofV3` without setting any field. `Claims` sets the signed `iat`/`exp`, so an
expired file is `Claims{ExpiresAt: time.Now().Add(-time.Hour)}`. For negative tests,
`Key.SignWithRawContext` signs with any context string, to check that your code refuses a
signature made for another format.

### Live server tests

`live_server_test.go` (activate with an installation identity, two sequenced heartbeats,
deactivate) needs a running Tamga API and is skipped unless all three variables are set:

```bash
TAMGA_TEST_URL=https://api.example.com TAMGA_TEST_ACCOUNT=<account> \
TAMGA_TEST_LICENSE_KEY=<key> go test -run TestLiveServer .
```

The license's policy must accept license-key authentication and allow an activation and a
deactivation.

## Security notes

Every claim below is implemented at the cited location.

- **ML-DSA-87 (FIPS 204, pure) is the only signature this SDK verifies**, through the standard
  library's `crypto/mldsa` (`internal/crypto/mldsa.go`). A public key must be the 2614-byte SPKI
  DER with the fixed ML-DSA-87 prefix, a signature exactly 4627 bytes, and every verification
  passes the format's context string (table above) to `mldsa.Verify`, which encodes it as FIPS 204
  specifies; an empty or different context fails. The context comes from the function called,
  never from the certificate's `BEGIN` label, which is outside the signed bytes.
- **`alg` is matched exactly, before any crypto.** A license file's `alg` is `base64+ml-dsa-87`
  or `aes-256-gcm+ml-dsa-87`, and the same two values for a machine file
  (`checkout_license.go::validateLicenseFileAlg`, `checkout_machine.go::parseMachineFileAlg`). Any
  other string — a file from an older server, a `+v2` suffix, a different case — is
  `ErrUnsupportedAlgorithm`, never a fallback. The signed payload must also carry `meta`
  claims (`iat`, `exp`, `jti`, `kid`); without them the file is `ErrMissingClaims`.
- **A machine file's `exp` is enforced like a license file's.** The signed `exp` uses the same
  `clockSkewToleranceSeconds` and the same `*ExpiredError`, and `MachineFile.Now` accepts a trusted
  timestamp. `exp` is optional server-side — a checkout made without a `ttl` produces a file with
  no `exp` that genuinely never expires, so its absence is not an error.
- **An encrypted machine file's `enc` is `"<nonce_b64>.<ciphertext_b64>"`** — two separately
  base64-encoded halves, decoded independently (`checkout_machine.go::splitEncryptedEnc`), with
  the GCM tag already appended to the ciphertext half. It is *not* a single base64 blob of
  `nonce||ciphertext||tag`; an encrypted `.lic` file is, and the two must not be conflated. The
  split happens only after the signature over the whole `enc` string has passed.
- **The signed `exp` is enforced, with a 60-second clock-skew tolerance**
  (`checkout_license.go::clockSkewToleranceSeconds`, applied in `(*LicenseFile).Verify`). The
  tolerance is deliberately small: the local clock is attacker-controlled, so a generous
  allowance is a free extension on every expired file. In v1 the requested `ttl`/`expiry` lived
  only in the response envelope, outside the signature — which made a 24-hour trial file
  cryptographically valid forever.
- **Both file formats derive their AES-256-GCM key with HKDF-SHA256.** License files use
  salt `tamga:license-file-key-v1`, ikm = the license key, info `license-file`
  (`internal/crypto/hkdf.go::DeriveLicenseFileKey`). Machine files use salt
  `tamga:machine-file-key-v1`, ikm = the license key, info = the machine fingerprint
  (`internal/crypto/hkdf.go::DeriveMachineFileKey`), so a machine file cannot be opened anywhere
  but on the machine it was issued for. The earlier license-file transform — raw UTF-8 license
  key bytes zero-padded/truncated to 32 — was removed, not deprecated.
- **The signature covers the base64 *string* bytes of `enc`, not its decoded bytes**
  (`checkout_license.go::(*LicenseFile).Verify`,
  `checkout_machine.go::(*MachineFile).Verify`). Getting this backwards silently accepts forged
  files while still passing a self-generated fixture that repeats the same mistake — there is a
  dedicated regression test for exactly that in `checkout_license_test.go`.
- **Verification is fail-closed and ordered.** The signature is checked before `enc` is
  base64-decoded, decrypted, or parsed as JSON, so attacker-controlled bytes never reach a
  decoder first (`checkout_license.go::(*LicenseFile).Verify`).
- **Offline-proof signatures cover the payload segment's ASCII bytes**, so the signature is
  verified before the payload is base64-decoded or parsed (`proof_v3.go::VerifyOfflineProofV3`),
  and the proof must be `v3.<payload>.<signature>` with a 4627-byte signature in unpadded base64url.
- **HTTP 429 is handled client-side.** `client.go::(*Client).do` retries a throttled request
  transparently: `parseRetryAfter` reads `Retry-After` as delta-seconds, `retryDelay` caps it at
  60s and otherwise uses jittered exponential backoff, and `isRetryable` scopes auto-retry to
  `GET` plus the safe `POST` actions in `client.go::retryablePOSTSuffixes` — `validate`,
  `validate-key`, `check-in`, `check-out`, `ping`, `ping-heartbeat`, `reset-heartbeat`. Creates
  are deliberately excluded: retrying `POST /machines` can burn a second seat, and only you know
  whether that is acceptable. The budget is `DefaultMaxRetries` (3); `WithMaxRetries(0)` hands
  the `*APIError` straight back. The two heartbeat actions need their own entries because
  `/actions/ping-heartbeat` does not end in `/actions/ping` (that is the *process* ping) — and a
  throttled heartbeat that is not retried does not surface as an error, it silently drops the
  machine into `DEAD` (and, under a `require_heartbeat` policy, eventually gets it culled).
- **Every caller-supplied ID is path-escaped before interpolation**
  (`client.go::escapePathSegment`, `client.go::buildURL`), so an ID containing `/`, `?`, or `#`
  cannot redirect a request or inject query parameters.
- **Server error bodies are never trusted to be well-formed.** A non-JSON:API error page falls
  back to a synthetic `UNKNOWN` `*APIError` carrying only the status (`client.go::mapError`).

- **Credentials never print.** The auth transports, `*Client` and `LicenseAttributes` (the
  license `Key`) render `***` under every `fmt` verb, and transport errors carry the request URL
  without its query string, so a `?token=` credential or a presigned storage signature never
  reaches a log (`redaction_test.go`).
- **Responses are bounded and redirects are pinned.** API response bodies are capped (16 MiB,
  1 MiB for error bodies; `http_hardening.go`), and API calls refuse a redirect to another host
  or from https to http — net/http would otherwise forward `Tamga-OTP`, and `Authorization` on
  an https-to-http hop. Your own `CheckRedirect`, if any, still runs first.
- **Signed validation replies** (`WithResponseSigning`, `response_signing.go`) travel in the body:
  a signed 2xx reply is exactly `{"meta":{"signed":{"body","content_digest","signature_input",
  "signature"}}}`, parsed strictly (an unknown or duplicate member, or data after the object, is
  `RESPONSE_SIGNATURE_INVALID`, and a body that tries to be an envelope is never passed through as
  unsigned). It is verified in a fixed order — the envelope, the `signature_input` form (full-match
  patterns, `alg="ml-dsa-87"`), the nonce, the `sha-512` digest of the decoded inner body, the
  4627-byte signature with the validation-response context against **only** the key named by
  `keyid`, then `|created − ts| ≤ 60 s` — against the 11 golden vectors in
  `testdata/ml-dsa-vectors/`. A request that sent a body (validate-key, validate) must be answered
  in the 5-component form and the signature also covers the digest of the request body this client
  sent — recomputed locally from the exact bytes, never read from the reply — so a relay cannot
  strip `scope` members and forward the server's signed VALID of the unscoped call; a body-less
  request (quick-validate) takes the 4-component form, and the wrong form in either direction is
  rejected. The local clock is not used; a reply that fails is never returned, and what the caller
  gets is the verified inner body. Because the digest is over the inner body, a content-coding on
  the HTTP response does not matter. Error replies are matched by their `code`, never by status:
  `LICENSE_SUSPENDED`/`LICENSE_EXPIRED` map at 401 and 422, `BODY_INVALID` is 422
  (`ErrBodyInvalid`), and `SIGNING_KEY_MISSING` (`ErrSigningKeyMissing`) surfaces as an error even
  when `require` is false.

`checkout_license.go`, `checkout_machine.go`, `proof.go`, and everything under
`internal/crypto/` carry a mandatory security review before merge — see
[`SECURITY.md`](SECURITY.md).

## Known gaps

- **`Scope.Version` and `Scope.Checksum` are never sent.** The server rejects the entire
  validate call with `422 SCOPE_NOT_SUPPORTED` the moment either appears, before running any
  validation — so setting them could only break a request that would otherwise have worked.
  `Scope.MarshalJSON` drops both; the fields remain on the struct for source compatibility and
  are documented `Deprecated`. `Scope.Entitlements` and `Scope.Fingerprint`, by contrast, are
  now genuinely enforced: entitlements takes entitlement **codes** (case-insensitive,
  de-duplicated, satisfied by direct or policy-inherited rows; an empty slice asserts nothing),
  and fingerprint matches any machine on the license regardless of heartbeat status.
- **5 of the 23 `ValidationCode` values are unreachable against the patched server.** Each
  constant in `validation.go` is marked reachable or not; do not branch on a value that cannot
  come back today. `ENTITLEMENTS_MISSING` and `FINGERPRINT_SCOPE_MISMATCH` are reachable, and
  since the API patch so are `HEARTBEAT_NOT_STARTED` / `HEARTBEAT_DEAD` (emitted by the
  fingerprint scope when `policy.require_heartbeat` is set) and `TOO_MANY_USERS` (all three
  validate routes). None of those three is an over-limit code, so `ActivateMachine` never rolls
  back on them.
- **`GET /licenses/{id}/entitlements` is not paginable.** The listing unions the license's
  direct entitlements with the ones inherited from its policy, which a single keyset cursor
  cannot describe, so the server accepts `page[after]` and ignores it — the same first page
  comes back forever. `ListEntitlements` never sends `page[after]` and always returns
  `NextCursor == nil`; a license with more than 100 effective entitlements cannot be enumerated
  in full. `ListComponents` is unaffected — keyset pagination genuinely works there.
- **The keyset list routes silently return 25 rows if no `limit` is sent**, with no page
  metadata to reveal the truncation. `ListComponents`, `ListEntitlements` and
  `ListMachineProcesses` therefore send an explicit `limit=100` (the server maximum) when
  `ListOptions.Limit` is unset. `ListMachines` is the exception in the other direction: it is
  **offset**-paginated and does report `meta.page{number,size,total,totalPages}` (surfaced as
  `MachinePage.Page`), so nothing is truncated silently there — but it takes `page[number]` and
  `page[size]` rather than a cursor, and `MachinePage` has no `NextCursor`. The machine
  collection and its own sub-collections genuinely disagree; do not unify them.
- **`Entitlement.Attributes.Inherited`** reports whether the license holds an entitlement
  through its policy. It is only present on the license-scoped list route, hence `*bool` — `nil`
  means "the server did not say", not `false`. An inherited entitlement cannot be detached, and
  `GetEntitlement` returns `404` for it, so list-then-get-each is not a valid pattern here.
  Attaching an already-inherited entitlement directly is refused with `422
  ENTITLEMENT_ALREADY_INHERITED` **only for `kind: "flag"`** — a `kind: "meter"` entitlement can
  be attached directly even when already inherited via policy, because direct attachment is what
  creates the per-license counter row (`MaxValue`/`CurrentValue`) in the first place.
- **`Entitlement.Attributes.Kind`** (`"flag"` or `"meter"`) is always present, on every response
  shape — a required field, never a pointer. `MaxValue`/`CurrentValue` are meaningful only for
  `kind: "meter"` and, like `Inherited`, are only present on the license-scoped list route
  (`*int32`; `nil` means the server didn't say, not zero/unlimited). `MaxValue` is the effective
  cap — `nil` means unlimited, the same convention every other `max_*` field uses. `CurrentValue`
  is the running count and is `0` (not `nil`) once present but never incremented — `0` can also
  mean "only inherited via policy, never directly attached", since only a direct attachment
  carries a counter at all; check `Inherited` to tell the two apart. Track usage with
  `IncrementEntitlementUsage`/`DecrementEntitlementUsage`/`ResetEntitlementUsage` — mirroring
  `PingHeartbeat`/`ResetHeartbeat`'s shape one path segment deeper
  (`.../entitlements/{id}/actions/{increment,decrement,reset}`), each returning the full
  `Entitlement` so the caller sees the fresh values without a second round trip. Both increment
  and decrement default to `1` and clamp to a minimum of `1` server-side; decrement floors at
  `0`. All three require the entitlement to be **directly** attached to the license (404 if only
  policy-inherited), and increment/decrement fail with `ErrMeterLimitExceeded` (`422
  METER_LIMIT_EXCEEDED`) once `current_value + increment` would exceed `max_value` — read
  `(*APIError).MeterEntitlementID` to learn which entitlement hit its cap:

  ```go
  three := int32(3)
  ent, err := client.IncrementEntitlementUsage(ctx, licenseID, entitlementID, &three)
  if errors.Is(err, tamga.ErrMeterLimitExceeded) {
      var apiErr *tamga.APIError
      errors.As(err, &apiErr)
      id, _ := apiErr.MeterEntitlementID()
      log.Printf("entitlement %s hit its meter cap", id)
  }
  ```
- **`QuickValidate` does not always record the validation.** The server skips the
  `last_validated_at` write whenever the request carries an `Origin` header, and the response is
  byte-identical either way. Only the session-cookie transport sets `Origin` in this SDK, but a proxy or service mesh can also add one — and
  a license whose `last_validated_at` stays NULL reports `INACTIVE` and keeps firing
  check-in-overdue webhooks. Use `ValidateByID` when the write must be guaranteed.
- **Machine `Memory` and `Disk` are MEGABYTES, not bytes** — on both `MachineAttributes` and
  `CreateMachineOptions`. Reporting 16 GiB as `17179869184` rather than `16384` inflates the
  license's memory counter by 1048576× and trips `MEMORY_LIMIT_EXCEEDED` on its next activation.
- **The machine heartbeat window is policy-driven, and `DefaultHeartbeatInterval` still is
  not.** The server judges a machine against its policy's `heartbeat_duration` when that field
  is set, and falls back to 600s only when it is null. `DefaultHeartbeatInterval` is window/3
  computed against that 600s fallback, so on a policy with a shorter `heartbeat_duration` it
  pings too slowly and machines read `DEAD` between ticks. Read the real window with
  `HeartbeatIntervalForLicense` (or `GetLicensePolicy` plus
  `PolicyAttributes.HeartbeatInterval`) and pass the result to `NewHeartbeatScheduler`.
  Do **not** derive it from `MachineAttributes.NextHeartbeatAt`: that field is computed against
  the policy on `GetMachine`/`ListMachines`/`CheckOutMachine`/`GenerateOfflineProof` and against
  the 600s fallback on `CreateMachine`/`PingHeartbeat`/`ResetHeartbeat`/`UpdateMachine`, and a
  caller holding a `Machine` cannot tell which kind it has. The route a scheduler naturally
  calls is the wrong one.
- **Heartbeat intervals are floored at one second.** `NewHeartbeatScheduler`,
  `NewProcessHeartbeatScheduler` and `PolicyAttributes.HeartbeatInterval` all raise a *positive*
  interval below 1s up to exactly 1s. Passing `0` still means "use the default" and is
  unchanged; what changed is that `500 * time.Millisecond` now becomes `1 * time.Second` instead
  of being passed through. `time.NewTicker` only panics on a non-positive interval, so a
  sub-second one used to sail through — and `time.NewTicker(time.Millisecond)` ticks a thousand
  times a second, which through this SDK's own scheduler measures at **999 ping requests per
  second**. It is easy to land there by accident, because these parameters are `time.Duration`
  while the policy's `heartbeat_duration` counts whole *seconds*. No policy-expressible window
  is lost to the floor: `heartbeat_duration` 1 and 2 are still served (their windows divide to
  333ms and 666ms and are raised to 1s), just with less slack for a dropped ping. A stored
  `heartbeat_duration` of `0` is a zero-length window no ping rate can hold at all, and keeps
  falling back to the 600s default rather than pinging every second to fail.
- **`GET /policies/{id}` is not callable with a license key.** It authorizes on `policy.read`,
  which is absent from the `LicenseToken` role's permission set, so `GetPolicy` returns `403`
  unconditionally under `WithLicenseKey` — no policy setting changes that. `GetLicensePolicy`
  returns the identical `policies` resource through `GET /licenses/{id}/policy`, which
  authorizes on `license.read`; that is the one an embedded client should call.
- **`GET /licenses/{id}` is not license-scoped, and returns the key in plaintext.** The server
  applies `require_license_scope` to exactly five routes — validate, validate-key,
  quick-validate and both check-outs — and no machine or license read is among them, while a
  `LicenseToken` holds `machine.read`/`machine.update`/`machine.delete` by default. A license
  key can therefore read, patch and delete any machine in the account and read any license's
  `attributes.key`. This is a server-side exposure the SDK cannot fix; it is documented here
  rather than papered over.
- **Nothing server-side reaps a process row.** The reaper that would delete a process whose 30s
  heartbeat window lapsed is dead code, and `ProcessAttributes` carries no heartbeat status that
  would reveal one had gone stale, so a row created by `CreateProcess` lives until a client
  deletes it — and every surviving row counts against the policy's `max_processes`. Pair every
  `CreateProcess` with a `DeleteProcess`; `(*ProcessHeartbeatScheduler).Dispose(ctx)` is that
  call wired to the process a scheduler was already pinging.
- **`HeartbeatStatus == DEAD` is route-dependent — and never meant deletion on any of them.**
  The heartbeat routes cannot report it: `PingHeartbeat` writes `last_heartbeat_at = NOW()` and
  only then derives the status from it, so it answers `ALIVE` or `RESURRECTED`, and
  `ResetHeartbeat`/`CreateMachine` answer `NOT_STARTED` — a `case DEAD` branch written against a
  ping is dead code. Five routes do report it: `GetMachine`, `ListMachines`, `CheckOutMachine`
  (on `MachinePayload.Data`, after `MachineFile.Verify`), `GenerateOfflineProof` (on the
  `*Machine` it returns) and `UpdateMachine`. The first four also join the policy, so their
  `HeartbeatStatus` and `NextHeartbeatAt` are measured against the real `heartbeat_duration`
  rather than the 600s fallback; `UpdateMachine` is the counterexample that keeps the rule
  honest — a write that touches none of the heartbeat columns, so it judges an untouched
  timestamp and can say `DEAD`, while its `UPDATE … RETURNING` omits the policies join and lands
  on the fallback for both fields. Read the rule as being about which columns a statement
  touched, not about the HTTP verb. Wherever it
  appears, `DEAD` reports staleness, not deletion: the server computes it purely from
  `last_heartbeat_at` versus the window and never consults `require_heartbeat`, and the culling
  job early-returns unless that column is true — it **defaults to false**, so on a default policy
  nothing is ever culled and `heartbeat_cull_strategy`/`heartbeat_resurrection_strategy` are both
  dead letters. The scheduler rule is status-independent: **never stop on any status.**
  `HeartbeatScheduler.Run` does not, and only context cancellation ends its loop. The only
  terminal signal is a **404 `NOT_FOUND` from the ping itself**
  (`errors.Is(err, tamga.ErrNotFound)`) — trigger re-activation from that.
- **`HasEntitlement` fetches exactly one page** (100 entitlements, the server's max page size)
  and caches codes in memory for 60s. That page is also the ceiling — the route cannot be
  paginated, so a `false` result is authoritative only for licenses holding at most 100
  effective entitlements. Do not gate features on it above that.
- **`CheckUpgrade`'s "no update" answer is deliberately ambiguous.** `GET
  /releases/actions/upgrade` takes four **required** query parameters — `product` (a UUID, not a
  code), `platform`, `filetype` (one word, not a filename) and `version` — plus optional
  `channel`, `constraint` and `package`; omitting `channel` matches every channel including alpha and dev,
  and omitting `constraint` means patch-only. A `204` means either "no newer release matches"
  **or** "a newer release exists and this license is not entitled to move to it", and the server
  refuses to distinguish them so that a refusal cannot leak a release's existence. `CheckUpgrade`
  therefore returns `(release, offered, error)`; report `offered == false` as "no update is
  available to you", never as "you are on the latest version". A suspended license is the one
  explicit refusal — `403`, checked before the `204` branch is reached.
- **Artifact publishing is out of scope; artifact *download* no longer is.** This bullet used to
  say the download route returned 403 for every real client because no role held
  `artifact.download`. That was true when it was measured and is not true now: the server granted
  `artifact.read` and `artifact.download` to the license-token role and routed a real handler, so
  `ListReleaseArtifacts`, `GetArtifact`, `ArtifactDownloadURL` and `DownloadArtifact` all work
  under a license key. `artifact.create`/`update`/`delete` are still absent from that role, so
  creating, updating, deleting and uploading an artifact remain unwrapped — those are
  build-pipeline calls made with a product or environment token.
- **A machine's `group` and `owner` sub-resources are not wrapped either.**
  `GET|PATCH /machines/{id}/{group,owner}` return `groups` and `users` resource types this SDK
  does not model, and reassigning a machine's owner or group is an admin-console concern rather
  than an embedded-client one. A deliberate scope decision, not an oversight.
- **No RFC 9421 response-signature verification** — no API response is ever signed today, so
  there is nothing to verify.

## Documentation

- [pkg.go.dev/github.com/tamga-sh/tamga-go](https://pkg.go.dev/github.com/tamga-sh/tamga-go) —
  generated API reference.
- [tamga.sh](https://tamga.sh) — product documentation and the API protocol reference.
- [`examples/`](examples) — runnable programs for every major flow.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — dev setup and PR expectations.
- [`SECURITY.md`](SECURITY.md) — vulnerability reporting and the offline-format compatibility
  warning.

## License

MIT — see [LICENSE](LICENSE).
