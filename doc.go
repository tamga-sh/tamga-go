// Package tamga is the official Go SDK for Tamga. Integrate license
// activation, offline verification, and machine management into your Go
// applications.
//
// Import path: github.com/tamga-sh/tamga-go — the module path is the
// package's import path, with no pkg/ nesting, so the public API sits at
// the top level rather than behind an internal pkg/ directory.
//
// # Getting started
//
// Construct a Client with New, providing an account ID and an auth
// transport (WithLicenseKey is the primary transport for embedded/client
// SDKs and this package's own default):
//
//	client, err := tamga.New("your-account-id", tamga.WithLicenseKey("YOUR-LICENSE-KEY"))
//	if err != nil {
//		log.Fatal(err)
//	}
//	productID := "YOUR-PRODUCT-UUID"
//	license, meta, err := client.ValidateByKeyWithScope(context.Background(), "YOUR-LICENSE-KEY",
//		&tamga.Scope{Product: &productID})
//
// A nil error does not mean the license is valid: check meta.IsValid().
// Always name your product (Scope.Product or WithProductID) — an account's
// keys and licenses are shared across all its products. See the README's
// "Secure integration checklist" for the complete set of checks, and note its
// trust-anchor rule: verify offline files only against public keys compiled
// into your build (NewSigningKeySetFromPublicKeys), never against a key set
// fetched at runtime.
//
// # Testing
//
// The tamgatest subpackage (github.com/tamga-sh/tamga-go/tamgatest) signs
// licence files, machine files, offline proofs and validation responses with
// a throwaway ML-DSA-87 key, for an application's own tests. It is test
// only; see its package documentation and the README's "Testing your
// integration" section.
//
// # Offline activation
//
// OfflineActivator runs the air-gapped activation flow: CreateRequest builds a
// tor1 request for the customer to carry to the offline activation page,
// ImportBundle installs the signed bundle that comes back, VerifyInstalled
// re-verifies it at every start against a trusted time that a set-back system
// clock cannot move, and CreateDeactivationReceipt hands the seat back. The
// state is sealed (StateBackend, FileStateBackend). See the README's "Offline
// activation" section.
//
// # Authentication
//
// Authentication is enforced server-side on every endpoint this package
// calls. For the default license-key transport there is one precondition
// that is easy to miss and accounts for most "everything 401s" reports:
// the license's policy must set authentication_strategy to LICENSE or
// MIXED. That column defaults to TOKEN, and under TOKEN (or NONE) a raw
// license key is rejected with 401 LICENSE_NOT_ALLOWED — match it with
// errors.Is against ErrLicenseNotAllowed. It is a configuration
// precondition, not a transient failure; retrying will not fix it.
//
// Two other 401s come from the same gate: ErrLicenseSuspended (a
// suspended license never authenticates) and ErrLicenseExpired (an
// expired license, but only when its policy uses REVOKE_ACCESS — every
// other expiration strategy still authenticates and reports EXPIRED from
// a validate call instead).
//
// A license key authenticates as a narrower role than a bearer token:
// Client.ResetHeartbeat and Client.GenerateOfflineProof are role-gated
// above it and return 403 unconditionally under WithLicenseKey.
//
// # Machine fingerprints
//
// The server stores a fingerprint verbatim — no length limit, no CHECK, no
// normalisation — and its uniqueness constraint is over the raw bytes, per
// license. So "ABC-123", "abc-123" and " ABC-123 " are three machines
// holding three seats against the same policy limit. CanonicalFingerprint
// takes caller-chosen labelled components and returns a stable 64-character
// hex digest that collapses the whitespace variants and makes the caller's
// component order irrelevant, while deliberately preserving case.
//
// It reads no hardware identifiers, and that is not an omission: what
// identifies a machine is a product decision. A cloned VM template shares
// its board and disk serials, a container has none, and a replaced
// motherboard changes them — no default is right for both a desktop
// application and a Kubernetes sidecar. Choose the components, then pass
// them in.
//
// Hardware detection is a separate, opt-in API: NewDetector (or
// Client.DetectFingerprint) reads one hardware identifier, namespaced by the
// account UUID, and returns a HardwareFingerprint whose source and strength
// ActivateMachineWith records in the machine metadata. See the "Hardware
// fingerprints" section of the README.
//
// The server rates every fingerprint itself, from the source label alone:
// MachineAttributes carries FingerprintScheme, FingerprintSource,
// FingerprintStrength (a FingerprintStrength, distinct from Strength) and
// FingerprintBelowMinimum against PolicyAttributes.FingerprintMinStrength,
// and ListMachinesOptions.FingerprintStrengths filters the machine list by it.
// The minimum only warns; the server never refuses an activation over it.
//
// # Artifacts
//
// Once CheckUpgrade reports a newer release, ListReleaseArtifacts and
// GetArtifact describe its uploaded files and DownloadArtifact fetches the
// bytes. The download route answers a 303 redirect to a short-lived
// presigned storage URL by default; this package never lets that redirect
// be followed, because the redirected request can carry the raw license key
// to a host that is not the Tamga API. See ArtifactDownloadURL.
//
// A license key can read and download artifacts but not create, update or
// delete them — publishing a build is a pipeline concern carried out with a
// product or environment token, and those routes are deliberately not
// wrapped here.
//
// See the examples/ directory (not part of this package, run individually
// via `go run ./examples/<name>`) for full runnable programs covering
// validation, check-in, offline license/machine file verification, the
// machine lifecycle, and entitlement checks. The protocol reference this
// package implements against is published at https://tamga.sh.
//
// # Offline files and signatures: ML-DSA-87 only
//
// Every asymmetric signature Tamga produces is ML-DSA-87 (FIPS 204, pure
// mode, quantum-resistant), 4627 bytes, verified with Go's crypto/mldsa;
// public keys are SubjectPublicKeyInfo DER (2614 bytes, standard base64) and a
// key's kid is the first 8 bytes of SHA-384 over that DER, lower-case hex.
// Minimum server version: 0.6.0. Files, proofs and keys made before it do
// not verify. Minimum Go version: 1.27, the first with crypto/mldsa.
//
// Each signed format is verified with its own FIPS 204 context string, chosen
// by the method you call and never read from the payload:
//
//	licence file              tamga/license-file/v1
//	machine file              tamga/machine-file/v1
//	offline proof v3          tamga/offline-proof/v3
//	signed validation reply   tamga/validation-response/v1
//
// A signature made for one format therefore never verifies as another, even
// over identical bytes.
//
// LicenseFile.Verify and MachineFile.Verify accept exactly two alg strings:
// AlgBase64MLDSA87 ("base64+ml-dsa-87") and AlgAES256GCMMLDSA87
// ("aes-256-gcm+ml-dsa-87"). Anything else is ErrUnsupportedAlgorithm
// before any crypto runs; there is no fallback to another algorithm. The
// signed payload must carry the meta claims modeled by LicenseFileClaims (iat,
// exp, jti, kid), and the signed exp is enforced with a 60-second clock-skew
// tolerance; a payload without them is ErrMissingClaims. The license-file and
// machine-file AES keys are HKDF-SHA256 derived (unchanged).
//
// Machine files are verified exactly like license files and take no scheme
// argument: the account's one ML-DSA-87 key signs both, each with its own
// context string. Use MachineFile.Now to
// supply a trusted timestamp, as with LicenseFile.Now.
//
// An encrypted machine file's Enc is "<nonce_b64>.<ciphertext_b64>" — two
// separately base64-encoded halves — where an encrypted .lic file's Enc is a
// single base64 blob of nonce||ciphertext||tag. See MachineFile.Verify.
//
// Offline proofs are "v3.<payload>.<signature>"; see VerifyOfflineProofV3.
// Signed validation responses (alg="ml-dsa-87") carry their signature in the
// body, as a {"meta":{"signed":{...}}} envelope, not in headers; see
// WithResponseSigning.
//
//   - transport.go          AuthTransport implementations (Bearer/Basic/License/Cookie/query)
//   - license.go            License resource, ValidateByKey/ByID/QuickValidate, CheckIn
//   - machine.go            Machine/Component/Process CRUD, heartbeats, schedulers
//   - machine_read.go       Machine get/list/update, fingerprint lookup, re-activation
//   - process_read.go       Machine process listing, process delete, scheduler disposal
//   - validation.go         ValidationCode string enum (23 values, 18 reachable)
//   - entitlement.go        Entitlement resource (flag/meter kind), list/get/HasEntitlement, meter increment/decrement/reset
//   - policy.go             LicenseScheme/OverageStrategy/heartbeat enums, Policy resource
//   - policy_read.go        Policy/license reads, policy-derived heartbeat window
//   - release.go            Release resource and the auto-update check
//   - artifact.go           Artifact resource, list/get, presigned download URL
//   - fingerprint.go        CanonicalFingerprint — stable machine fingerprints
//   - hardware_*.go         Hardware fingerprint detection: Detector, per-OS readers, parsers
//   - health.go             Unauthenticated /v1/health probe
//   - checkout_license.go   .lic file parse/verify (ML-DSA-87 signature + HKDF-derived AES key)
//   - checkout_machine.go   .machine file parse/verify (ML-DSA-87 signature + HKDF key)
//   - signing_key.go        Published signing keys, kid derivation, SigningKeySet
//   - checkout_key_set.go   Rotation-aware VerifyWithKeySet for .lic and .machine files
//   - proof.go, proof_v3.go Offline proof generate, and v3 verification (ML-DSA-87)
//   - errors.go             JSON:API error model, APIError with Is()/As() code matching
//
// internal/crypto/ holds the unexported cryptographic primitives backing
// checkout_license.go, checkout_machine.go, and proof.go. It is not
// importable outside this module — consumers call LicenseFile.Verify() and
// friends, never a crypto primitive directly. See internal/crypto/doc.go.
package tamga
