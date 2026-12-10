# Security Policy

## Scope

`tamga-go` is a client SDK: it makes HTTP calls to a Tamga API server and, more sensitively,
implements from-scratch offline cryptographic verification of license/machine checkout files and
offline proofs. The highest-risk code in this repository lives in:

- [`checkout_license.go`](checkout_license.go) — `.lic` file parsing and ML-DSA-87/AES-256-GCM
  verification.
- [`checkout_machine.go`](checkout_machine.go) — `.machine` file parsing and ML-DSA-87
  verification.
- [`proof_v3.go`](proof_v3.go) — offline proof (`v3.`) verification.
- [`response_signing.go`](response_signing.go), [`response_envelope.go`](response_envelope.go) —
  signed validation responses and their strict body envelope.
- [`internal/crypto/`](internal/crypto) — the underlying primitive wrappers all of the above
  build on (`mldsa.go` is the one asymmetric verifier, over the standard library's
  `crypto/mldsa`).

Every file in this list carries a mandatory security review before any change merges — see
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## Supported Versions

This SDK is on its `1.x` series (latest release: `v1.2.0`). The two most recent minor versions
receive security patches.

## Reporting a Vulnerability

**Do not open a public GitHub issue for a suspected security vulnerability.**

Report it privately via GitHub's [private vulnerability reporting](https://github.com/tamga-sh/tamga-go/security/advisories/new)
feature on this repository. Include:

- The affected file(s)/function(s) and, if possible, a minimal reproduction.
- Whether the issue is a verification bypass (a forged `.lic`/`.machine` file or offline proof
  that this SDK would incorrectly accept as valid), an information leak, a denial-of-service via
  malformed/adversarial input, or something else.
- The version (git commit or tagged release) you tested against.

You should receive an initial response within 5 business days. Confirmed vulnerabilities will be
fixed in a private branch and disclosed via a GitHub Security Advisory alongside the patched
release; we will credit reporters who wish to be credited.

## What Counts as a Vulnerability Here

Given this SDK's actual attack surface (an offline file/proof verifier, not a server), the
highest-severity class of bug is **a verifier that accepts something it should reject** — for
example:

- `(*LicenseFile).Verify` / `(*MachineFile).Verify` accepting a signature computed over the wrong
  bytes (see the base64-string-vs-decoded-bytes gotcha documented throughout `checkout_*.go`).
- Any verifier accepting a signature that is not exactly 4627 bytes, or made by a key that is not
  a 2614-byte ML-DSA-87 SPKI with the fixed 22-byte prefix (`internal/crypto/mldsa.go`).
- **Cross-format or context confusion:** any verifier accepting a signature made with a different
  or an empty FIPS 204 context string — a machine file accepted by the licence-file verifier, a
  licence file by the machine-file verifier, a file signature as an offline proof or a validation
  reply. The context is fixed by the function the caller chose (`tamga/license-file/v1`,
  `tamga/machine-file/v1`, `tamga/offline-proof/v3`, `tamga/validation-response/v1`) and must
  never be derived from the certificate's `BEGIN` label, the `alg`, or anything else in the file;
  each parser also requires its own exact label.
- A file or proof carrying an `alg`, proof prefix or key of a retired scheme (a `+v2` suffix,
  `v1x0.`, `v2.`, any non-ML-DSA-87 key or `alg`) being verified instead of rejected: the `alg` is
  matched exactly, before any signature work, and there is no fallback.
- A signed validation reply being accepted with an envelope that is not exactly
  `{"meta":{"signed":{body,content_digest,signature_input,signature}}}` (an unknown or duplicate
  member), verified with a key other than the one its `keyid` names, or passed through as an
  unsigned reply after a failed envelope.
- `(*LicenseFile).Verify` accepting a `.lic` file whose payload carries no signed `meta` claims
  (`ErrMissingClaims`). A file whose `ttl`/`expiry` lived outside the signed bytes would make
  every trial file valid forever.
- `(*LicenseFile).Verify` accepting a `.lic` file whose signed `exp` claim has passed by more
  than the 60-second clock-skew tolerance (`clockSkewToleranceSeconds`, `checkout_license.go`),
  or widening that tolerance — the local clock is under the attacker's control, so every extra
  second of allowance is a free extension on an expired file.
- `VerifyOfflineProofV3` decoding or parsing the payload before the signature over its base64url
  segment has verified.
- Any timing side-channel in signature/tag comparison that could help an attacker forge a valid
  file/proof without the private key.

A verifier that is *too strict* (rejects a genuinely valid, server-issued file) is a correctness
bug, not primarily a security one, but is still worth reporting if you believe it has security
implications (e.g. it could be leveraged for a denial-of-service against license activation).

## Known, Deliberate Non-Vulnerabilities

The following are intentional design decisions, not bugs, and reports about them will be closed
without action (though corrections/clarifications to this list are welcome):

- A `.machine` file checked out without a `ttl` carries no signed `exp`, so
  `(*MachineFile).Verify` (`checkout_machine.go`) has no expiry to enforce for it — it genuinely
  never expires, and the absence of `exp` is not an error. A file that does carry `exp` is
  enforced.
- Auth is not currently enforced server-side on the license/machine validate/check-in endpoints
  (a server-side gap, not a client-side one) — this SDK still always sends its configured
  credentials for forward-compatibility.
- The jitter added to retry backoff uses `math/rand`, not `crypto/rand`
  (`client.go::retryDelay`). It only has to desynchronize a retrying fleet; it is not a secret
  and predicting it grants nothing.

## Compatibility Warning — ML-DSA-87 only (1.7.0)

Tamga signs every offline artifact and every signed validation reply with ML-DSA-87 (FIPS 204,
pure), each format under its own context string, and this SDK verifies nothing else. The Ed25519,
RSA and ECDSA P-256 verifiers of 1.6.x, with their tests and fixtures, were removed rather than
deprecated; an old `alg`, proof prefix or scheme is a verification error and there is no fallback
path. The SDK must be upgraded together with the server release that moved to ML-DSA-87, and it
needs Go 1.27 or newer (`crypto/mldsa`).

- `(*LicenseFile).Verify` and `(*MachineFile).Verify` accept only `base64+ml-dsa-87` and
  `aes-256-gcm+ml-dsa-87` (an exact match, before any signature work, because the `alg` is not
  signed). Files issued by an older server fail with `ErrUnsupportedAlgorithm`; check out fresh
  ones.
- Offline proofs are `v3.<payload>.<signature>` only (`VerifyOfflineProofV3`). `v1x0.` and `v2.`
  proofs are refused as malformed.
- Public keys are 2614-byte SPKI DER (`30820a32300b060960864801650304031303820a2100` prefix plus
  the 2592-byte raw key). Customers must embed the account's **new** ML-DSA-87 public key (from
  `GET /v1/accounts/{id}/signing-keys`, the `ml_dsa_87` entry); a key of an earlier generation
  verifies nothing. A `kid` is the first 8 bytes of SHA-384 over the decoded SPKI DER, lower-case
  hex.
- Signed validation responses are requested with `Tamga-Accept-Signature: algorithm="ml-dsa-87";
  nonce="…"` and travel in the body as `{"meta":{"signed":{…}}}`, with a `sha-512` digest of the
  inner body and a 4627-byte signature; there are no signature response headers any more.

Behaviour that did not change, and still fails closed: the signature covers the base64 *string*
bytes of `enc` (not the decoded bytes) and is checked before `enc` is split, decoded or
decrypted; the signed `exp` is enforced with the 60-second `clockSkewToleranceSeconds`; a
correctly-signed file whose payload carries no `meta` is `ErrMissingClaims`; both file formats
derive their AES-256-GCM key with HKDF-SHA256 (`internal/crypto/hkdf.go`); an encrypted machine
file's `enc` is `"<nonce_b64>.<ciphertext_b64>"`, two separately base64-encoded halves.
