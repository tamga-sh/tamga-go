// Package crypto holds the unexported cryptographic primitives backing
// license/machine checkout verification and offline proof verification.
//
// This package is internal by Go's own import-restriction rules: nothing
// outside github.com/tamga-sh/tamga-go can import it. That is a deliberate
// API design choice, not an accident of file placement — a consumer of
// this SDK should call (*LicenseFile).Verify(), never
// internal/crypto.VerifyMLDSA87() directly. Enforcing that boundary at
// compile time is more reliable than enforcing it through documentation.
//
// # File map
//
//   - mldsa.go     stdlib crypto/mldsa wrapper — ML-DSA-87 (FIPS 204, pure, context string) verify, SPKI parse, kid
//   - aesgcm.go    stdlib crypto/cipher + crypto/aes wrapper — AES-256-GCM open/seal
//   - hkdf.go      golang.org/x/crypto/hkdf wrapper — the module's one external dependency
//
// stdlib covers every scheme this SDK verifies against except HKDF, which
// derives the AES-256-GCM key for BOTH offline file formats (license and
// machine — see hkdf.go for the salt/info split between them).
// golang.org/x/crypto/hkdf has no stdlib equivalent, which is why it is this
// module's sole external dependency.
//
// Every file in this package is implemented, tested, and has passed a
// dedicated security review — see ../SECURITY.md.
package crypto
