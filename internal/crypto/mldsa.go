// Package crypto — mldsa.go is the one asymmetric verifier in this module:
// ML-DSA-87 (FIPS 204, pure mode) with a context string per signed format,
// the only signature Tamga produces.
//
// Public keys travel as SubjectPublicKeyInfo DER: a fixed 22-byte prefix
// (OID 2.16.840.1.101.3.4.3.19, id-ml-dsa-87) followed by the 2592-byte raw
// key, 2614 bytes in all. Signatures are the raw FIPS 204 encoding, exactly
// 4627 bytes.
package crypto

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/hex"
	"errors"
)

// FIPS 204 context strings, one per signed format. One account key signs all
// of them, so the context is what stops a signature made for one format from
// verifying as another over the same bytes. A verifier picks the context from
// what it set out to verify, never from anything inside the signed payload.
const (
	ContextLicenseFile        = "tamga/license-file/v1"
	ContextMachineFile        = "tamga/machine-file/v1"
	ContextOfflineProof       = "tamga/offline-proof/v3"
	ContextValidationResponse = "tamga/validation-response/v1"
	// ContextOfflineBundle signs the envelope of a .tamga offline activation
	// bundle (module 21). The two files inside keep their own contexts.
	ContextOfflineBundle = "tamga/offline-bundle/v1"
)

const (
	// MLDSA87SignatureSize is the exact length of an ML-DSA-87 signature.
	MLDSA87SignatureSize = mldsa.MLDSA87SignatureSize
	// MLDSA87RawKeySize is the length of the raw public key inside the SPKI.
	MLDSA87RawKeySize = mldsa.MLDSA87PublicKeySize
	// MLDSA87SPKISize is the exact length of an ML-DSA-87 SubjectPublicKeyInfo DER.
	MLDSA87SPKISize = spkiPrefixSize + MLDSA87RawKeySize
	spkiPrefixSize  = 22
	// keyIDPrefixBytes is how much of the SHA-384 digest a kid keeps.
	keyIDPrefixBytes = 8
)

// spkiPrefix is the DER header every ML-DSA-87 SPKI starts with: SEQUENCE
// (2610), AlgorithmIdentifier SEQUENCE { OID 2.16.840.1.101.3.4.3.19 } with
// absent parameters, BIT STRING (2593) with zero unused bits.
var spkiPrefix = [spkiPrefixSize]byte{
	0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
	0x65, 0x03, 0x04, 0x03, 0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
}

// ErrNotMLDSA87 is returned by ParseSPKI for a key that is not an ML-DSA-87
// SubjectPublicKeyInfo (another algorithm, another parameter set, a raw key,
// trailing bytes).
var ErrNotMLDSA87 = errors.New("tamga: public key is not an ML-DSA-87 SubjectPublicKeyInfo")

// ParseSPKI parses a SubjectPublicKeyInfo DER blob and requires it to be an
// ML-DSA-87 key: exactly 2614 bytes, starting with the fixed id-ml-dsa-87
// prefix. The DER of this structure has no optional parts, so a prefix and
// length check is a complete parse.
func ParseSPKI(der []byte) (*mldsa.PublicKey, error) {
	if len(der) != MLDSA87SPKISize || !bytes.HasPrefix(der, spkiPrefix[:]) {
		return nil, ErrNotMLDSA87
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), der[spkiPrefixSize:])
	if err != nil {
		return nil, ErrNotMLDSA87
	}
	return pub, nil
}

// MarshalSPKI wraps a raw ML-DSA-87 public key in its SubjectPublicKeyInfo DER.
func MarshalSPKI(pub *mldsa.PublicKey) []byte {
	raw := pub.Bytes()
	out := make([]byte, 0, spkiPrefixSize+len(raw))
	out = append(out, spkiPrefix[:]...)
	return append(out, raw...)
}

// KeyIDFromSPKI is the kid of a key: the first 8 bytes of SHA-384 over its
// SPKI DER bytes, lower-case hex (16 characters).
func KeyIDFromSPKI(der []byte) string {
	sum := sha512.Sum384(der)
	return hex.EncodeToString(sum[:keyIDPrefixBytes])
}

// VerifyMLDSA87 verifies a pure ML-DSA-87 signature of message under pub with
// the given FIPS 204 context string.
//
// It returns false, never panics, for a nil key, a key of another parameter
// set, a signature that is not exactly 4627 bytes or an empty context: every
// Tamga signature carries its format's context, so an empty one is always a
// caller bug or an attack, never a valid request.
func VerifyMLDSA87(pub *mldsa.PublicKey, context string, message, sig []byte) bool {
	if pub == nil || context == "" || len(sig) != MLDSA87SignatureSize {
		return false
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return false
	}
	return mldsa.Verify(pub, message, sig, &mldsa.Options{Context: context}) == nil
}
