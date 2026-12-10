package tamga

// checkout_key_set.go holds the rotation-aware verification entry points:
// (*LicenseFile).VerifyWithKeySet and (*MachineFile).VerifyWithKeySet.
//
// They are additive. (*LicenseFile).Verify and (*MachineFile).Verify keep
// their exact signatures and behaviour and remain the right call for an
// application that holds one key and knows it — these are for the case that
// one key cannot express: an account that has rotated, where an authentic
// file may have been signed by a key that is no longer current.
//
// # Ordering, and why it is not the obvious way round
//
// The obvious implementation reads the file's kid claim first and uses it to
// look a key up. That inverts the one rule the rest of the checkout code is
// built on and states in (*LicenseFile).Verify's own doc comment —
// "an attacker-controlled file never reaches any decoding/decryption/
// JSON-parsing step without first passing signature verification" — because
// the claim lives INSIDE the signed (and possibly encrypted) payload, so
// reading it means parsing attacker-supplied bytes before anything has
// vouched for them.
//
// So these do the opposite. Every key in the set is tried against the
// signature first, and the success path never touches the payload
// unverified: that documented invariant stays literally true for every file
// that verifies. The claim is read only after every key has failed — at
// which point the file is already known not to be authentic under anything
// the caller trusts, it is going to be rejected either way, and the only
// remaining question is which of two errors to report. Its value picks an
// error label and is used for nothing else. It can never introduce a key,
// only select among keys the caller already supplied, which is the same
// discipline JWS kid handling needs and for the same reason.
//
// The cost is at most one signature check per key the account has ever
// held. For ML-DSA-87 that is well under a millisecond, on a set that is
// realistically a handful of entries.

import (
	"encoding/base64"
	"fmt"

	internalcrypto "github.com/tamga-sh/tamga-go/internal/crypto"
)

// VerifiedLicenseFile is what (*LicenseFile).VerifyWithKeySet returns: the
// same payload (*LicenseFile).Verify produces, plus the key it actually
// verified under.
//
// A distinct type rather than a field added to LicensePayload, deliberately:
// adding a field to a struct callers may build with an unkeyed composite
// literal breaks their build, and on a 1.x module whose consumers pin ^1.2
// and upgrade into patches automatically that is not a cost worth paying for
// a diagnostic.
type VerifiedLicenseFile struct {
	// Payload is exactly what (*LicenseFile).Verify returns for the same
	// file — the decoded licence and the signed claims.
	Payload *LicensePayload
	// Key is the published key whose signature check passed.
	//
	// Worth inspecting even on success: Key.IsRetired() means the file is
	// authentic and was issued before the account's last rotation. Nothing
	// is wrong with it, and it must not be reported to a user as a problem
	// — but whatever hands these files out is due a fresh checkout.
	Key SigningKey
}

// VerifiedMachineFile is what (*MachineFile).VerifyWithKeySet returns — see
// VerifiedLicenseFile, which it mirrors exactly.
type VerifiedMachineFile struct {
	// Payload is exactly what (*MachineFile).Verify returns for the same
	// file.
	Payload *MachinePayload
	// Key is the published key whose signature check passed;
	// Key.IsRetired() reports a pre-rotation file.
	Key SigningKey
}

// VerifyWithKeySet is (*LicenseFile).Verify against a set of trusted keys
// instead of a single one — the call that makes an account's signing-key
// rotation survivable for files already in the field.
//
// A file signed before a rotation verifies as long as the retired key is
// still in the set. The outcomes:
//
//   - it verifies under some key in the set → success. Inspect
//     VerifiedLicenseFile.Key.IsRetired() to learn whether that key was the
//     current one.
//   - no key in the set verifies it → ErrInvalidSignature, its message
//     listing the set's kids. The unverified payload is never decoded to
//     guess why: a file signed by a key this build does not carry and a
//     forged file look the same, and the kid inside either is
//     attacker-controlled. Ship new public keys in a release before the
//     account rotates (a client app must not fetch keys at runtime — see
//     SigningKeySet's trust-anchor note).
//   - the file's alg is not one of the two ML-DSA-87 values →
//     ErrUnsupportedAlgorithm, before any key is tried. Same error, same
//     ordering, as Verify.
//   - a held key verified and decryption then failed → ErrDecryptionFailed.
//     The wrong licence key, never a forgery: the signature already passed.
//   - the set holds nothing usable (it is empty) → ErrNoUsableSigningKey.
//     Nothing about the file was judged, because there was nothing to judge
//     it against.
//
// Everything past a successful signature check is identical to Verify: the
// same decode, the same decryption under licenseKey for an
// AlgAES256GCMMLDSA87 file, the same ErrMissingClaims for a payload with no claims
// and the same *ExpiredError from the signed exp claim, with the same
// clockSkewToleranceSeconds allowance and the same overridable f.Now clock.
//
// licenseKey is required only for the encrypted variant, exactly as in
// Verify — pass "" for a plain AlgBase64MLDSA87 file.
func (f *LicenseFile) VerifyWithKeySet(keys *SigningKeySet, licenseKey string) (*VerifiedLicenseFile, error) {
	return f.VerifyWithKeySetOptions(keys, licenseKey)
}

// VerifyWithKeySetOptions is VerifyWithKeySet with caller-chosen checks — see
// (*LicenseFile).VerifyWithOptions for the options and the fixed order of
// checks, which are identical here.
func (f *LicenseFile) VerifyWithKeySetOptions(keys *SigningKeySet, licenseKey string, opts ...VerifyOption) (*VerifiedLicenseFile, error) {
	cfg := newVerifyConfig(opts)
	// Step 0: the same format gate Verify runs first, before any key is
	// tried. See validateLicenseFileAlg.
	if err := validateLicenseFileAlg(f.Alg); err != nil {
		return nil, err
	}

	sigBytes, err := base64.StdEncoding.DecodeString(f.Sig)
	if err != nil {
		return nil, fmt.Errorf("tamga: invalid base64 in license file signature: %w", err)
	}
	if keys.Len() == 0 {
		return nil, fmt.Errorf("%w: no ML-DSA-87 signing keys were supplied", ErrNoUsableSigningKey)
	}

	// Signature first, against every key held — the success path never
	// reads a byte of the payload before one of these passes.
	for _, entry := range keys.entries {
		if !internalcrypto.VerifyMLDSA87(entry.publicKey, internalcrypto.ContextLicenseFile, []byte(f.Enc), sigBytes) {
			continue
		}
		payload, perr := f.finishVerify(licenseKey, cfg)
		if perr != nil {
			return nil, perr
		}
		return &VerifiedLicenseFile{Payload: payload, Key: entry.key}, nil
	}

	return nil, noKeyVerified(keys)
}

// VerifyWithKeySet is (*MachineFile).Verify against a set of trusted keys —
// see (*LicenseFile).VerifyWithKeySet, whose outcomes and reasoning this
// mirrors exactly. licenseKey and fingerprint mean precisely what they mean
// on Verify, including the exact-alg gate that runs before any key is tried.
func (f *MachineFile) VerifyWithKeySet(keys *SigningKeySet, licenseKey, fingerprint string) (*VerifiedMachineFile, error) {
	return f.VerifyWithKeySetOptions(keys, licenseKey, fingerprint)
}

// VerifyWithKeySetOptions is VerifyWithKeySet with caller-chosen checks — see
// (*MachineFile).VerifyWithOptions.
func (f *MachineFile) VerifyWithKeySetOptions(keys *SigningKeySet, licenseKey, fingerprint string, opts ...VerifyOption) (*VerifiedMachineFile, error) {
	cfg := newVerifyConfig(opts)

	encPrefix, err := parseMachineFileAlg(f.Alg)
	if err != nil {
		return nil, err
	}
	if keys.Len() == 0 {
		return nil, fmt.Errorf("%w: no ML-DSA-87 signing keys were supplied", ErrNoUsableSigningKey)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(f.Sig)
	if err != nil {
		return nil, fmt.Errorf("tamga: invalid base64 in machine file signature: %w", err)
	}

	for _, entry := range keys.entries {
		if !internalcrypto.VerifyMLDSA87(entry.publicKey, internalcrypto.ContextMachineFile, []byte(f.Enc), sigBytes) {
			continue
		}
		payload, perr := f.finishVerify(encPrefix, licenseKey, fingerprint, cfg)
		if perr != nil {
			return nil, perr
		}
		return &VerifiedMachineFile{Payload: payload, Key: entry.key}, nil
	}

	return nil, noKeyVerified(keys)
}

// noKeyVerified is the one rejection for a file or proof that no key in the
// set verifies. The unverified payload is never decoded or decrypted to
// refine it: a kid read from bytes no key vouched for is attacker-chosen, so
// "unknown key" and "tampered" cannot be told apart honestly. The message
// lists the set's own kids, the only trustworthy detail there is.
func noKeyVerified(keys *SigningKeySet) error {
	return fmt.Errorf("%w: no key in the supplied set %v verifies it", ErrInvalidSignature, keys.KeyIDs())
}
