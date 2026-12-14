package tamgatest

import (
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"

	tamga "github.com/tamga-sh/tamga-go"
	internalcrypto "github.com/tamga-sh/tamga-go/internal/crypto"
)

// Context is the FIPS 204 context string a Tamga signature carries. One
// account key signs every format, and the context is what stops a signature
// made for one format from verifying as another over the same bytes.
type Context string

// The five contexts Tamga signs with. They are wire contract: changing one
// breaks every SDK.
const (
	// ContextLicenseFile signs a .lic certificate.
	ContextLicenseFile Context = internalcrypto.ContextLicenseFile
	// ContextMachineFile signs a .machine certificate.
	ContextMachineFile Context = internalcrypto.ContextMachineFile
	// ContextOfflineProof signs a v3 offline proof.
	ContextOfflineProof Context = internalcrypto.ContextOfflineProof
	// ContextValidationResponse signs a validation response.
	ContextValidationResponse Context = internalcrypto.ContextValidationResponse
	// ContextOfflineBundle signs the envelope of a .tamga offline bundle.
	ContextOfflineBundle Context = internalcrypto.ContextOfflineBundle
)

// SeedSize is the length in bytes of the FIPS 204 seed KeyFromSeed takes.
const SeedSize = mldsa.PrivateKeySize

// Key is a throwaway ML-DSA-87 signing key for tests. Create one with
// [GenerateKey] or [KeyFromSeed]. A Key is safe for concurrent use.
//
// Its String, GoString and Format methods print only the key id, so logging a
// Key (or a struct holding one) never writes key material.
type Key struct {
	priv *mldsa.PrivateKey
	kid  string
	spki []byte
}

// GenerateKey returns a fresh random ML-DSA-87 key.
func GenerateKey() (*Key, error) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("tamgatest: generate ML-DSA-87 key: %w", err)
	}
	return newKey(priv), nil
}

// KeyFromSeed returns the ML-DSA-87 key derived from a 32-byte FIPS 204 seed
// (the xi value), so a fixture can be reproduced. The same seed always gives
// the same key; signatures stay randomised, so two signatures over the same
// message differ. Keep the seed a constant in the test, never a real secret.
func KeyFromSeed(seed []byte) (*Key, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("tamgatest: seed is %d bytes, want %d", len(seed), SeedSize)
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return nil, fmt.Errorf("tamgatest: ML-DSA-87 key from seed: %w", err)
	}
	return newKey(priv), nil
}

func newKey(priv *mldsa.PrivateKey) *Key {
	spki := internalcrypto.MarshalSPKI(priv.PublicKey())
	return &Key{priv: priv, kid: internalcrypto.KeyIDFromSPKI(spki), spki: spki}
}

// PublicKey returns the public half, ready to pass to
// [tamga.LicenseFile.Verify] and [tamga.MachineFile.Verify].
func (k *Key) PublicKey() *mldsa.PublicKey { return k.priv.PublicKey() }

// SPKI returns the public key as a 2614-byte SubjectPublicKeyInfo DER, the
// encoding the server publishes. The result is a copy.
func (k *Key) SPKI() []byte { return append([]byte(nil), k.spki...) }

// PublicKeyBase64 returns the standard base64 of [Key.SPKI], the form
// [tamga.NewSigningKeySetFromPublicKeys] and the signing-keys resource use.
func (k *Key) PublicKeyBase64() string { return base64.StdEncoding.EncodeToString(k.spki) }

// KeyID returns the kid: the first 8 bytes of SHA-384 over the SPKI DER,
// lower-case hex. It equals [tamga.KeyIDFromSPKI] of [Key.SPKI].
func (k *Key) KeyID() string { return k.kid }

// Sign signs message as pure ML-DSA-87 with the FIPS 204 context of one Tamga
// format. The signature is the raw 4627-byte encoding and is randomised.
func (k *Key) Sign(message []byte, context Context) ([]byte, error) {
	return k.SignWithRawContext(message, string(context))
}

// SignWithRawContext signs message with an arbitrary context string. It
// exists for negative tests (a signature made for the wrong format, or with
// an empty context, must be refused); to build a real artefact use [Key.Sign]
// or one of the builders. A context longer than 255 bytes is an error.
func (k *Key) SignWithRawContext(message []byte, context string) ([]byte, error) {
	sig, err := k.priv.Sign(nil, message, &mldsa.Options{Context: context})
	if err != nil {
		return nil, fmt.Errorf("tamgatest: sign: %w", err)
	}
	return sig, nil
}

// String implements fmt.Stringer and prints the key id only.
func (k *Key) String() string {
	if k == nil {
		return "tamgatest.Key(nil)"
	}
	return "tamgatest.Key(kid=" + k.kid + ")"
}

// GoString implements fmt.GoStringer; see String.
func (k *Key) GoString() string { return k.String() }

// Format implements fmt.Formatter so no verb, %+v and %#v included, can
// reach the key material.
func (k *Key) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(k.String())) }

// SigningKey returns the key as the signing-keys resource the server serves
// for it. A retired key carries a retired timestamp and the "retired"
// status.
func (k *Key) SigningKey(retired bool) tamga.SigningKey {
	attrs := tamga.SigningKeyAttributes{
		Algorithm: "ml_dsa_87",
		PublicKey: k.PublicKeyBase64(),
		Status:    "active",
		Created:   formatTime(defaultKeyCreated),
	}
	if retired {
		at := formatTime(defaultKeyRetired)
		attrs.Status = "retired"
		attrs.Retired = &at
	}
	return tamga.SigningKey{ID: k.kid, Type: "signing-keys", Attributes: attrs}
}

// KeySet builds the signing-key set a client would fetch for an account that
// has rotated: the current key as active and every retired key as retired.
// Pass no retired keys for a key set with a single live key. current must not
// be nil.
func KeySet(current *Key, retired ...*Key) (*tamga.SigningKeySet, error) {
	if current == nil {
		return nil, errors.New("tamgatest: KeySet needs a current key")
	}
	keys := []tamga.SigningKey{current.SigningKey(false)}
	for i, r := range retired {
		if r == nil {
			return nil, fmt.Errorf("tamgatest: retired key %d is nil", i)
		}
		keys = append(keys, r.SigningKey(true))
	}
	set := tamga.NewSigningKeySet(keys)
	if set.Len() != len(keys) {
		return nil, errors.New("tamgatest: the SDK did not accept every test key")
	}
	return set, nil
}
