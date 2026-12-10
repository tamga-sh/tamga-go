package tamga

// signing_key.go is the key-rotation half of offline verification: the
// `signing-keys` resource the server publishes, the `kid` derivation that
// names one, and the SigningKeySet an offline file is verified through.
//
// # The defect this closes
//
// Verifying a .lic or .machine file against one embedded public key
// collapses two completely different outcomes into one error. A file signed
// last month, before the account rotated its signing key, is authentic and
// the licence behind it may well still be valid — but against the current
// key it fails with exactly the error a forgery produces. The customer is
// locked out and the error sends support to the wrong place: "signature
// verification failed" reads as tampering when the real answer is "this
// client's key set is stale".
//
// Every offline file names its signer in a `kid` claim inside the signed
// bytes (LicenseFileClaims.KeyID). This file is what finally makes that
// claim useful: verify through a set holding the account's whole key
// history — retired keys included — rather than against a single key.
//
// ⚠️ TRUST ANCHOR. The set is what decides which signatures are believed, so
// where it comes from is the security boundary. An application installed on a
// customer's machine or site must verify only against public keys compiled
// into its build (NewSigningKeySetFromPublicKeys). A set fetched at runtime
// (ListSigningKeys, GetSigningKeySet) is trustworthy only inside a backend the
// vendor controls: in a client app, a rogue host, a TLS-intercepting proxy or
// an edited config can answer the fetch with the attacker's own key, and every
// forged licence then verifies. Never merge fetched keys into the built-in
// set. Rotation is handled by shipping the new public key in a release BEFORE
// the account rotates, and by keeping retired keys in the set.

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"

	internalcrypto "github.com/tamga-sh/tamga-go/internal/crypto"
)

// mlDSA87Algorithm is the `algorithm` string the server writes for every key
// it publishes since API 0.6.0: ML-DSA-87 is the only signature Tamga makes.
// A row with any other value is not a key this SDK can verify with.
const mlDSA87Algorithm = "ml_dsa_87"

// KeyID derives the `kid` an offline file signed with publicKeyBase64 will
// name, matching the server's own key_id: the first eight bytes of SHA-384
// over the key's SubjectPublicKeyInfo DER bytes, lowercase hex, so a
// 16-character string.
//
// ⚠️ THE CENTRAL GOTCHA OF THIS FILE: the digest is taken over the DECODED
// SPKI DER bytes (2614 bytes for ML-DSA-87), NOT over the base64 string the
// key is published as, and NOT over the 2592-byte raw key inside it. The SDK
// before 1.7.0 hashed the base64 text with SHA-256; that derivation is gone,
// and a kid computed the old way matches nothing a 0.6.0+ server emits.
// testdata/ml-dsa-vectors/ml_dsa_vectors.json pins the correct value.
//
// publicKeyBase64 is standard base64 of the SPKI DER. Input that is empty or not
// valid standard base64 has no kid, and KeyID returns "" — an id no key set ever
// holds (Find rejects it). It does not check that the bytes are an ML-DSA-87
// key;
// NewSigningKeySetFromPublicKeys does that. Use KeyIDFromSPKI when you
// already hold the DER bytes.
//
// Against a key set fetched from the API you do not need this at all: the
// resource `id` already IS the `kid`, so NewSigningKeySet indexes by the
// served id and uses KeyID only to cross-check it (SigningKeySet.Mismatched).
// KeyID earns its keep on the offline path, where an application pins public
// keys in its own binary and never calls the API — see
// NewSigningKeySetFromPublicKeys.
func KeyID(publicKeyBase64 string) string {
	der, err := base64.StdEncoding.DecodeString(publicKeyBase64)
	if err != nil || len(der) == 0 {
		return ""
	}
	return internalcrypto.KeyIDFromSPKI(der)
}

// KeyIDFromSPKI is KeyID for a key already decoded to SubjectPublicKeyInfo
// DER bytes.
func KeyIDFromSPKI(spkiDER []byte) string {
	return internalcrypto.KeyIDFromSPKI(spkiDER)
}

// SigningKey is one `signing-keys` JSON:API resource from
// GET /v1/accounts/{account_id}/signing-keys.
//
// ⚠️ ID is the `kid`, not a UUID. Every other resource in this package is
// identified by a UUID; this one is identified by the same 16-character
// lowercase hex string an offline file's `kid` claim carries, because the
// server sets `id: k.kid`. Matching a file to
// its key against this route's output therefore needs no local hashing.
type SigningKey struct {
	ID         string               `json:"id"`
	Type       string               `json:"type"`
	Attributes SigningKeyAttributes `json:"attributes"`
}

// SigningKeyAttributes is the attribute bag of a SigningKey.
//
// ⚠️ PublicKey is `publicKey` on the wire — camelCase inside an otherwise
// bare resource. The server's SigningKeyAttributes carries no rename_all;
// the single per-field rename on public_key (accounts/serializer.rs:111) is
// the only exception, and algorithm/status/created/retired are all spelled
// plainly. Applying camelCase to the whole bag is as wrong as applying
// snake_case to all of it — derive any fixture from the serializer, never
// from these struct tags.
//
// Algorithm and Status are open strings rather than typed enums on purpose.
// A future algorithm or an unrecognised status must decode rather than fail
// the whole response: one unreadable row that stranded the entire key set
// would strand every file the account has ever signed with it.
type SigningKeyAttributes struct {
	// Retired leads the struct only to satisfy govet's fieldalignment
	// check; field order here carries no wire meaning.
	//
	// ⚠️ It is ABSENT while a key is active, not null — the server skips
	// the field entirely (`skip_serializing_if = "Option::is_none"`), which
	// is why it is a *string: nil means "still active", not "retired at the
	// zero time".
	Retired   *string `json:"retired,omitempty"`
	Algorithm string  `json:"algorithm"`
	PublicKey string  `json:"publicKey"`
	Status    string  `json:"status"`
	Created   string  `json:"created"`
}

// IsRetired reports whether the server has retired this key.
//
// A file that verified under a retired key is authentic and nothing is
// wrong with it — it was simply issued before the account's last rotation.
// It is still worth acting on: whatever hands these files out is due a
// fresh checkout, because a rotation retires a key rather than destroying
// it and only an operator deleting the key (the deliberate,
// breaks-every-old-file response to a compromise) ever stops it verifying.
func (k SigningKey) IsRetired() bool {
	return k.Attributes.Retired != nil
}

// signingKeyEntry is one usable member of a SigningKeySet: the resource as
// published, its parsed ML-DSA-87 public key, and the id KeyID derives from
// the key locally — kept alongside the served id so a mismatch between the
// two is detectable (SigningKeySet.Mismatched) without either one being
// allowed to reject a file on its own.
type signingKeyEntry struct {
	publicKey  *mldsa.PublicKey
	computedID string
	key        SigningKey
}

// SigningKeySet is the set of ML-DSA-87 public keys an offline file is
// allowed to have been signed by, indexed by the `kid` its claims name.
//
// In an application installed on a customer's machine or site, build it ONLY
// from keys compiled into the binary with NewSigningKeySetFromPublicKeys, and
// never merge keys fetched at runtime into it (see the trust-anchor note on
// this file). NewSigningKeySet and (*Client).GetSigningKeySet are for vendor
// backends and tooling that control their own connection. Then pass it to
// (*LicenseFile).VerifyWithKeySet or (*MachineFile).VerifyWithKeySet.
//
// # Why a set, and why the kid never chooses the key
//
// The `kid` claim lives INSIDE the signed payload, so reading it to pick a
// key would mean interpreting attacker-supplied bytes before anything has
// vouched for them — inverting the one ordering rule the checkout files are
// built on. This package therefore does the opposite: every key in the set
// is tried against the signature, and the claim is read only after all of
// them have failed, at which point the file is already known not to be
// authentic under any key held and the only remaining question is which
// error to report. The claim picks an error label; it never picks a key,
// and it can never introduce one. See (*LicenseFile).VerifyWithKeySet.
//
// The cost is at most one signature check per key the account has ever
// held — well under a millisecond each for ML-DSA-87, on a set that is
// realistically a handful of entries.
//
// Signed validation responses are the one exception to "try every key": their
// keyid sits outside the signed content, so it is matched first and only that
// key is tried (see WithResponseSigning).
//
// # ML-DSA-87 only
//
// Every key the server publishes is ML-DSA-87 (`algorithm` "ml_dsa_87"), and
// every licence file, machine file, offline proof and signed validation
// response is signed by one of them, each with its own FIPS 204 context
// string. There is no other scheme, so a key set has no per-scheme
// exceptions. Keys are SubjectPublicKeyInfo DER, 2614 bytes, standard base64.
//
// The zero value is a valid empty set, and a nil *SigningKeySet is safe to
// call every method on.
type SigningKeySet struct {
	entries []signingKeyEntry
}

// NewSigningKeySet builds a key set from the account's published keys, as
// returned by (*Client).ListSigningKeys.
//
// Deliberately lenient, and for the opposite reason
// NewSigningKeySetFromPublicKeys is strict: this input is the server's
// whole key history, so one unusable row — a retired classical key, a future
// algorithm, a key that does not parse as an ML-DSA-87 SPKI — must not strand every
// file the account has already signed. Such rows are skipped; a file naming
// one then surfaces as an *UnknownSigningKeyError carrying the `kid`, which
// is the honest answer. Compare Len against the number of resources you
// passed in if you need to know something was dropped.
//
// Keys are indexed by the resource's own ID, which IS the `kid` — the
// server writes the same value into the file's claim, so no local hashing
// decides membership on this path. KeyID is still applied as a cross-check:
// a row whose published id disagrees with the id its own public key hashes
// to is kept and matches under EITHER id (so a mislabelled row cannot turn
// an authentic file into a reported forgery) and is listed by Mismatched.
func NewSigningKeySet(keys []SigningKey) *SigningKeySet {
	entries := make([]signingKeyEntry, 0, len(keys))
	for _, key := range keys {
		if key.Attributes.Algorithm != mlDSA87Algorithm {
			continue
		}
		pub, err := decodeMLDSA87PublicKey(key.Attributes.PublicKey)
		if err != nil {
			continue
		}
		entries = append(entries, signingKeyEntry{
			key:        key,
			publicKey:  pub,
			computedID: KeyID(key.Attributes.PublicKey),
		})
	}
	return &SigningKeySet{entries: entries}
}

// NewSigningKeySetFromPublicKeys builds a key set from ML-DSA-87 public keys
// the caller already holds, each the standard base64 of the 2614-byte
// SubjectPublicKeyInfo DER — the form the server publishes (key-set
// `publicKey`, account `mlDsa87PublicKey`).
//
// This is THE path for an application installed on a customer's machine or
// site, and the only trust anchor it should have: pin the account's current
// and previous public keys in the build and pass them here, keeping retired
// keys so older files still verify. (GET /signing-keys is gated on
// `account.read`, which a license key does not hold, so a client built
// WithLicenseKey could not fetch them anyway — and must not, see
// (*Client).GetSigningKeySet.) To survive a rotation, ship the new public key
// in a release before the account rotates.
//
// Strict where NewSigningKeySet is lenient: a key that is not valid base64
// of an ML-DSA-87 SPKI (wrong length, another parameter set, another key type)
// is an error
// rather than being skipped. A typo in a
// key pinned in a binary must fail loudly at startup, not silently produce
// a set that reports every genuine file in the field as signed by an
// unknown key.
//
// Each key is indexed by its computed KeyID, since there is no served id on
// this path.
func NewSigningKeySetFromPublicKeys(publicKeysBase64 ...string) (*SigningKeySet, error) {
	entries := make([]signingKeyEntry, 0, len(publicKeysBase64))
	for i, b64 := range publicKeysBase64 {
		pub, err := decodeMLDSA87PublicKey(b64)
		if err != nil {
			return nil, fmt.Errorf("tamga: signing key %d: %w", i, err)
		}
		kid := KeyID(b64)
		entries = append(entries, signingKeyEntry{
			key: SigningKey{
				ID:   kid,
				Type: "signing-keys",
				Attributes: SigningKeyAttributes{
					Algorithm: mlDSA87Algorithm,
					PublicKey: b64,
				},
			},
			publicKey:  pub,
			computedID: kid,
		})
	}
	return &SigningKeySet{entries: entries}, nil
}

// decodeMLDSA87PublicKey decodes standard base64 into an ML-DSA-87 public
// key, rejecting anything that is not exactly a 2614-byte ML-DSA-87 SPKI.
func decodeMLDSA87PublicKey(b64 string) (*mldsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("tamga: signing key is not valid standard base64: %w", err)
	}
	pub, err := internalcrypto.ParseSPKI(der)
	if err != nil {
		return nil, fmt.Errorf("tamga: signing key is not an ML-DSA-87 SubjectPublicKeyInfo: %w", err)
	}
	return pub, nil
}

// Len is how many usable keys the set holds — rows skipped by
// NewSigningKeySet are not counted.
func (s *SigningKeySet) Len() int {
	if s == nil {
		return 0
	}
	return len(s.entries)
}

// KeyIDs lists the `kid`s this set can verify against, in the order they
// were supplied. Worth logging next to an *UnknownSigningKeyError to show
// what the set did hold.
func (s *SigningKeySet) KeyIDs() []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, e.key.ID)
	}
	return out
}

// Keys returns the usable published resources backing this set, in the
// order they were supplied.
func (s *SigningKeySet) Keys() []SigningKey {
	if s == nil {
		return nil
	}
	out := make([]SigningKey, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, e.key)
	}
	return out
}

// Find returns the key this set holds under kid.
//
// Matching is exact and case-sensitive — the server emits lowercase hex on
// both sides, in the resource id and in the file's claim alike — and
// accepts either the published id or the id the key's own material hashes
// to. Those are the same string for every key the server has ever
// published; accepting both means a mislabelled row still resolves the
// files it legitimately signed.
func (s *SigningKeySet) Find(kid string) (SigningKey, bool) {
	if e, ok := s.find(kid); ok {
		return e.key, true
	}
	return SigningKey{}, false
}

func (s *SigningKeySet) find(kid string) (signingKeyEntry, bool) {
	if s == nil || kid == "" {
		return signingKeyEntry{}, false
	}
	for _, e := range s.entries {
		if e.key.ID == kid || e.computedID == kid {
			return e, true
		}
	}
	return signingKeyEntry{}, false
}

// verifyAny reports whether sig is a valid ML-DSA-87 signature of message,
// made with the FIPS 204 context string sigContext, under any key in the set.
// It tries the key named by kid first and then the rest. The kid only orders
// the attempts: it never restricts them and never introduces a key, so a
// wrong or attacker-chosen kid cannot make a genuine signature fail or a
// forged one pass. Used for offline files and proofs, whose kid sits inside
// the signed bytes and so cannot be trusted before the signature is.
func (s *SigningKeySet) verifyAny(sigContext, kid string, message, sig []byte) bool {
	if s == nil {
		return false
	}
	if e, ok := s.find(kid); ok && internalcrypto.VerifyMLDSA87(e.publicKey, sigContext, message, sig) {
		return true
	}
	for _, e := range s.entries {
		if internalcrypto.VerifyMLDSA87(e.publicKey, sigContext, message, sig) {
			return true
		}
	}
	return false
}

// verifyKeyID reports whether sig verifies under the key named by kid, and
// only that key. Signed validation responses use it: their keyid is part of
// the signature parameters, and trying every key would let a verdict signed
// with a retired (or leaked) key that is still in the set pass forever.
func (s *SigningKeySet) verifyKeyID(sigContext, kid string, message, sig []byte) bool {
	e, ok := s.find(kid)
	return ok && internalcrypto.VerifyMLDSA87(e.publicKey, sigContext, message, sig)
}

// Mismatched lists the published ids whose key material does not hash to
// the id the server served it under — i.e. where KeyID(publicKey) != id.
//
// Always empty against a healthy server, and that is the point: this is the
// cross-check on a value the API hands over ready-made, not a second source
// of truth. A non-empty result means the published key set is internally
// inconsistent and offline verification for those ids is running on a
// guess; it is a signal to investigate the account, not a reason to reject
// a file, which is why nothing in this package fails on it.
func (s *SigningKeySet) Mismatched() []string {
	if s == nil {
		return nil
	}
	var out []string
	for _, e := range s.entries {
		if e.key.ID != e.computedID {
			out = append(out, e.key.ID)
		}
	}
	return out
}

// Sentinel errors for key-set verification. Both are local, offline
// conditions raised by VerifyWithKeySet — none is an API response — and all
// three are deliberately distinct from ErrInvalidSignature, because
// "authentic file, wrong or missing key" and "this file was tampered with"
// are different incidents that call for opposite responses: ship the new key
// and let the customer in, versus refuse the customer.
var (
	// ErrUnknownSigningKey is returned when a file's `kid` claim names a
	// key the supplied SigningKeySet does not hold.
	//
	// ⚠️ This is NOT a forgery. It is what a genuine file signed before a
	// key rotation produces against a key set that has not caught up — a
	// cached set, or an application shipped with one pinned key. A tampered
	// file whose `kid` IS known fails as ErrInvalidSignature instead.
	//
	// The remedy is an application update carrying the new public key. Do
	// NOT make a client app fetch keys on this error: that hands the choice
	// of trusted keys to whoever controls the connection. (A vendor backend
	// that owns its connection may refetch with (*Client).GetSigningKeySet.)
	// The accompanying *UnknownSigningKeyError carries the claimed `kid` and
	// the ones the set held.
	ErrUnknownSigningKey = errors.New("tamga: no signing key for the kid this file names")

	// ErrNoUsableSigningKey is returned when the set holds no key that
	// could verify this file even in principle — an empty set.
	//
	// A configuration problem rather than a rotation one: nothing about
	// the file has been judged, because there was nothing to judge it
	// against.
	ErrNoUsableSigningKey = errors.New("tamga: the signing key set holds no key that can verify this file")
)

// UnknownSigningKeyError reports a file whose `kid` claim names no key in
// the set it was verified against, carrying enough detail to tell an
// operator what to do next.
//
// Match the class with errors.Is(err, ErrUnknownSigningKey). Use errors.As to
// read KeyID and Available.
type UnknownSigningKeyError struct {
	// KeyID is the `kid` the file claims, verbatim and unverified. It came
	// from bytes whose signature did not check out under any key held, so
	// treat it as a diagnostic string and nothing more.
	//
	// It leads the struct only to satisfy govet's fieldalignment check.
	KeyID string
	// Available is the set of `kid`s that were actually held, for a log
	// line next to KeyID.
	Available []string
}

func (e *UnknownSigningKeyError) Error() string {
	return fmt.Sprintf("tamga: no signing key for kid %s in the supplied key set; it holds %v", e.KeyID, e.Available)
}

// Unwrap reports ErrUnknownSigningKey, so errors.Is(err, ErrUnknownSigningKey)
// matches.
func (e *UnknownSigningKeyError) Unwrap() error { return ErrUnknownSigningKey }

// ListSigningKeys reads every signing key the account has held,
// retired ones included.
// GET /v1/accounts/{account_id}/signing-keys.
//
// The retired keys are the entire point. An offline file names its signer
// with a `kid` claim, and a file issued before the last rotation needs the
// key that signed it, not the current one; without this route a client's
// only options are to fail verification on an authentic file or to accept
// any key, and the second defeats signing altogether.
//
// The returned resources' IDs are `kid`s, not UUIDs — see SigningKey. Feed
// them to NewSigningKeySet, or call (*Client).GetSigningKeySet to do both
// in one step.
//
// ⚠️ TRUST ANCHOR: use this from a backend the vendor controls, never to
// bootstrap trust in an application installed on a customer's machine. See
// GetSigningKeySet.
//
// ⚠️ NOT callable with a license key. This route authorizes on
// `account.read`, and `account.read` is NOT in the LicenseToken role's default permission
// set (authz/mod.rs) — so a client built with WithLicenseKey gets 403
// FORBIDDEN here unconditionally, however the account is configured. That
// is a role gap, not a setting, so nothing an operator can change on the
// licence fixes it. Same shape as GET /policies/{id}, but unlike that one
// there is no equivalent route reachable through a permission the role does
// hold. A client application's answer is to verify only against public keys
// compiled into its build (NewSigningKeySetFromPublicKeys); only a vendor
// backend, holding a bearer token whose role carries `account.read`, calls
// this route.
func (c *Client) ListSigningKeys(ctx context.Context) ([]SigningKey, error) {
	keys, err := decodeJSONAPI[[]SigningKey](ctx, c, "GET", "/signing-keys", nil)
	if err != nil {
		return nil, err
	}
	return keys, nil
}

// GetSigningKeySet reads the account's published signing keys and returns
// them as a SigningKeySet ready to verify through — ListSigningKeys
// followed by NewSigningKeySet.
//
// ⚠️ TRUST ANCHOR. A key set fetched at runtime is only trustworthy in a
// backend the vendor controls. An application installed on a customer's
// machine or site must verify only against keys compiled into its build
// (NewSigningKeySetFromPublicKeys) and must NEVER merge fetched keys into
// that set: merging lets a rogue host, a TLS-intercepting proxy or an edited
// config inject the attacker's own key and sign any license. Rotation is
// handled by shipping the new public key in a release before rotating, with
// retired keys kept in the set. This method is unchanged and remains the
// right call for vendor backends and tooling.
//
// For a vendor backend, one call is worth holding for the life of the
// process: a rotation ADDS a key rather than invalidating the ones already
// there, so a cached set only goes stale for files signed after it was
// fetched — the condition ErrUnknownSigningKey names. There is nothing to
// poll.
//
//	keys, err := client.GetSigningKeySet(ctx)
//	if err != nil {
//		return err
//	}
//	verified, err := file.VerifyWithKeySet(keys, licenseKey)
//
// Carries the same licence-key restriction as ListSigningKeys.
func (c *Client) GetSigningKeySet(ctx context.Context) (*SigningKeySet, error) {
	keys, err := c.ListSigningKeys(ctx)
	if err != nil {
		return nil, err
	}
	return NewSigningKeySet(keys), nil
}
