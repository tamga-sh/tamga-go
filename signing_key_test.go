package tamga

// signing_key_test.go proves the kid derivation and the key set against the
// shared ML-DSA-87 vectors (testdata/ml-dsa-vectors), which this SDK did not
// produce. A kid is the first 8 bytes of SHA-384 over the DECODED SPKI DER,
// lower-case hex. The values below were also recomputed with an independent
// SHA-384 implementation (Python hashlib) rather than copied from this SDK.

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
)

const (
	vectorKID      = "b3ff80b967190625"
	vectorOtherKID = "471d77fc4bb7bb64"
)

// The shared vector's public key and a second, unrelated ML-DSA-87 key, read
// from the vector file (TestKeyID_MatchesTheSharedVectors pins their kids).
var vectorKeyB64, vectorOtherKeyB64 = func() (string, string) {
	raw, err := os.ReadFile(mlDSAVectorDir + "/ml_dsa_vectors.json")
	if err != nil {
		panic(err)
	}
	var v sharedVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		panic(err)
	}
	return v.Key.PublicKeySPKIB64, v.OtherPublicKeySPKIB64
}()

func TestKeyID_MatchesTheSharedVectors(t *testing.T) {
	v := loadSharedVectors(t)
	if v.Key.KID != vectorKID {
		t.Fatalf("vector kid = %q, test constant = %q", v.Key.KID, vectorKID)
	}
	if v.Key.PublicKeySPKIB64 != vectorKeyB64 || v.OtherPublicKeySPKIB64 != vectorOtherKeyB64 {
		t.Fatal("the key variables in this file no longer match ml_dsa_vectors.json")
	}
	for name, tc := range map[string]struct{ key, want string }{
		"vector key": {v.Key.PublicKeySPKIB64, vectorKID},
		"other key":  {v.OtherPublicKeySPKIB64, vectorOtherKID},
	} {
		if got := KeyID(tc.key); got != tc.want {
			t.Errorf("%s: KeyID() = %q, want %q", name, got, tc.want)
		}
		der, err := base64.StdEncoding.DecodeString(tc.key)
		if err != nil {
			t.Fatal(err)
		}
		if got := KeyIDFromSPKI(der); got != tc.want {
			t.Errorf("%s: KeyIDFromSPKI() = %q, want %q", name, got, tc.want)
		}
	}
}

// TestKeyID_HashesTheDecodedDERNotTheBase64String pins the rule against the
// previous generation's (SHA-256 over the base64 string): the same key must
// not yield that older id.
func TestKeyID_HashesTheDecodedDERNotTheBase64String(t *testing.T) {
	const oldStyleKID = "9373a7d5c41518d7" // SHA-256 over the base64 text of the vector key
	const rawKeyKID = "743afb5dcd9cbe92"   // SHA-384 over the 2592-byte raw key, not the SPKI
	got := KeyID(loadSharedVectors(t).Key.PublicKeySPKIB64)
	if got == oldStyleKID {
		t.Fatalf("KeyID hashed the base64 string: got %q", got)
	}
	if got == rawKeyKID {
		t.Fatalf("KeyID hashed the raw key instead of the SPKI DER: got %q", got)
	}
}

func TestKeyID_InvalidBase64IsEmpty(t *testing.T) {
	for _, in := range []string{"", "!!!not base64!!!", "A"} {
		if got := KeyID(in); got != "" {
			t.Errorf("KeyID(%q) = %q, want empty for undecodable input", in, got)
		}
	}
}

func TestKeyID_IsAlwaysSixteenLowercaseHexChars(t *testing.T) {
	const hexDigits = "0123456789abcdef"
	pub, _ := testMLDSAKeypair(t)
	got := KeyID(spkiB64(t, pub))
	if len(got) != 16 || strings.ContainsFunc(got, func(r rune) bool { return !strings.ContainsRune(hexDigits, r) }) {
		t.Errorf("KeyID() = %q, want 16 lowercase hex characters", got)
	}
}

// wrongKeysB64 returns the base64 SPKI of keys the set must refuse.
func wrongKeysB64(t *testing.T) map[string]string {
	t.Helper()
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := func(pub any) string {
		der, marshalErr := x509.MarshalPKIXPublicKey(pub)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		return base64.StdEncoding.EncodeToString(der)
	}
	good, err := base64.StdEncoding.DecodeString(loadSharedVectors(t).Key.PublicKeySPKIB64)
	if err != nil {
		t.Fatal(err)
	}
	otherParams := append([]byte{}, good...)
	otherParams[16] = 0x12 // the OID of ML-DSA-65
	return map[string]string{
		"retired P-384 key":    enc(&p384.PublicKey),
		"retired Ed25519 key":  enc(edPub),
		"ML-DSA-65 OID":        base64.StdEncoding.EncodeToString(otherParams),
		"raw key without SPKI": base64.StdEncoding.EncodeToString(good[22:]),
		"not base64":           "not base64 at all",
		"too short":            "QUJD",
		"trailing data":        base64.StdEncoding.EncodeToString(append(append([]byte{}, good...), 0)),
		"truncated SPKI":       base64.StdEncoding.EncodeToString(good[:len(good)-1]),
		"raw 32 zero bytes":    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"empty":                "",
	}
}

// --- key set -------------------------------------------------------------

func signingKeyResource(id, algorithm, publicKey string, retired *string) SigningKey {
	return SigningKey{
		ID:   id,
		Type: "signing-keys",
		Attributes: SigningKeyAttributes{
			Algorithm: algorithm,
			PublicKey: publicKey,
			Status:    "active",
			Created:   "2026-01-01T00:00:00Z",
			Retired:   retired,
		},
	}
}

func TestNewSigningKeySet_IndexesByTheServedResourceID(t *testing.T) {
	// The server's id IS the kid (accounts/serializer.rs:102), so the set
	// must index by it and must not silently re-key entries by whatever it
	// computes locally.
	set := NewSigningKeySet([]SigningKey{signingKeyResource("deadbeefdeadbeef", mlDSA87Algorithm, vectorKeyB64, nil)})
	if _, ok := set.Find("deadbeefdeadbeef"); !ok {
		t.Error("Find(served id) = false, want the set to index by the resource id")
	}
	if got := set.KeyIDs(); len(got) != 1 || got[0] != "deadbeefdeadbeef" {
		t.Errorf("KeyIDs() = %v, want the served id", got)
	}
}

func TestNewSigningKeySet_SkipsUnusableRowsWithoutStrandingTheRest(t *testing.T) {
	// A future algorithm and a key that does not decode are skipped; the
	// ML-DSA-87 rows around them still verify their files. Failing the whole
	// response would strand every file the account ever signed.
	set := NewSigningKeySet([]SigningKey{
		signingKeyResource("0000000000000000", "ml-dsa-44", vectorKeyB64, nil),
		signingKeyResource("1111111111111111", mlDSA87Algorithm, "!!!not base64!!!", nil),
		signingKeyResource("2222222222222222", mlDSA87Algorithm, "QUJD", nil), // 3 bytes, not an SPKI
		signingKeyResource("3333333333333333", mlDSA87Algorithm, vectorKeyB64, nil),
	})
	if set.Len() != 1 {
		t.Fatalf("Len() = %d, want 1 usable key out of 4 rows", set.Len())
	}
	for _, kid := range []string{"0000000000000000", "1111111111111111", "2222222222222222"} {
		if _, ok := set.Find(kid); ok {
			t.Errorf("Find(%q) = true, want the unusable row skipped", kid)
		}
	}
	if _, ok := set.Find("3333333333333333"); !ok {
		t.Error("Find(usable row) = false, one bad row stranded the good one")
	}
}

func TestNewSigningKeySet_RetiredKeysAreKept(t *testing.T) {
	// The retired keys are the entire point of the route: a file signed
	// before the last rotation needs the key that signed it.
	retiredAt := "2026-06-01T00:00:00Z"
	set := NewSigningKeySet([]SigningKey{
		signingKeyResource("aaaaaaaaaaaaaaaa", mlDSA87Algorithm, vectorKeyB64, &retiredAt),
		signingKeyResource("bbbbbbbbbbbbbbbb", mlDSA87Algorithm, vectorKeyB64, nil),
	})
	if set.Len() != 2 {
		t.Fatalf("Len() = %d, want 2 — a retired key must not be filtered out", set.Len())
	}
	retired, ok := set.Find("aaaaaaaaaaaaaaaa")
	if !ok {
		t.Fatal("Find(retired key) = false, want the retired key kept")
	}
	if !retired.IsRetired() {
		t.Error("IsRetired() = false for a key carrying a retired timestamp")
	}
	active, _ := set.Find("bbbbbbbbbbbbbbbb")
	if active.IsRetired() {
		t.Error("IsRetired() = true for a key with no retired timestamp — absent means active")
	}
}

func TestSigningKeySet_MismatchedDetectsAServedIDThatDisagreesWithTheKey(t *testing.T) {
	// The local computation is a cross-check on a value the API hands over
	// ready-made, not a second source of truth: a mismatched row is still
	// usable, under either id, and is merely reported.
	set := NewSigningKeySet([]SigningKey{
		signingKeyResource("mismatched000000", mlDSA87Algorithm, vectorKeyB64, nil),
		signingKeyResource(vectorKID, mlDSA87Algorithm, vectorKeyB64, nil),
	})
	got := set.Mismatched()
	if len(got) != 1 || got[0] != "mismatched000000" {
		t.Errorf("Mismatched() = %v, want exactly the row whose id disagrees with KeyID(publicKey)", got)
	}
	if _, ok := set.Find("mismatched000000"); !ok {
		t.Error("Find(served id) = false for a mismatched row; it must still resolve")
	}
	if _, ok := set.Find(vectorKID); !ok {
		t.Error("Find(computed id) = false for a mismatched row; it must resolve under either id")
	}
}

func TestSigningKeySet_MismatchedIsEmptyForAHealthySet(t *testing.T) {
	set := NewSigningKeySet([]SigningKey{signingKeyResource(vectorKID, mlDSA87Algorithm, vectorKeyB64, nil)})
	if got := set.Mismatched(); len(got) != 0 {
		t.Errorf("Mismatched() = %v, want empty when every served id hashes to itself", got)
	}
}

func TestNewSigningKeySetFromPublicKeys_IndexesByComputedKeyID(t *testing.T) {
	set, err := NewSigningKeySetFromPublicKeys(vectorKeyB64)
	if err != nil {
		t.Fatalf("NewSigningKeySetFromPublicKeys() error = %v", err)
	}
	if set.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", set.Len())
	}
	if _, ok := set.Find(vectorKID); !ok {
		t.Errorf("Find(%q) = false, want the pinned key indexed by its computed kid", vectorKID)
	}
	if got := set.Mismatched(); len(got) != 0 {
		t.Errorf("Mismatched() = %v, want empty on the offline path", got)
	}
}

func TestNewSigningKeySetFromPublicKeys_RejectsAMistypedKeyLoudly(t *testing.T) {
	// The alternative — skipping it, as the fetched path does — produces a
	// set that reports every genuine file as signed by an unknown key, at
	// runtime, in the field. A key pinned in a binary must fail at startup.
	for name, key := range wrongKeysB64(t) {
		t.Run(name, func(t *testing.T) {
			if _, err := NewSigningKeySetFromPublicKeys(key); err == nil {
				t.Errorf("NewSigningKeySetFromPublicKeys(%q) error = nil, want a loud failure", key)
			}
		})
	}
}

func TestNewSigningKeySet_SkipsRowsThatAreNotMLDSA87(t *testing.T) {
	for name, key := range wrongKeysB64(t) {
		if NewSigningKeySet([]SigningKey{signingKeyResource("aaaaaaaaaaaaaaaa", mlDSA87Algorithm, key, nil)}).Len() != 0 {
			t.Errorf("%s: a row with a key that is not a 2614-byte ML-DSA-87 SPKI was kept", name)
		}
	}
	for _, alg := range []string{"ed25519", "ecdsa_p256", "ecdsa_p384", "rsa_2048", "ml_dsa_87 ", "ML_DSA_87", "ml-dsa-87", "ml_dsa_65", ""} {
		if NewSigningKeySet([]SigningKey{signingKeyResource("aaaaaaaaaaaaaaaa", alg, vectorKeyB64, nil)}).Len() != 0 {
			t.Errorf("a row announcing algorithm %q was kept", alg)
		}
	}
}

func TestSigningKeySet_FindIsExact(t *testing.T) {
	set, err := NewSigningKeySetFromPublicKeys(vectorKeyB64)
	if err != nil {
		t.Fatalf("NewSigningKeySetFromPublicKeys() error = %v", err)
	}
	for _, kid := range []string{strings.ToUpper(vectorKID), vectorKID[:15], "", vectorKID + "0"} {
		if _, ok := set.Find(kid); ok {
			t.Errorf("Find(%q) = true, want exact case-sensitive matching only", kid)
		}
	}
}

func TestSigningKeySet_NilAndEmptyAreSafe(t *testing.T) {
	var nilSet *SigningKeySet
	empty := NewSigningKeySet(nil)
	for name, set := range map[string]*SigningKeySet{"nil": nilSet, "empty": empty} {
		t.Run(name, func(t *testing.T) {
			if set.Len() != 0 {
				t.Errorf("Len() = %d, want 0", set.Len())
			}
			if got := set.KeyIDs(); len(got) != 0 {
				t.Errorf("KeyIDs() = %v, want empty", got)
			}
			if got := set.Keys(); len(got) != 0 {
				t.Errorf("Keys() = %v, want empty", got)
			}
			if got := set.Mismatched(); len(got) != 0 {
				t.Errorf("Mismatched() = %v, want empty", got)
			}
			if _, ok := set.Find(vectorKID); ok {
				t.Error("Find() = true on an empty set")
			}
		})
	}
}

// --- wire shape ----------------------------------------------------------

// TestSigningKey_DecodesTheServerSerializerShape pins the response shape
// against accounts/serializer.rs, whose per-field rename on public_key is
// the ONLY camelCase field in an otherwise bare attribute bag.
func TestSigningKey_DecodesTheServerSerializerShape(t *testing.T) {
	body := `{
		"type":"signing-keys",
		"id":"b3ff80b967190625",
		"attributes":{
			"algorithm":"ml_dsa_87",
			"publicKey":"` + vectorKeyB64 + `",
			"status":"retired",
			"created":"2026-01-01T00:00:00Z",
			"retired":"2026-06-01T00:00:00Z"
		}
	}`
	var key SigningKey
	if err := json.Unmarshal([]byte(body), &key); err != nil {
		t.Fatalf("json.Unmarshal error = %v", err)
	}
	if key.ID != "b3ff80b967190625" {
		t.Errorf("ID = %q, want the kid — this resource is not identified by a UUID", key.ID)
	}
	if key.Type != "signing-keys" {
		t.Errorf("Type = %q", key.Type)
	}
	if key.Attributes.PublicKey != vectorKeyB64 {
		t.Errorf("PublicKey = %q — the wire name is camelCase publicKey", key.Attributes.PublicKey)
	}
	if key.Attributes.Status != "retired" || key.Attributes.Algorithm != "ml_dsa_87" {
		t.Errorf("Attributes = %+v", key.Attributes)
	}
	if key.Attributes.Retired == nil || *key.Attributes.Retired != "2026-06-01T00:00:00Z" {
		t.Errorf("Retired = %v, want the timestamp", key.Attributes.Retired)
	}
	if !key.IsRetired() {
		t.Error("IsRetired() = false")
	}
}

// TestSigningKey_ActiveKeyOmitsRetiredEntirely pins the server's
// skip_serializing_if: an active key has no retired field at all, rather
// than a null one.
func TestSigningKey_ActiveKeyOmitsRetiredEntirely(t *testing.T) {
	body := `{"type":"signing-keys","id":"b3ff80b967190625","attributes":{
		"algorithm":"ml_dsa_87","publicKey":"` + vectorKeyB64 + `",
		"status":"active","created":"2026-01-01T00:00:00Z"}}`
	var key SigningKey
	if err := json.Unmarshal([]byte(body), &key); err != nil {
		t.Fatalf("json.Unmarshal error = %v", err)
	}
	if key.Attributes.Retired != nil {
		t.Errorf("Retired = %v, want nil when the field is absent", key.Attributes.Retired)
	}
	if key.IsRetired() {
		t.Error("IsRetired() = true for an active key")
	}
}

// TestSigningKey_SnakeCasePublicKeyDoesNotDecode is the negative half of the
// camelCase rule: a fixture written from these struct tags' snake_case
// sibling must NOT populate the field, or a wrong-cased server response
// would silently produce an empty key rather than an obvious failure.
func TestSigningKey_SnakeCasePublicKeyDoesNotDecode(t *testing.T) {
	body := `{"type":"signing-keys","id":"b3ff80b967190625","attributes":{
		"algorithm":"ml_dsa_87","public_key":"` + vectorKeyB64 + `",
		"status":"active","created":"2026-01-01T00:00:00Z"}}`
	var key SigningKey
	if err := json.Unmarshal([]byte(body), &key); err != nil {
		t.Fatalf("json.Unmarshal error = %v", err)
	}
	if key.Attributes.PublicKey != "" {
		t.Errorf("PublicKey = %q from a snake_case body; the wire name is publicKey only", key.Attributes.PublicKey)
	}
	// And such a row must then be skipped by the set rather than kept as a
	// key that can never verify anything.
	if got := NewSigningKeySet([]SigningKey{key}).Len(); got != 0 {
		t.Errorf("Len() = %d, want the undecodable row skipped", got)
	}
}

func TestSigningKey_UnknownAlgorithmOrStatusStillDecodes(t *testing.T) {
	body := `{"type":"signing-keys","id":"0011223344556677","attributes":{
		"algorithm":"ml-dsa-44","publicKey":"AAAA","status":"compromised",
		"created":"2026-01-01T00:00:00Z"}}`
	var key SigningKey
	if err := json.Unmarshal([]byte(body), &key); err != nil {
		t.Fatalf("json.Unmarshal error = %v", err)
	}
	if key.Attributes.Algorithm != "ml-dsa-44" || key.Attributes.Status != "compromised" {
		t.Errorf("Attributes = %+v, want open strings rather than enums", key.Attributes)
	}
}

// --- client --------------------------------------------------------------

func TestListSigningKeys_RequestsTheAccountScopedRoute(t *testing.T) {
	var gotPath, gotMethod string
	c, closeFn := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		w.Header().Set("Content-Type", "application/vnd.api+json")
		_, _ = w.Write([]byte(`{"data":[
			{"type":"signing-keys","id":"b3ff80b967190625","attributes":{"algorithm":"ml_dsa_87","publicKey":"` + vectorKeyB64 + `","status":"retired","created":"2026-01-01T00:00:00Z","retired":"2026-06-01T00:00:00Z"}},
			{"type":"signing-keys","id":"471d77fc4bb7bb64","attributes":{"algorithm":"ml_dsa_87","publicKey":"` + vectorOtherKeyB64 + `","status":"active","created":"2026-06-01T00:00:00Z"}}
		]}`))
	})
	defer closeFn()

	keys, err := c.ListSigningKeys(context.Background())
	if err != nil {
		t.Fatalf("ListSigningKeys() error = %v", err)
	}
	if gotMethod != "GET" {
		t.Errorf("method = %s, want GET", gotMethod)
	}
	if !strings.HasSuffix(gotPath, "/v1/accounts/acct-123/signing-keys") {
		t.Errorf("path = %s, want the account-scoped /signing-keys route", gotPath)
	}
	if len(keys) != 2 {
		t.Fatalf("len(keys) = %d, want 2 — the retired key must come back too", len(keys))
	}
	if !keys[0].IsRetired() || keys[1].IsRetired() {
		t.Errorf("retired flags = %v/%v, want the first retired and the second active", keys[0].IsRetired(), keys[1].IsRetired())
	}
}

func TestGetSigningKeySet_BuildsAUsableSetIncludingRetiredKeys(t *testing.T) {
	c, closeFn := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.api+json")
		_, _ = w.Write([]byte(`{"data":[
			{"type":"signing-keys","id":"b3ff80b967190625","attributes":{"algorithm":"ml_dsa_87","publicKey":"` + vectorKeyB64 + `","status":"retired","created":"2026-01-01T00:00:00Z","retired":"2026-06-01T00:00:00Z"}},
			{"type":"signing-keys","id":"471d77fc4bb7bb64","attributes":{"algorithm":"ml_dsa_87","publicKey":"` + vectorOtherKeyB64 + `","status":"active","created":"2026-06-01T00:00:00Z"}}
		]}`))
	})
	defer closeFn()

	set, err := c.GetSigningKeySet(context.Background())
	if err != nil {
		t.Fatalf("GetSigningKeySet() error = %v", err)
	}
	if set.Len() != 2 {
		t.Fatalf("Len() = %d, want 2", set.Len())
	}
	// Both ids are the independent vectors' kids, so a healthy fetch must
	// report no mismatch at all.
	if got := set.Mismatched(); len(got) != 0 {
		t.Errorf("Mismatched() = %v, want empty for a consistent published set", got)
	}
	if _, ok := set.Find("b3ff80b967190625"); !ok {
		t.Error("the retired key is missing from the set")
	}
}

func TestListSigningKeys_ForbiddenUnderLicenseKeyAuthSurfacesAsIs(t *testing.T) {
	// account.read is not in the LicenseToken role's permission set
	// (authz/mod.rs), so an embedded client gets 403 here unconditionally.
	// The SDK must pass that through rather than dress it up: the fix is
	// NewSigningKeySetFromPublicKeys, not a retry.
	c, closeFn := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.api+json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"errors":[{"status":"403","code":"FORBIDDEN","title":"Forbidden","detail":"insufficient permissions"}]}`))
	})
	defer closeFn()

	if _, err := c.ListSigningKeys(context.Background()); !errors.Is(err, ErrForbidden) {
		t.Errorf("ListSigningKeys() error = %v, want ErrForbidden", err)
	}
}
