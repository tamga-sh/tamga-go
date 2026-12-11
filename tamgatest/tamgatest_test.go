package tamgatest_test

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	tamga "github.com/tamga-sh/tamga-go"
	"github.com/tamga-sh/tamga-go/tamgatest"
)

func newKey(t *testing.T) *tamgatest.Key {
	t.Helper()
	k, err := tamgatest.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	return k
}

func TestKeyFromSeedIsDeterministic(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, tamgatest.SeedSize)
	a, err := tamgatest.KeyFromSeed(seed)
	if err != nil {
		t.Fatalf("KeyFromSeed() error = %v", err)
	}
	b, _ := tamgatest.KeyFromSeed(seed)
	other, _ := tamgatest.KeyFromSeed(bytes.Repeat([]byte{8}, tamgatest.SeedSize))
	if !bytes.Equal(a.SPKI(), b.SPKI()) || a.KeyID() != b.KeyID() {
		t.Fatal("the same seed gave two different keys")
	}
	if bytes.Equal(a.SPKI(), other.SPKI()) {
		t.Fatal("two seeds gave the same key")
	}
	if bytes.Equal(newKey(t).SPKI(), newKey(t).SPKI()) {
		t.Fatal("GenerateKey returned the same key twice")
	}
}

func TestKeyFromSeedRejectsAWrongLength(t *testing.T) {
	for _, n := range []int{0, 31, 33, 64} {
		if _, err := tamgatest.KeyFromSeed(make([]byte, n)); err == nil {
			t.Fatalf("a %d-byte seed was accepted", n)
		}
	}
}

func TestPublicKeyEncodings(t *testing.T) {
	k := newKey(t)
	spki := k.SPKI()
	if len(spki) != 2614 {
		t.Fatalf("SPKI is %d bytes, want 2614", len(spki))
	}
	if k.PublicKeyBase64() != base64.StdEncoding.EncodeToString(spki) {
		t.Fatal("PublicKeyBase64 is not the base64 of SPKI")
	}
	if got := tamga.KeyIDFromSPKI(spki); got != k.KeyID() || len(got) != 16 {
		t.Fatalf("kid = %q, SDK says %q", k.KeyID(), got)
	}
	if got := tamga.KeyID(k.PublicKeyBase64()); got != k.KeyID() {
		t.Fatalf("kid = %q, SDK says %q from base64", k.KeyID(), got)
	}
	parsed, err := tamga.ParsePKIXPublicKey(spki)
	if err != nil {
		t.Fatalf("the SDK cannot parse the SPKI: %v", err)
	}
	if !parsed.Equal(k.PublicKey()) {
		t.Fatal("the parsed public key differs")
	}
	// The returned slice is a copy.
	spki[0] ^= 0xff
	if k.SPKI()[0] == spki[0] {
		t.Fatal("SPKI returned the key's own buffer")
	}
}

func TestSignUsesTheFormatContext(t *testing.T) {
	k := newKey(t)
	msg := []byte("message")
	sig, err := k.Sign(msg, tamgatest.ContextMachineFile)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if len(sig) != mldsa.MLDSA87SignatureSize {
		t.Fatalf("signature is %d bytes", len(sig))
	}
	if err := mldsa.Verify(k.PublicKey(), msg, sig, &mldsa.Options{Context: "tamga/machine-file/v1"}); err != nil {
		t.Fatalf("does not verify under its context: %v", err)
	}
	for _, wrong := range []string{"", "tamga/license-file/v1", "tamga/offline-proof/v3"} {
		if mldsa.Verify(k.PublicKey(), msg, sig, &mldsa.Options{Context: wrong}) == nil {
			t.Fatalf("verifies under context %q", wrong)
		}
	}
	if _, err := k.SignWithRawContext(msg, strings.Repeat("c", 256)); err == nil {
		t.Fatal("a 256-byte context was accepted")
	}
}

func TestContextConstantsAreTheWireStrings(t *testing.T) {
	want := map[tamgatest.Context]string{
		tamgatest.ContextLicenseFile:        "tamga/license-file/v1",
		tamgatest.ContextMachineFile:        "tamga/machine-file/v1",
		tamgatest.ContextOfflineProof:       "tamga/offline-proof/v3",
		tamgatest.ContextValidationResponse: "tamga/validation-response/v1",
	}
	for got, wire := range want {
		if string(got) != wire {
			t.Errorf("context %q, want %q", got, wire)
		}
	}
}

func TestKeyNeverPrintsKeyMaterial(t *testing.T) {
	k := newKey(t)
	wrapper := struct{ Signer *tamgatest.Key }{k}
	for _, out := range []string{
		fmt.Sprintf("%v", k), fmt.Sprintf("%+v", k), fmt.Sprintf("%#v", k), fmt.Sprintf("%s", k),
		fmt.Sprintf("%+v", wrapper), fmt.Sprintf("%#v", wrapper), k.String(), k.GoString(),
	} {
		if !strings.Contains(out, k.KeyID()) {
			t.Errorf("%q does not name the key id", out)
		}
		if strings.Contains(out, k.PublicKeyBase64()[:40]) || strings.Contains(out, "priv") || len(out) > 120 {
			t.Errorf("%q leaks key material", out)
		}
	}
	var nilKey *tamgatest.Key
	if nilKey.String() != "tamgatest.Key(nil)" {
		t.Fatalf("nil key prints %q", nilKey.String())
	}
}

func TestKeySetShapesActiveAndRetiredKeys(t *testing.T) {
	current, old := newKey(t), newKey(t)
	set, err := tamgatest.KeySet(current, old)
	if err != nil {
		t.Fatalf("KeySet() error = %v", err)
	}
	if set.Len() != 2 {
		t.Fatalf("set has %d keys", set.Len())
	}
	cur, _ := set.Find(current.KeyID())
	ret, _ := set.Find(old.KeyID())
	if cur.IsRetired() || cur.Attributes.Status != "active" || cur.Attributes.Algorithm != "ml_dsa_87" {
		t.Fatalf("current key = %+v", cur)
	}
	if !ret.IsRetired() || ret.Attributes.Status != "retired" || ret.Attributes.PublicKey != old.PublicKeyBase64() {
		t.Fatalf("retired key = %+v", ret)
	}
	if got := set.Mismatched(); len(got) != 0 {
		t.Fatalf("kid does not match the key: %v", got)
	}

	if _, err := tamgatest.KeySet(nil); err == nil {
		t.Fatal("a nil current key was accepted")
	}
	if _, err := tamgatest.KeySet(current, nil); err == nil {
		t.Fatal("a nil retired key was accepted")
	}
}

func decode(t *testing.T, payload []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(payload, &out); err != nil {
		t.Fatalf("payload is not JSON: %v\n%s", err, payload)
	}
	return out
}

func TestLicensePayloadDefaultsAndOverrides(t *testing.T) {
	spec := tamgatest.LicenseSpec{}
	got, err := spec.Payload("signer-kid")
	if err != nil {
		t.Fatalf("Payload() error = %v", err)
	}
	doc := decode(t, got)
	data := doc["data"].(map[string]any)
	attrs := data["attributes"].(map[string]any)
	meta := doc["meta"].(map[string]any)
	if data["type"] != "licenses" || data["id"] != tamgatest.DefaultLicenseID || attrs["status"] != "ACTIVE" ||
		attrs["suspended"] != false || attrs["expiry"] != nil || attrs["key"] != tamgatest.DefaultLicenseKey {
		t.Fatalf("defaults = %v", data)
	}
	if ents, ok := attrs["entitlements"].([]any); !ok || len(ents) != 0 {
		t.Fatalf("entitlements = %#v, want a non-nil empty list", attrs["entitlements"])
	}
	if meta["kid"] != "signer-kid" || meta["jti"] != "test-jti" {
		t.Fatalf("meta = %v", meta)
	}
	if exp, iat := meta["exp"].(float64), meta["iat"].(float64); time.Duration(exp-iat)*time.Second != tamgatest.DefaultFileTTL {
		t.Fatalf("exp - iat = %v s", exp-iat)
	}

	issued := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	expiry := issued.Add(48 * time.Hour)
	suspended := tamgatest.LicenseSpec{
		ID: "lic-1", Suspended: true, Expiry: &expiry, Attributes: map[string]any{"status": "CUSTOM", "extra": 1, "name": nil},
		Claims: tamgatest.Claims{ID: "jti-1", KeyID: "claim-kid", IssuedAt: issued, NoExpiry: true},
	}
	got, _ = suspended.Payload("signer-kid")
	doc = decode(t, got)
	attrs = doc["data"].(map[string]any)["attributes"].(map[string]any)
	meta = doc["meta"].(map[string]any)
	if attrs["status"] != "CUSTOM" || attrs["extra"] != float64(1) || attrs["name"] != nil || attrs["suspended"] != true ||
		attrs["expiry"] != "2030-01-04T03:04:05.000Z" || doc["data"].(map[string]any)["id"] != "lic-1" {
		t.Fatalf("overrides = %v", attrs)
	}
	if _, has := meta["exp"]; has || meta["kid"] != "claim-kid" || meta["jti"] != "jti-1" || meta["iat"] != float64(issued.Unix()) {
		t.Fatalf("claims = %v", meta)
	}
	got, _ = tamgatest.LicenseSpec{Suspended: true}.Payload("k")
	if s := decode(t, got)["data"].(map[string]any)["attributes"].(map[string]any)["status"]; s != "SUSPENDED" {
		t.Fatalf("a suspended licence has status %v", s)
	}
}

func TestMachinePayloadDefaultsAndOverrides(t *testing.T) {
	got, err := tamgatest.MachineSpec{Hostname: "h", Attributes: map[string]any{"cores": 2}}.Payload("kid")
	if err != nil {
		t.Fatalf("Payload() error = %v", err)
	}
	data := decode(t, got)["data"].(map[string]any)
	attrs := data["attributes"].(map[string]any)
	if data["type"] != "machines" || data["id"] != tamgatest.DefaultMachineID || attrs["license_id"] != tamgatest.DefaultLicenseID ||
		attrs["fingerprint"] != tamgatest.DefaultFingerprint || attrs["hostname"] != "h" || attrs["cores"] != float64(2) {
		t.Fatalf("payload = %v", data)
	}
}

func TestBuildersRejectMissingEncryptionInputs(t *testing.T) {
	k := newKey(t)
	if _, err := k.SignEncryptedLicenseFile([]byte("{}"), ""); err == nil {
		t.Error("an encrypted licence file without a licence key was built")
	}
	if _, err := k.SignEncryptedMachineFile([]byte("{}"), "", "fp"); err == nil {
		t.Error("an encrypted machine file without a licence key was built")
	}
	if _, err := k.SignEncryptedMachineFile([]byte("{}"), "key", ""); err == nil {
		t.Error("an encrypted machine file without a fingerprint was built")
	}
}

func TestEncryptionUsesAFreshNonce(t *testing.T) {
	k := newKey(t)
	a, _ := k.EncryptedLicenseFile(tamgatest.LicenseSpec{Claims: tamgatest.Claims{IssuedAt: time.Unix(1e9, 0)}})
	b, _ := k.EncryptedLicenseFile(tamgatest.LicenseSpec{Claims: tamgatest.Claims{IssuedAt: time.Unix(1e9, 0)}})
	if a == b {
		t.Fatal("two encryptions of the same payload are identical")
	}
}

func TestNonceFromAcceptSignature(t *testing.T) {
	const nonce = "q3JpX0dLm9wT2fV8aZcE1uYbN4sRhK7d"
	got, err := tamgatest.NonceFromAcceptSignature(`algorithm="ml-dsa-87"; nonce="` + nonce + `"`)
	if err != nil || got != nonce {
		t.Fatalf("nonce = %q, %v", got, err)
	}
	for _, bad := range []string{"", `algorithm="ml-dsa-87"`, `nonce="short"`, `nonce="` + strings.Repeat("a", 65) + `"`, `nonce="has space has space"`} {
		if _, err := tamgatest.NonceFromAcceptSignature(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestSignedValidationResponseRejectsUnverifiableSpecs(t *testing.T) {
	k := newKey(t)
	good := tamgatest.ResponseSpec{
		Body: []byte(`{"ts":"2030-01-01T00:00:00Z"}`), Nonce: strings.Repeat("n", 24), Path: "/v1/accounts/a/licenses/actions/validate-key",
	}
	if _, err := k.SignedValidationResponse(good); err != nil {
		t.Fatalf("a good spec failed: %v", err)
	}
	noBody, badNonce, badPath := good, good, good
	noBody.Body = nil
	badNonce.Nonce = "short"
	badPath.Path = "/accounts/a"
	for name, spec := range map[string]tamgatest.ResponseSpec{"no body": noBody, "bad nonce": badNonce, "bad path": badPath} {
		if _, err := k.SignedValidationResponse(spec); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSignedValidationResponseForNeedsTheAcceptHeader(t *testing.T) {
	k := newKey(t)
	req := httptest.NewRequest(http.MethodPost, "/v1/accounts/a/licenses/actions/validate-key", nil)
	if _, err := k.SignedValidationResponseFor(req, nil, http.StatusOK, []byte(`{}`)); err == nil {
		t.Fatal("a request that did not ask for a signature was answered with one")
	}
}

func TestValidationReplyBody(t *testing.T) {
	ts := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	body, err := tamgatest.ValidationReplyBody(tamgatest.ValidationReplySpec{Timestamp: ts, Code: "EXPIRED"})
	if err != nil {
		t.Fatalf("ValidationReplyBody() error = %v", err)
	}
	doc := decode(t, body)
	meta := doc["meta"].(map[string]any)
	if meta["valid"] != false || meta["code"] != "EXPIRED" || meta["detail"] != "EXPIRED" || meta["ts"] != "2030-01-01T00:00:00.000Z" {
		t.Fatalf("meta = %v", meta)
	}
	if doc["data"].(map[string]any)["type"] != "licenses" {
		t.Fatalf("data = %v", doc["data"])
	}

	flat, _ := tamgatest.ValidationReplyBody(tamgatest.ValidationReplySpec{Flat: true})
	f := decode(t, flat)
	if _, has := f["data"]; has || f["valid"] != true || f["detail"] != "is valid" {
		t.Fatalf("flat = %v", f)
	}
}

func TestProofPayloadAndExpectationAgree(t *testing.T) {
	spec := tamgatest.ProofSpec{Dataset: map[string]any{"nonce": "n"}, Version: 0}
	payload, err := spec.Payload("kid")
	if err != nil {
		t.Fatalf("Payload() error = %v", err)
	}
	doc := decode(t, payload)
	if doc["v"] != float64(3) || doc["kid"] != "kid" {
		t.Fatalf("payload = %v", doc)
	}
	want := spec.Expectation()
	if want.AccountID != tamgatest.DefaultAccountID || want.MachineID != tamgatest.DefaultMachineID ||
		want.Fingerprint != tamgatest.DefaultFingerprint || want.Dataset["nonce"] != "n" {
		t.Fatalf("expectation = %+v", want)
	}
}
