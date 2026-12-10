package tamga

// checkout_key_set_test.go covers the rotation-aware verification entry
// points.
//
// Both halves build their files with the test signer (buildLicensePEM,
// buildMachinePEM), because the property under test is which KEY gets
// selected out of a set, and that is independent of the wire format — which
// is pinned separately by the shared ML-DSA-87 vectors
// (license_file_vectors_test.go, machine_file_test.go) and end-to-end by the
// server's own machine files (server_machine_fixtures_test.go). A
// self-generated fixture is never used to establish a wire format in this
// repo; it is used here only to mint the several distinctly-signed files
// that a rotation scenario needs and that no fixture set contains.

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	internalcrypto "github.com/tamga-sh/tamga-go/internal/crypto"
)

// keyedLicensePayloadJSON builds a licence-file payload naming kid in its
// signed meta claims, with exp when nonzero.
func keyedLicensePayloadJSON(kid string, exp int64) string {
	expField := ""
	if exp != 0 {
		expField = fmt.Sprintf(`,"exp":%d`, exp)
	}
	return `{"data":{"id":"lic-id","type":"licenses","attributes":{"policy_id":"01936f3e-0000-7000-8000-00000000c001","product_id":"01936f3e-0000-7000-8000-00000000d001","name":"Acme Corp","key":"lic-abc123",` +
		`"status":"ACTIVE","expiry":null,"suspended":false,"protected":false,"uses":0,"scheme":null,` +
		`"encrypted":false,"strict":false,"floating":false,"max_machines":null,"max_uses":null,` +
		`"max_users":null,"last_validated_at":null,"last_check_in_at":null,"last_check_out_at":null,` +
		`"machines_count":0,"metadata":{},"created":"2026-01-01T00:00:00Z","updated":"2026-01-01T00:00:00Z"}},` +
		fmt.Sprintf(`"meta":{"iat":1767225600,"jti":"test-jti","kid":%q%s}}`, kid, expField)
}

// rotatedKey is one ML-DSA-87 keypair plus the published resource that names
// it, so a test can talk about "the key that signed this" and "the key set
// that does or does not hold it" in the same terms the server does.
type rotatedKey struct {
	priv     *mldsa.PrivateKey
	kid      string
	resource SigningKey
}

func newRotatedKey(t *testing.T, retiredAt string) rotatedKey {
	t.Helper()
	pub, priv := testMLDSAKeypair(t)
	b64 := spkiB64(t, pub)
	kid := KeyID(b64)
	var retired *string
	status := "active"
	if retiredAt != "" {
		retired, status = &retiredAt, "retired"
	}
	return rotatedKey{
		priv: priv,
		kid:  kid,
		resource: SigningKey{
			ID:   kid,
			Type: "signing-keys",
			Attributes: SigningKeyAttributes{
				Algorithm: mlDSA87Algorithm,
				PublicKey: b64,
				Status:    status,
				Created:   "2026-01-01T00:00:00Z",
				Retired:   retired,
			},
		},
	}
}

// licenseFileSignedBy mints a .lic file signed with signer, whose kid claim
// names claimKid. Passing a claimKid that does not match signer is how a
// tampered or mislabelled file is expressed.
func licenseFileSignedBy(t *testing.T, signer rotatedKey, claimKid string, exp int64) *LicenseFile {
	t.Helper()
	pem := buildLicensePEM(t, keyedLicensePayloadJSON(claimKid, exp), signer.priv, nil, false)
	file, err := ParseLicenseFile(pem)
	if err != nil {
		t.Fatalf("ParseLicenseFile() error = %v", err)
	}
	file.Now = atIssue()
	return file
}

// TestLicenseFileVerifyWithKeySet_VerifiesAFileSignedBeforeTheRotation is
// THE regression test for defect M22.
//
// Before this existed, an offline file signed under the account's previous
// key failed against the current key with ErrInvalidSignature — the exact
// error a forgery produces — so a paying customer holding a perfectly valid
// file was locked out and the message sent support to the wrong place.
func TestLicenseFileVerifyWithKeySet_VerifiesAFileSignedBeforeTheRotation(t *testing.T) {
	oldKey := newRotatedKey(t, "2026-06-01T00:00:00Z")
	newKey := newRotatedKey(t, "")
	file := licenseFileSignedBy(t, oldKey, oldKey.kid, 0)

	// The account has rotated: the current key is newKey, and the file in
	// the customer's hands was signed by oldKey.
	set := NewSigningKeySet([]SigningKey{newKey.resource, oldKey.resource})

	verified, err := file.VerifyWithKeySet(set, "")
	if err != nil {
		t.Fatalf("VerifyWithKeySet() error = %v, want a pre-rotation file to verify against the published key set", err)
	}
	if verified.Key.ID != oldKey.kid {
		t.Errorf("Key.ID = %q, want the retired key %q that actually signed the file", verified.Key.ID, oldKey.kid)
	}
	if !verified.Key.IsRetired() {
		t.Error("Key.IsRetired() = false, want true so a caller can prompt for a fresh checkout")
	}
	if verified.Payload == nil || verified.Payload.Data.ID != "lic-id" {
		t.Errorf("Payload = %+v, want the decoded licence", verified.Payload)
	}
	if verified.Payload.Claims.KeyID != oldKey.kid {
		t.Errorf("Claims.KeyID = %q, want %q", verified.Payload.Claims.KeyID, oldKey.kid)
	}

	// And the single-key entry point still reports exactly the old failure
	// against the current key, which is the behaviour being worked around
	// rather than changed.
	currentPub := mustParseSPKI(t, newKey.resource.Attributes.PublicKey)
	if _, err := file.Verify(currentPub, ""); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("Verify(current key) error = %v, want ErrInvalidSignature — the defect being worked around", err)
	}
}

// wantNoKeyVerified asserts the one failure verdict of a key-set check: an
// ErrInvalidSignature naming the set's own kids and nothing read from the
// unverified file.
func wantNoKeyVerified(t *testing.T, err error, set *SigningKeySet, claimedKid string) {
	t.Helper()
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("error = %v, want ErrInvalidSignature", err)
	}
	for _, kid := range set.KeyIDs() {
		if !strings.Contains(err.Error(), kid) {
			t.Errorf("error %q does not list the set's kid %s", err, kid)
		}
	}
	if _, held := set.find(claimedKid); claimedKid != "" && !held && strings.Contains(err.Error(), claimedKid) {
		t.Errorf("error %q repeats the unverified kid %s from the file", err, claimedKid)
	}
}

// TestLicenseFileVerifyWithKeySet_UnknownKidIsAnInvalidSignature: a file
// signed by a key the set does not hold is ErrInvalidSignature. Its claimed
// kid sits in bytes no key vouched for, so it is never read to guess at a
// rotation.
func TestLicenseFileVerifyWithKeySet_UnknownKidIsAnInvalidSignature(t *testing.T) {
	shipped := newRotatedKey(t, "")
	unknown := newRotatedKey(t, "")
	file := licenseFileSignedBy(t, unknown, unknown.kid, 0)
	set := NewSigningKeySet([]SigningKey{shipped.resource})

	_, err := file.VerifyWithKeySet(set, "")
	wantNoKeyVerified(t, err, set, unknown.kid)
}

// TestLicenseFileVerifyWithKeySet_AKnownKidThatStillFailsIsAForgery: claiming
// a held kid changes nothing either — the verdict is the same.
func TestLicenseFileVerifyWithKeySet_AKnownKidThatStillFailsIsAForgery(t *testing.T) {
	held := newRotatedKey(t, "")
	attacker := newRotatedKey(t, "")
	file := licenseFileSignedBy(t, attacker, held.kid, 0)
	set := NewSigningKeySet([]SigningKey{held.resource})

	_, err := file.VerifyWithKeySet(set, "")
	wantNoKeyVerified(t, err, set, held.kid)
}

// TestLicenseFileVerifyWithKeySet_FailureNeverDecodesThePayload: when no key
// verifies, an encrypted file is not decrypted (no ErrLicenseKeyRequired or
// ErrDecryptionFailed) and an undecodable enc is not reported as such.
func TestLicenseFileVerifyWithKeySet_FailureNeverDecodesThePayload(t *testing.T) {
	held := newRotatedKey(t, "")
	stranger := newRotatedKey(t, "")
	set := NewSigningKeySet([]SigningKey{held.resource})
	aesKey, err := internalcrypto.DeriveLicenseFileKey("TAMGA-TEST-LICENSE-KEY")
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := ParseLicenseFile(buildLicensePEM(t, keyedLicensePayloadJSON(stranger.kid, 0), stranger.priv, &aesKey, false))
	if err != nil {
		t.Fatal(err)
	}
	for name, licenseKey := range map[string]string{"no licence key": "", "wrong licence key": "WRONG"} {
		t.Run(name, func(t *testing.T) {
			_, err := encrypted.VerifyWithKeySet(set, licenseKey)
			wantNoKeyVerified(t, err, set, stranger.kid)
			if errors.Is(err, ErrLicenseKeyRequired) || errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("error = %v: the unverified payload was decoded", err)
			}
		})
	}
	t.Run("undecodable enc", func(t *testing.T) {
		file := licenseFileSignedBy(t, stranger, stranger.kid, 0)
		file.Enc = "!!! not base64 !!!"
		_, err := file.VerifyWithKeySet(set, "")
		wantNoKeyVerified(t, err, set, "")
	})
}

func TestLicenseFileVerifyWithKeySet_EmptyOrNilSetIsAConfigurationError(t *testing.T) {
	signer := newRotatedKey(t, "")
	file := licenseFileSignedBy(t, signer, signer.kid, 0)

	for name, set := range map[string]*SigningKeySet{
		"nil":          nil,
		"empty":        NewSigningKeySet(nil),
		"all rows bad": NewSigningKeySet([]SigningKey{signingKeyResource("x", "ml-dsa-44", vectorKeyB64, nil)}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := file.VerifyWithKeySet(set, "")
			if !errors.Is(err, ErrNoUsableSigningKey) {
				t.Errorf("error = %v, want ErrNoUsableSigningKey", err)
			}
			if errors.Is(err, ErrInvalidSignature) {
				t.Error("nothing was judged about the file, so it must not read as a forgery")
			}
		})
	}
}

// TestLicenseFileVerifyWithKeySet_AgreesWithVerifyOnTheHappyPath makes sure
// the new entry point is the old one plus key selection, not a second
// implementation that can drift.
func TestLicenseFileVerifyWithKeySet_AgreesWithVerifyOnTheHappyPath(t *testing.T) {
	signer := newRotatedKey(t, "")
	file := licenseFileSignedBy(t, signer, signer.kid, 0)
	pub := mustParseSPKI(t, signer.resource.Attributes.PublicKey)

	direct, err := file.Verify(pub, "")
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	viaSet, err := file.VerifyWithKeySet(NewSigningKeySet([]SigningKey{signer.resource}), "")
	if err != nil {
		t.Fatalf("VerifyWithKeySet() error = %v", err)
	}

	wantJSON, err := json.Marshal(direct)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	gotJSON, err := json.Marshal(viaSet.Payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(wantJSON) != string(gotJSON) {
		t.Errorf("payloads differ:\n Verify:            %s\n VerifyWithKeySet:  %s", wantJSON, gotJSON)
	}
}

func TestLicenseFileVerifyWithKeySet_EnforcesTheSignedExpClaim(t *testing.T) {
	signer := newRotatedKey(t, "")
	const exp = 1767225600
	pem := buildLicensePEM(t, keyedLicensePayloadJSON(signer.kid, exp), signer.priv, nil, false)
	file, err := ParseLicenseFile(pem)
	if err != nil {
		t.Fatalf("ParseLicenseFile() error = %v", err)
	}
	file.Now = at(exp + clockSkewToleranceSeconds + 1)

	_, err = file.VerifyWithKeySet(NewSigningKeySet([]SigningKey{signer.resource}), "")
	var expired *ExpiredError
	if !errors.As(err, &expired) {
		t.Fatalf("error = %v, want *ExpiredError — the signed exp must be enforced on this path too", err)
	}
	if expired.ExpiresAt != exp {
		t.Errorf("ExpiresAt = %d, want %d", expired.ExpiresAt, exp)
	}
}

func TestLicenseFileVerifyWithKeySet_EncryptedFileRoundTrip(t *testing.T) {
	signer := newRotatedKey(t, "")
	const licenseKey = "TAMGA-TEST-LICENSE-KEY"
	aesKey, err := internalcrypto.DeriveLicenseFileKey(licenseKey)
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	pem := buildLicensePEM(t, keyedLicensePayloadJSON(signer.kid, 0), signer.priv, &aesKey, false)
	file, err := ParseLicenseFile(pem)
	if err != nil {
		t.Fatalf("ParseLicenseFile() error = %v", err)
	}
	file.Now = atIssue()
	set := NewSigningKeySet([]SigningKey{signer.resource})

	verified, err := file.VerifyWithKeySet(set, licenseKey)
	if err != nil {
		t.Fatalf("VerifyWithKeySet() error = %v", err)
	}
	if verified.Payload.Data.ID != "lic-id" {
		t.Errorf("Data.ID = %q", verified.Payload.Data.ID)
	}

	// Omitting the licence key must say so rather than hide behind an
	// invalid-signature error a caller cannot act on.
	if _, err := file.VerifyWithKeySet(set, ""); !errors.Is(err, ErrLicenseKeyRequired) {
		t.Errorf("error = %v, want ErrLicenseKeyRequired", err)
	}
}

// --- machine files ---------------------------------------------------------

// machineFileSignedBy mints a plain .machine file signed with signer, with a
// payload whose claims name claimKid.
func machineFileSignedBy(t *testing.T, signer rotatedKey, claimKid string) *MachineFile {
	t.Helper()
	spec := machSpec{}
	payload := strings.Replace(spec.json(), `"kid":"kid-1"`, fmt.Sprintf(`"kid":%q`, claimKid), 1)
	file, err := ParseMachineFile(buildMachinePEM(t, payload, signer.priv, machineTestOptions{}))
	if err != nil {
		t.Fatalf("ParseMachineFile() error = %v", err)
	}
	file.Now = func() int64 { return verifyNow }
	return file
}

// decoyKeySetAround wraps a signer's key with two unrelated ones, so the "try
// every key" loop is actually exercised rather than passing by landing on a
// single-element set.
func decoyKeySetAround(t *testing.T, real rotatedKey) *SigningKeySet {
	t.Helper()
	before := newRotatedKey(t, "2026-01-01T00:00:00Z")
	after := newRotatedKey(t, "")
	return NewSigningKeySet([]SigningKey{before.resource, real.resource, after.resource})
}

func TestMachineFileVerifyWithKeySet_VerifiesThroughAKeySetWithDecoys(t *testing.T) {
	signer := newRotatedKey(t, "")
	file := machineFileSignedBy(t, signer, signer.kid)

	verified, err := file.VerifyWithKeySet(decoyKeySetAround(t, signer), "", testFP)
	if err != nil {
		t.Fatalf("VerifyWithKeySet() error = %v", err)
	}
	if verified.Key.ID != signer.kid {
		t.Errorf("Key.ID = %q, want %q", verified.Key.ID, signer.kid)
	}
	if verified.Payload.Claims.KeyID != signer.kid {
		t.Errorf("Claims.KeyID = %q, want %q", verified.Payload.Claims.KeyID, signer.kid)
	}
	if verified.Payload.Data.ID != testMachineID {
		t.Errorf("Data.ID = %q; the machine did not decode", verified.Payload.Data.ID)
	}
}

// TestMachineFileVerifyWithKeySet_UnknownKidIsAnInvalidSignature mirrors the
// licence-file rule: one verdict, the set's kids in the message.
func TestMachineFileVerifyWithKeySet_UnknownKidIsAnInvalidSignature(t *testing.T) {
	signer := newRotatedKey(t, "")
	file := machineFileSignedBy(t, signer, signer.kid)
	stale := NewSigningKeySet([]SigningKey{newRotatedKey(t, "").resource})

	_, err := file.VerifyWithKeySet(stale, "", testFP)
	wantNoKeyVerified(t, err, stale, signer.kid)
}

func TestMachineFileVerifyWithKeySet_AKnownKidThatStillFailsIsAForgery(t *testing.T) {
	held := newRotatedKey(t, "")
	attacker := newRotatedKey(t, "")
	file := machineFileSignedBy(t, attacker, held.kid)
	set := NewSigningKeySet([]SigningKey{held.resource})

	_, err := file.VerifyWithKeySet(set, "", testFP)
	wantNoKeyVerified(t, err, set, held.kid)
}

func TestMachineFileVerifyWithKeySet_FailureNeverDecryptsThePayload(t *testing.T) {
	held := newRotatedKey(t, "")
	stranger := newRotatedKey(t, "")
	set := NewSigningKeySet([]SigningKey{held.resource})
	payload := strings.Replace(machSpec{}.json(), `"kid":"kid-1"`, fmt.Sprintf(`"kid":%q`, stranger.kid), 1)
	file, err := ParseMachineFile(buildMachinePEM(t, payload, stranger.priv, machineTestOptions{encrypt: true, licenseKey: testLicenseKS, fingerprint: testFP}))
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string][2]string{
		"no licence key":    {"", testFP},
		"no fingerprint":    {testLicenseKS, ""},
		"wrong fingerprint": {testLicenseKS, "other-fp"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := file.VerifyWithKeySet(set, in[0], in[1])
			wantNoKeyVerified(t, err, set, stranger.kid)
			if errors.Is(err, ErrLicenseKeyRequired) || errors.Is(err, ErrFingerprintRequired) || errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("error = %v: the unverified payload was decoded", err)
			}
		})
	}
}

func TestMachineFileVerifyWithKeySet_EmptySetIsAConfigurationError(t *testing.T) {
	signer := newRotatedKey(t, "")
	file := machineFileSignedBy(t, signer, signer.kid)
	for name, set := range map[string]*SigningKeySet{"nil": nil, "empty": NewSigningKeySet(nil)} {
		if _, err := file.VerifyWithKeySet(set, "", testFP); !errors.Is(err, ErrNoUsableSigningKey) || errors.Is(err, ErrInvalidSignature) {
			t.Errorf("%s: error = %v, want ErrNoUsableSigningKey only", name, err)
		}
	}
}

func TestMachineFileVerifyWithKeySet_EnforcesTheSignedExpClaim(t *testing.T) {
	signer := newRotatedKey(t, "")
	const exp = int64(1_800_000_000)
	payload := machSpec{iat: exp - 3600, exp: exp}.json()
	file, err := ParseMachineFile(buildMachinePEM(t, payload, signer.priv, machineTestOptions{}))
	if err != nil {
		t.Fatalf("ParseMachineFile() error = %v", err)
	}
	file.Now = at(exp + clockSkewToleranceSeconds + 1)

	_, err = file.VerifyWithKeySet(decoyKeySetAround(t, signer), "", testFP)
	var expired *ExpiredError
	if !errors.As(err, &expired) || expired.ExpiresAt != exp {
		t.Fatalf("error = %v, want *ExpiredError", err)
	}
}

func TestMachineFileVerifyWithKeySet_AgreesWithVerifyOnTheHappyPath(t *testing.T) {
	signer := newRotatedKey(t, "")
	file := machineFileSignedBy(t, signer, signer.kid)
	direct, err := file.Verify(mustParseSPKI(t, signer.resource.Attributes.PublicKey), "", testFP)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	viaSet, err := file.VerifyWithKeySet(decoyKeySetAround(t, signer), "", testFP)
	if err != nil {
		t.Fatalf("VerifyWithKeySet() error = %v", err)
	}
	wantJSON, merr := json.Marshal(direct)
	if merr != nil {
		t.Fatalf("marshal: %v", merr)
	}
	gotJSON, merr := json.Marshal(viaSet.Payload)
	if merr != nil {
		t.Fatalf("marshal: %v", merr)
	}
	if string(wantJSON) != string(gotJSON) {
		t.Errorf("payloads differ:\n Verify:           %s\n VerifyWithKeySet: %s", wantJSON, gotJSON)
	}
}

// TestLicenseFileVerifyWithKeySet_NoByteOfEncIsDecodedBeforeAHeldKeyVerifies
// is contract test 20. The signature covers enc's STRING bytes, so a file
// whose enc is not base64 at all can still carry a valid signature:
//
//   - signed by a HELD key: the key verifies first, and only then is enc
//     decoded — so the error is the base64 failure, never ErrInvalidSignature.
//   - signed by a key the set does NOT hold: nothing verifies, the failure
//     path cannot read a kid, and the file fails closed as ErrInvalidSignature.
func TestLicenseFileVerifyWithKeySet_NoByteOfEncIsDecodedBeforeAHeldKeyVerifies(t *testing.T) {
	held := newRotatedKey(t, "")
	stranger := newRotatedKey(t, "")
	set := NewSigningKeySet([]SigningKey{held.resource})

	garbageFile := func(signer rotatedKey) *LicenseFile {
		enc := "!!!not-base64!!!"
		sig := signMLDSA(signer.priv, ctxLicenseFile, []byte(enc))
		return &LicenseFile{Alg: AlgBase64MLDSA87, Enc: enc, Sig: base64.StdEncoding.EncodeToString(sig), Now: atIssue()}
	}

	_, err := garbageFile(held).VerifyWithKeySet(set, "")
	if err == nil {
		t.Fatal("VerifyWithKeySet() accepted an undecodable enc")
	}
	if errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("error = %v: the held key verifies these bytes, so the rejection must come from the decode that follows", err)
	}
	if !strings.Contains(err.Error(), "base64") {
		t.Errorf("error = %v, want the post-verification base64 failure", err)
	}

	_, err = garbageFile(stranger).VerifyWithKeySet(set, "")
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("error = %v, want ErrInvalidSignature: no key verified and the kid is unreadable", err)
	}
}

func TestMachineFileVerifyWithKeySet_NoByteOfEncIsDecodedBeforeAHeldKeyVerifies(t *testing.T) {
	held := newRotatedKey(t, "")
	enc := "!!!not-base64!!!"
	sig := signMLDSA(held.priv, ctxMachineFile, []byte(enc))
	file := &MachineFile{Alg: AlgBase64MLDSA87, Enc: enc, Sig: base64.StdEncoding.EncodeToString(sig), Now: atIssue()}

	_, err := file.VerifyWithKeySet(NewSigningKeySet([]SigningKey{held.resource}), "", "")
	if err == nil || errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("error = %v, want the post-verification base64 failure, never ErrInvalidSignature", err)
	}

	stranger := newRotatedKey(t, "")
	_, err = file.VerifyWithKeySet(NewSigningKeySet([]SigningKey{stranger.resource}), "", "")
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("error = %v, want ErrInvalidSignature", err)
	}
}
