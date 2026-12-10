package tamga

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

type proofVectorFile struct {
	PublicKeyB64 string `json:"public_key_b64"`
	Expected     struct {
		Dataset     map[string]any `json:"dataset"`
		AccountID   string         `json:"account_id"`
		MachineID   string         `json:"machine_id"`
		Fingerprint string         `json:"fingerprint"`
		LicenseID   string         `json:"license_id"`
		ProductID   string         `json:"product_id"`
	} `json:"expected"`
	Cases []struct {
		Name        string `json:"name"`
		Proof       string `json:"proof"`
		PayloadJSON string `json:"payload_json"`
		Expect      string `json:"expect"`
	} `json:"cases"`
}

const proofVectorCreated int64 = 1764460800

func loadProofVectors(t *testing.T) proofVectorFile {
	t.Helper()
	raw, err := os.ReadFile(mlDSAVectorDir + "/offline-proof-v3.json")
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	var f proofVectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if len(f.Cases) != 7 {
		t.Fatalf("vector file has %d cases, want 7", len(f.Cases))
	}
	return f
}

func (f proofVectorFile) expectation() ProofV3Expectation {
	return ProofV3Expectation{
		AccountID: f.Expected.AccountID, MachineID: f.Expected.MachineID,
		Fingerprint: f.Expected.Fingerprint, LicenseID: f.Expected.LicenseID,
		ProductID: f.Expected.ProductID, Dataset: f.Expected.Dataset,
	}
}

func TestOfflineProofV3_GoldenVectors(t *testing.T) {
	f := loadProofVectors(t)
	keys, err := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	if err != nil {
		t.Fatalf("key set: %v", err)
	}
	const maxAge = 86400 * time.Second
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			now := proofVectorCreated
			if c.Name == "valid" {
				now += 3600
			}
			payload, err := VerifyOfflineProofV3(c.Proof, keys, f.expectation(), maxAge, WithClock(func() int64 { return now }))
			switch c.Name {
			case "valid":
				if err != nil {
					t.Fatalf("error = %v", err)
				}
				if payload.License.ProductID != f.Expected.ProductID || payload.Machine.Fingerprint != f.Expected.Fingerprint ||
					payload.Dataset["nonce"] != "verifier-nonce-123" || payload.V != 3 || len(payload.Raw) == 0 {
					t.Fatalf("payload = %+v", payload)
				}
			case "too_old":
				requireIs(t, err, ErrProofTooOld)
			case "issued_in_future":
				requireIs(t, err, ErrProofNotYetValid)
			case "other_product":
				requireIs(t, err, ErrProductMismatch)
			case "suspended_licence":
				requireIs(t, err, ErrLicenseSuspended)
			case "signed_by_unknown_key", "payload_swapped_signature_kept":
				requireIs(t, err, ErrInvalidSignature)
			default:
				t.Fatalf("unhandled vector %q", c.Name)
			}
			if err != nil && payload != nil {
				t.Fatalf("payload %+v returned alongside error %v", payload, err)
			}
		})
	}
}

func requireIs(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}

func TestOfflineProofV3_ArgumentRules(t *testing.T) {
	f := loadProofVectors(t)
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	valid := f.Cases[0].Proof
	clock := WithClock(func() int64 { return proofVectorCreated + 3600 })

	if _, err := VerifyOfflineProofV3(valid, keys, f.expectation(), 0, clock); err == nil {
		t.Error("maxAge 0 accepted: it must be an explicit choice")
	}
	for _, negative := range []time.Duration{-2, -time.Second, -24 * time.Hour, ProofMaxAgeUnlimited - 1} {
		if _, err := VerifyOfflineProofV3(valid, keys, f.expectation(), negative, clock); err == nil {
			t.Errorf("maxAge %v accepted: only ProofMaxAgeUnlimited may disable the age check", negative)
		}
	}
	if _, err := VerifyOfflineProofV3(valid, keys, f.expectation(), ProofMaxAgeUnlimited, WithClock(func() int64 { return proofVectorCreated + 400*86400 })); err != nil {
		t.Errorf("ProofMaxAgeUnlimited rejected an old proof: %v", err)
	}
	if _, err := VerifyOfflineProofV3(valid, keys, ProofV3Expectation{}, time.Hour, clock); err == nil {
		t.Error("an empty expectation was accepted")
	}
	if _, err := VerifyOfflineProofV3(valid, nil, f.expectation(), time.Hour, clock); !errors.Is(err, ErrNoUsableSigningKey) {
		t.Errorf("nil key set: error = %v, want ErrNoUsableSigningKey", err)
	}
}

func TestOfflineProofV3_Mismatches(t *testing.T) {
	f := loadProofVectors(t)
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	valid := f.Cases[0].Proof
	clock := WithClock(func() int64 { return proofVectorCreated + 3600 })
	tests := []struct {
		mutate func(*ProofV3Expectation)
		want   error
		name   string
	}{
		{func(e *ProofV3Expectation) { e.AccountID = "other" }, ErrProofMismatch, "account"},
		{func(e *ProofV3Expectation) { e.MachineID = "other" }, ErrProofMismatch, "machine"},
		{func(e *ProofV3Expectation) { e.Fingerprint = "other" }, ErrFingerprintMismatch, "fingerprint"},
		{func(e *ProofV3Expectation) { e.LicenseID = "other" }, ErrLicenseMismatch, "license"},
		{func(e *ProofV3Expectation) { e.Dataset = map[string]any{"nonce": "attacker"} }, ErrProofMismatch, "dataset"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expect := f.expectation()
			tt.mutate(&expect)
			_, err := VerifyOfflineProofV3(valid, keys, expect, 24*time.Hour, clock)
			requireIs(t, err, tt.want)
		})
	}
}

// TestOfflineProofV3_DatasetThatCannotBeNormalizedNeverMatches: a dataset
// json cannot represent must fail the comparison, not compare equal.
func TestOfflineProofV3_DatasetThatCannotBeNormalizedNeverMatches(t *testing.T) {
	f := loadProofVectors(t)
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	clock := WithClock(func() int64 { return proofVectorCreated + 3600 })
	expect := f.expectation()
	expect.Dataset = map[string]any{"nonce": make(chan int)}
	_, err := VerifyOfflineProofV3(f.Cases[0].Proof, keys, expect, 24*time.Hour, clock)
	requireIs(t, err, ErrProofMismatch)

	bad := map[string]any{"x": func() {}}
	if datasetsEqual(bad, bad) {
		t.Fatal("two unnormalizable datasets compared equal")
	}
	if datasetsEqual(map[string]any{"n": 1}, bad) || datasetsEqual(bad, map[string]any{"n": 1}) {
		t.Fatal("an unnormalizable side compared equal")
	}
	if !datasetsEqual(map[string]any{"n": 1}, map[string]any{"n": float64(1)}) {
		t.Fatal("an int and the float64 it decodes to must still compare equal")
	}
}

// signProofV3 mints "v3.<payload>.<sig>" with the vector's throwaway private
// key, signing the ASCII bytes of the base64url payload segment.
func signProofV3(t *testing.T, priv *mldsa.PrivateKey, payloadJSON string) (payloadB64, proof string) {
	t.Helper()
	payloadB64 = base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	sig := signMLDSA(priv, ctxProof, []byte(payloadB64))
	return payloadB64, ProofV3Prefix + payloadB64 + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOfflineProofV3_MalformedInputs(t *testing.T) {
	f := loadProofVectors(t)
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	valid := f.Cases[0].Proof
	parts := strings.Split(valid, ".")
	for name, proof := range map[string]string{
		"v2 prefix (retired Ed25519 proof)": "v2." + parts[1] + "." + parts[2],
		"v1x0 prefix (retired RSA proof)":   "v1x0." + parts[1],
		"no prefix":                         parts[1] + "." + parts[2],
		"two segments":                      "v3." + parts[1],
		"four segments":                     valid + ".x",
		"padded base64":                     "v3." + parts[1] + "=." + parts[2],
		"short signature":                   "v3." + parts[1] + ".AAAA",
		"empty":                             "",
		"standard alphabet":                 "v3." + strings.ReplaceAll(parts[1], "-", "+") + "+/." + parts[2],
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := VerifyOfflineProofV3(proof, keys, f.expectation(), ProofMaxAgeUnlimited); err == nil {
				t.Fatal("malformed proof accepted")
			}
		})
	}
}

// TestOfflineProofV3_SignatureNegativeCases mutates the vector's valid proof.
func TestOfflineProofV3_SignatureNegativeCases(t *testing.T) {
	f := loadProofVectors(t)
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	valid := f.Cases[0].Proof
	parts := strings.Split(valid, ".")
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != mldsa.MLDSA87SignatureSize {
		t.Fatalf("vector signature: %d bytes, err %v", len(sig), err)
	}
	clock := WithClock(func() int64 { return proofVectorCreated + 3600 })
	verify := func(proof string, k *SigningKeySet) error {
		_, err := VerifyOfflineProofV3(proof, k, f.expectation(), 24*time.Hour, clock)
		return err
	}
	withSig := func(raw []byte) string {
		return "v3." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(raw)
	}

	t.Run("tampered signature", func(t *testing.T) {
		bad := append([]byte(nil), sig...)
		bad[20] ^= 0x01
		requireIs(t, verify(withSig(bad), keys), ErrInvalidSignature)
	})
	t.Run("tampered payload segment", func(t *testing.T) {
		flipped := flipOneBase64Char(t, parts[1])
		requireIs(t, verify("v3."+flipped+"."+parts[2], keys), ErrInvalidSignature)
	})
	t.Run("wrong key", func(t *testing.T) {
		other, err := NewSigningKeySetFromPublicKeys(loadSharedVectors(t).OtherPublicKeySPKIB64)
		if err != nil {
			t.Fatal(err)
		}
		requireIs(t, verify(valid, other), ErrInvalidSignature)
	})
	for _, n := range []int{96, 4626, 4628} {
		t.Run(fmt.Sprintf("%d-byte signature", n), func(t *testing.T) {
			resized := make([]byte, n)
			copy(resized, sig)
			err := verify(withSig(resized), keys)
			if err == nil || errors.Is(err, ErrProofMismatch) {
				t.Fatalf("error = %v, want a malformed-proof rejection", err)
			}
		})
	}
	t.Run("all-zero signature", func(t *testing.T) {
		requireIs(t, verify(withSig(make([]byte, mldsa.MLDSA87SignatureSize)), keys), ErrInvalidSignature)
	})
	priv := loadSharedVectors(t).privateKey(t)
	for name, sigContext := range map[string]string{
		"licence-file context":        ctxLicenseFile,
		"machine-file context":        ctxMachineFile,
		"validation-response context": ctxResponse,
		"empty context":               "",
	} {
		t.Run("re-signed with the "+name, func(t *testing.T) {
			resigned := signMLDSA(priv, sigContext, []byte(parts[1]))
			requireIs(t, verify(withSig(resigned), keys), ErrInvalidSignature)
		})
	}
	t.Run("re-signed with the proof context verifies", func(t *testing.T) {
		if err := verify(withSig(signMLDSA(priv, ctxProof, []byte(parts[1]))), keys); err != nil {
			t.Fatalf("error = %v", err)
		}
	})
}

// TestOfflineProofV3_VersionIsEnforcedAfterAValidSignature signs payloads that
// claim another version with the vector key, so only the version check can
// reject them.
func TestOfflineProofV3_VersionIsEnforcedAfterAValidSignature(t *testing.T) {
	f := loadProofVectors(t)
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	priv := loadSharedVectors(t).privateKey(t)
	clock := WithClock(func() int64 { return proofVectorCreated + 3600 })
	base := f.Cases[0].PayloadJSON

	_, good := signProofV3(t, priv, base)
	if _, err := VerifyOfflineProofV3(good, keys, f.expectation(), 24*time.Hour, clock); err != nil {
		t.Fatalf("re-signed valid payload rejected: %v", err)
	}
	for _, v := range []string{`"v":2`, `"v":4`, `"v":0`} {
		_, proof := signProofV3(t, priv, strings.Replace(base, `"v":3`, v, 1))
		_, err := VerifyOfflineProofV3(proof, keys, f.expectation(), 24*time.Hour, clock)
		requireIs(t, err, ErrInvalidPayload)
	}
}

func TestGenerateOfflineProofResult_ReturnsMachineAndProof(t *testing.T) {
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, `{"data":`+representativeMachineJSON+`,"meta":{"proof":"v3.a.b"}}`)
	})
	c := onlineClient(t, rs, WithAuth(BearerAuth{Token: "tok"}))
	got, err := c.GenerateOfflineProofResult(context.Background(), "mach-id", map[string]any{"nonce": "n"})
	if err != nil {
		t.Fatalf("error = %v", err)
	}
	if got.Proof != "v3.a.b" || got.Machine == nil {
		t.Fatalf("result = %+v", got)
	}
}

// TestOfflineProofV3_SignedPayloadThatIsNotJSONIsRejected: a genuine signature
// over a payload that does not decode is still not a proof.
func TestOfflineProofV3_SignedPayloadThatIsNotJSONIsRejected(t *testing.T) {
	f := loadProofVectors(t)
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	priv := loadSharedVectors(t).privateKey(t)

	_, notJSON := signProofV3(t, priv, `not json`)
	_, err := VerifyOfflineProofV3(notJSON, keys, f.expectation(), ProofMaxAgeUnlimited)
	requireIs(t, err, ErrInvalidPayload)

	// Five base64url characters pass the alphabet check but cannot decode.
	const undecodable = "AAAAA"
	sig := signMLDSA(priv, ctxProof, []byte(undecodable))
	proof := ProofV3Prefix + undecodable + "." + base64.RawURLEncoding.EncodeToString(sig)
	if _, err := VerifyOfflineProofV3(proof, keys, f.expectation(), ProofMaxAgeUnlimited); err == nil || !strings.Contains(err.Error(), "not base64url") {
		t.Fatalf("error = %v, want a base64url payload error", err)
	}
}

func TestGenerateOfflineProofResult_PropagatesAServerError(t *testing.T) {
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 404, `{"errors":[{"status":"404","code":"NOT_FOUND","title":"Not Found","detail":"machine not found"}]}`)
	})
	c := onlineClient(t, rs, WithAuth(BearerAuth{Token: "tok"}))
	got, err := c.GenerateOfflineProofResult(context.Background(), "mach-id", map[string]any{"nonce": "n"})
	if !errors.Is(err, ErrNotFound) || got != nil {
		t.Fatalf("GenerateOfflineProofResult() = %+v, %v; want nil, ErrNotFound", got, err)
	}
}
