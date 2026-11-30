package tamga

import (
	"context"
	"encoding/json"
	"errors"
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
		Name   string `json:"name"`
		Proof  string `json:"proof"`
		Expect string `json:"expect"`
	} `json:"cases"`
}

const proofVectorCreated int64 = 1764460800

func loadProofVectors(t *testing.T) proofVectorFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/hardening-vectors/offline-proof-v2.json")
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

func (f proofVectorFile) expectation() ProofV2Expectation {
	return ProofV2Expectation{
		AccountID: f.Expected.AccountID, MachineID: f.Expected.MachineID,
		Fingerprint: f.Expected.Fingerprint, LicenseID: f.Expected.LicenseID,
		ProductID: f.Expected.ProductID, Dataset: f.Expected.Dataset,
	}
}

func TestOfflineProofV2_GoldenVectors(t *testing.T) {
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
			payload, err := VerifyOfflineProofV2(c.Proof, keys, f.expectation(), maxAge, WithClock(func() int64 { return now }))
			switch c.Name {
			case "valid":
				if err != nil {
					t.Fatalf("error = %v", err)
				}
				if payload.License.ProductID != f.Expected.ProductID || payload.Machine.Fingerprint != f.Expected.Fingerprint ||
					payload.Dataset["nonce"] != "verifier-nonce-123" || payload.V != 2 || len(payload.Raw) == 0 {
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

func TestOfflineProofV2_ArgumentRules(t *testing.T) {
	f := loadProofVectors(t)
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	valid := f.Cases[0].Proof
	clock := WithClock(func() int64 { return proofVectorCreated + 3600 })

	if _, err := VerifyOfflineProofV2(valid, keys, f.expectation(), 0, clock); err == nil {
		t.Error("maxAge 0 accepted: it must be an explicit choice")
	}
	if _, err := VerifyOfflineProofV2(valid, keys, f.expectation(), ProofMaxAgeUnlimited, WithClock(func() int64 { return proofVectorCreated + 400*86400 })); err != nil {
		t.Errorf("ProofMaxAgeUnlimited rejected an old proof: %v", err)
	}
	if _, err := VerifyOfflineProofV2(valid, keys, ProofV2Expectation{}, time.Hour, clock); err == nil {
		t.Error("an empty expectation was accepted")
	}
	if _, err := VerifyOfflineProofV2(valid, nil, f.expectation(), time.Hour, clock); !errors.Is(err, ErrNoUsableSigningKey) {
		t.Errorf("nil key set: error = %v, want ErrNoUsableSigningKey", err)
	}
}

func TestOfflineProofV2_Mismatches(t *testing.T) {
	f := loadProofVectors(t)
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	valid := f.Cases[0].Proof
	clock := WithClock(func() int64 { return proofVectorCreated + 3600 })
	tests := []struct {
		mutate func(*ProofV2Expectation)
		want   error
		name   string
	}{
		{func(e *ProofV2Expectation) { e.AccountID = "other" }, ErrProofMismatch, "account"},
		{func(e *ProofV2Expectation) { e.MachineID = "other" }, ErrProofMismatch, "machine"},
		{func(e *ProofV2Expectation) { e.Fingerprint = "other" }, ErrFingerprintMismatch, "fingerprint"},
		{func(e *ProofV2Expectation) { e.LicenseID = "other" }, ErrLicenseMismatch, "license"},
		{func(e *ProofV2Expectation) { e.Dataset = map[string]any{"nonce": "attacker"} }, ErrProofMismatch, "dataset"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expect := f.expectation()
			tt.mutate(&expect)
			_, err := VerifyOfflineProofV2(valid, keys, expect, 24*time.Hour, clock)
			requireIs(t, err, tt.want)
		})
	}
}

func TestOfflineProofV2_MalformedInputs(t *testing.T) {
	f := loadProofVectors(t)
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	valid := f.Cases[0].Proof
	parts := strings.Split(valid, ".")
	for name, proof := range map[string]string{
		"v1 prefix":         "v1x0." + parts[1],
		"two segments":      "v2." + parts[1],
		"four segments":     valid + ".x",
		"padded base64":     "v2." + parts[1] + "=." + parts[2],
		"short signature":   "v2." + parts[1] + ".AAAA",
		"empty":             "",
		"standard alphabet": "v2." + strings.ReplaceAll(parts[1], "-", "+") + "+/." + parts[2],
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := VerifyOfflineProofV2(proof, keys, f.expectation(), ProofMaxAgeUnlimited); err == nil {
				t.Fatal("malformed proof accepted")
			}
		})
	}
}

func TestGenerateOfflineProofResult_ReturnsBothProofs(t *testing.T) {
	for name, tt := range map[string]struct {
		want *string
		meta string
	}{
		"with v2":    {want: strp("v2.a.b"), meta: `{"proof":"v1x0.AAAA","proof_v2":"v2.a.b"}`},
		"old server": {want: nil, meta: `{"proof":"v1x0.AAAA"}`},
	} {
		t.Run(name, func(t *testing.T) {
			rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, 200, `{"data":`+representativeMachineJSON+`,"meta":`+tt.meta+`}`)
			})
			c := onlineClient(t, rs, WithAuth(BearerAuth{Token: "tok"}))
			got, err := c.GenerateOfflineProofResult(context.Background(), "mach-id", map[string]any{"nonce": "n"})
			if err != nil {
				t.Fatalf("error = %v", err)
			}
			if got.Proof != "v1x0.AAAA" || (got.ProofV2 == nil) != (tt.want == nil) || (tt.want != nil && *got.ProofV2 != *tt.want) {
				t.Fatalf("result = %+v", got)
			}
		})
	}
}
