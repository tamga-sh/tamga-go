package tamga

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"

	internalcrypto "github.com/tamga-sh/tamga-go/internal/crypto"
)

func representativeMachinePayloadJSON() string {
	return `{"data":{"id":"mach-id","type":"machines","attributes":{"fingerprint":"fp-abc123","cores":4,"memory":null,"disk":null,"ip":null,"hostname":"host1","platform":"linux","name":null,"heartbeat_status":"NOT_STARTED","last_heartbeat_at":null,"next_heartbeat_at":null,"last_check_out_at":null,"metadata":{},"created":"2026-01-01T00:00:00Z","updated":"2026-01-01T00:00:00Z"}}}`
}

// machineTestOptions shapes buildMachinePEM beyond the plain, correctly
// signed default.
type machineTestOptions struct {
	// encrypt seals the payload with the HKDF machine-file key for this pair
	// and emits the "<nonce_b64>.<cipher_b64>" enc form.
	licenseKey, fingerprint string
	encrypt                 bool
}

// buildMachinePEM builds a .machine PEM signed by priv over enc's base64
// STRING (the section's shared gotcha). The payload is signed as-is so a
// caller can hand in one the server would never emit, e.g. with no meta
// claims.
//
// ⚠️ A file built here proves nothing about the wire format — it reproduces
// whatever this SDK believes. The format is pinned by the shared vectors
// (testdata/ml-dsa-vectors, generated outside this SDK); use this only to mint
// the many differently shaped files behaviour tests need.
func buildMachinePEM(t *testing.T, payloadJSON string, priv *mldsa.PrivateKey, opts machineTestOptions) string {
	t.Helper()
	var enc, alg string
	if opts.encrypt {
		key, err := internalcrypto.DeriveMachineFileKey(opts.licenseKey, opts.fingerprint)
		if err != nil {
			t.Fatalf("DeriveMachineFileKey() error = %v", err)
		}
		block, err := aes.NewCipher(key[:])
		if err != nil {
			t.Fatalf("aes.NewCipher() error = %v", err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatalf("cipher.NewGCM() error = %v", err)
		}
		nonce := make([]byte, gcm.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			t.Fatalf("rand.Read() error = %v", err)
		}
		sealed := gcm.Seal(nil, nonce, []byte(payloadJSON), nil)
		enc = base64.StdEncoding.EncodeToString(nonce) + "." + base64.StdEncoding.EncodeToString(sealed)
		alg = AlgAES256GCMMLDSA87
	} else {
		enc = base64.StdEncoding.EncodeToString([]byte(payloadJSON))
		alg = AlgBase64MLDSA87
	}
	cert := certPayload{Enc: enc, Sig: base64.StdEncoding.EncodeToString(signMLDSA(priv, ctxMachineFile, []byte(enc))), Alg: alg}
	certJSON, err := json.Marshal(cert)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	return machineFilePEMHeader + "\n" + base64.StdEncoding.EncodeToString(certJSON) + "\n" + machineFilePEMFooter
}

// buildSelfGeneratedMachinePEM is buildMachinePEM with a fresh keypair and a
// plain file, returning the public key to verify with.
func buildSelfGeneratedMachinePEM(t *testing.T, payloadJSON string) (*mldsa.PublicKey, string) {
	t.Helper()
	pub, priv := testMLDSAKeypair(t)
	return pub, buildMachinePEM(t, payloadJSON, priv, machineTestOptions{})
}

func TestParseMachineFile_WellFormedPEMFixture(t *testing.T) {
	file, err := ParseMachineFile(loadSharedVectors(t).MachineFile.Certificate)
	if err != nil {
		t.Fatalf("ParseMachineFile() error = %v", err)
	}
	if file.Alg != AlgBase64MLDSA87 {
		t.Errorf("Alg = %q", file.Alg)
	}
}

// TestMachineFileVerify_RejectsPayloadWithNoSignedClaims covers the one case
// the server cannot produce, so it needs a self-generated file:
// check_out_machine.rs always builds meta, so a correctly-signed file whose
// payload has none is not what the server issues — and admitting it would
// mean an offline file with no exp to enforce.
func TestMachineFileVerify_RejectsPayloadWithNoSignedClaims(t *testing.T) {
	pub, pem := buildSelfGeneratedMachinePEM(t, representativeMachinePayloadJSON())
	file, err := ParseMachineFile(pem)
	if err != nil {
		t.Fatalf("ParseMachineFile() error = %v", err)
	}
	_, err = file.Verify(pub, "", "")
	if !errors.Is(err, ErrMissingClaims) {
		t.Fatalf("err = %v, want ErrMissingClaims", err)
	}
}

func TestCheckTTL_BoundaryValues(t *testing.T) {
	tests := []struct {
		name    string
		ttl     int
		wantErr bool
	}{
		{"zero", 0, true},
		{"one", 1, false},
		{"max", maxCheckoutTTLSeconds, false},
		{"max_plus_one", maxCheckoutTTLSeconds + 1, true},
		{"negative", -1, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkTTL(tt.ttl)
			if (err != nil) != tt.wantErr {
				t.Errorf("checkTTL(%d) error = %v, wantErr %v", tt.ttl, err, tt.wantErr)
			}
			if err != nil && !errors.Is(err, ErrTTLInvalid) {
				t.Errorf("checkTTL(%d) error = %v, want it to match ErrTTLInvalid", tt.ttl, err)
			}
		})
	}
}

func TestCheckOutMachine_RejectsInvalidTTLBeforeRequest(t *testing.T) {
	var serverCalled bool
	c, closeFn := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		serverCalled = true
		w.WriteHeader(http.StatusOK)
	})
	defer closeFn()

	badTTL := 0
	_, err := c.CheckOutMachine(context.Background(), "mach-id", CheckOutOptions{TTL: &badTTL})
	if !errors.Is(err, ErrTTLInvalid) {
		t.Fatalf("err = %v, want ErrTTLInvalid", err)
	}
	if serverCalled {
		t.Fatal("server was called despite an invalid TTL — must short-circuit client-side")
	}
}

func TestCheckOutMachine_SchemeNotSupportedMapping(t *testing.T) {
	c, closeFn := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.api+json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"errors":[{"id":"e1","status":"422","code":"SCHEME_NOT_SUPPORTED","title":"Unprocessable Entity","detail":"scheme not supported"}]}`))
	})
	defer closeFn()

	_, err := c.CheckOutMachine(context.Background(), "mach-id", CheckOutOptions{UsePOST: true})
	if !errors.Is(err, ErrSchemeNotSupported) {
		t.Fatalf("errors.Is(err, ErrSchemeNotSupported) = false, err = %v", err)
	}
}

func TestCheckOutMachine_GETVariantReturnsRawPEM(t *testing.T) {
	c, closeFn := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte(loadSharedVectors(t).MachineFile.Certificate))
	})
	defer closeFn()

	file, err := c.CheckOutMachine(context.Background(), "mach-id", CheckOutOptions{})
	if err != nil {
		t.Fatalf("CheckOutMachine() error = %v", err)
	}
	if file.Alg != AlgBase64MLDSA87 {
		t.Errorf("Alg = %q", file.Alg)
	}
}

func TestCheckOutMachine_POSTVariantReturnsMachineFilesResource(t *testing.T) {
	c, closeFn := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		pemBytes := loadSharedVectors(t).MachineFile.Certificate
		w.Header().Set("Content-Type", "application/vnd.api+json")
		resp := fmt.Sprintf(`{"data":{"id":"cert-id","type":"machine-files","attributes":{"certificate":%q,"algorithm":"base64+ml-dsa-87","includes":[],"ttl":null,"expiry":null,"issued":"2026-01-01T00:00:00Z"}}}`, pemBytes)
		_, _ = w.Write([]byte(resp))
	})
	defer closeFn()

	file, err := c.CheckOutMachine(context.Background(), "mach-id", CheckOutOptions{UsePOST: true})
	if err != nil {
		t.Fatalf("CheckOutMachine() error = %v", err)
	}
	if file.ID != "cert-id" {
		t.Errorf("ID = %q", file.ID)
	}
}
