package tamga

// mldsa_helpers_test.go holds the test-only ML-DSA-87 signer and the loader for
// the shared conformance vectors (testdata/ml-dsa-vectors, see its
// PROVENANCE.md).
//
// The wire format is pinned by the shared vectors, which were NOT produced by
// this SDK. The signer here exists only to mint the many differently shaped
// files a behaviour test needs (rotation, expiry, tampering) and that no
// vector set contains; it is never used to establish what a valid file looks
// like.

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	internalcrypto "github.com/tamga-sh/tamga-go/internal/crypto"
)

const mlDSAVectorDir = "testdata/ml-dsa-vectors"

// The four FIPS 204 context strings, re-exported for tests.
const (
	ctxLicenseFile = internalcrypto.ContextLicenseFile
	ctxMachineFile = internalcrypto.ContextMachineFile
	ctxProof       = internalcrypto.ContextOfflineProof
	ctxResponse    = internalcrypto.ContextValidationResponse
)

// testMLDSAKeypair generates a fresh ML-DSA-87 keypair for one test.
func testMLDSAKeypair(t *testing.T) (*mldsa.PublicKey, *mldsa.PrivateKey) {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey() error = %v", err)
	}
	return priv.PublicKey(), priv
}

// signMLDSA signs message as pure ML-DSA-87 with the FIPS 204 context string
// sigContext, the way the server signs each format.
func signMLDSA(priv *mldsa.PrivateKey, sigContext string, message []byte) []byte {
	sig, err := priv.Sign(nil, message, &mldsa.Options{Context: sigContext})
	if err != nil {
		panic(err)
	}
	return sig
}

// spkiB64 is the standard base64 of the key's SubjectPublicKeyInfo DER, the
// form the server publishes.
func spkiB64(t *testing.T, pub *mldsa.PublicKey) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(internalcrypto.MarshalSPKI(pub))
}

// sharedVectors mirrors the parts of ml_dsa_vectors.json the tests read.
type sharedVectors struct {
	Contexts  map[string]string `json:"contexts"`
	Algorithm string            `json:"algorithm"`
	Key       struct {
		PublicKeySPKIB64   string `json:"public_key_spki_b64"`
		PrivateKeyPKCS8B64 string `json:"private_key_pkcs8_b64"`
		KID                string `json:"kid"`
	} `json:"key"`
	OtherPublicKeySPKIB64 string `json:"other_public_key_spki_b64"`
	LicenceFile           struct {
		Plain struct {
			PayloadJSON string `json:"payload_json"`
			Certificate string `json:"certificate"`
		} `json:"plain"`
		Encrypted struct {
			LicenseKey  string `json:"license_key"`
			PayloadJSON string `json:"payload_json"`
			Certificate string `json:"certificate"`
		} `json:"encrypted"`
	} `json:"licence_file"`
	MachineFile struct {
		PayloadJSON string `json:"payload_json"`
		Certificate string `json:"certificate"`
	} `json:"machine_file"`
	WrongContext struct {
		MachineFileSignedAsLicenceFile    string `json:"machine_file_signed_as_licence_file"`
		LicenceFileSignedAsMachineFile    string `json:"licence_file_signed_as_machine_file"`
		MachineFileSignedWithEmptyContext string `json:"machine_file_signed_with_empty_context"`
	} `json:"wrong_context"`
}

func loadSharedVectors(t *testing.T) sharedVectors {
	t.Helper()
	raw, err := os.ReadFile(mlDSAVectorDir + "/ml_dsa_vectors.json")
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	var v sharedVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	return v
}

// vectorPublicKey parses the vector key through the public parser.
func (v sharedVectors) publicKey(t *testing.T) *mldsa.PublicKey {
	t.Helper()
	return mustParseSPKI(t, v.Key.PublicKeySPKIB64)
}

func mustParseSPKI(t *testing.T, b64 string) *mldsa.PublicKey {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("decode key: %v", err)
	}
	pub, err := ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatalf("ParsePKIXPublicKey() error = %v", err)
	}
	return pub
}

// vectorPrivateKey loads the throwaway private key shipped inside the vectors,
// so a test can mint extra payloads that verify under the vector public key.
// The PKCS#8 is the 54-byte seed form; the seed is its last 32 bytes.
func (v sharedVectors) privateKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(v.Key.PrivateKeyPKCS8B64)
	if err != nil {
		t.Fatalf("decode private key: %v", err)
	}
	if len(der) != 54 {
		t.Fatalf("vector private key is %d bytes, want the 54-byte seed form", len(der))
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), der[len(der)-mldsa.PrivateKeySize:])
	if err != nil {
		t.Fatalf("mldsa.NewPrivateKey() error = %v", err)
	}
	return priv
}
