package crypto

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const vectorFile = "../../testdata/ml-dsa-vectors/ml_dsa_vectors.json"

type vectorKey struct {
	PublicKeySPKIB64   string `json:"public_key_spki_b64"`
	PrivateKeyPKCS8B64 string `json:"private_key_pkcs8_b64"`
	KID                string `json:"kid"`
}

type vectorFileShape struct {
	Contexts map[string]string `json:"contexts"`
	Key      vectorKey         `json:"key"`
	Other    string            `json:"other_public_key_spki_b64"`
}

func loadVectors(t *testing.T) vectorFileShape {
	t.Helper()
	raw, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v vectorFileShape
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	return v
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	out, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	return out
}

func newKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return priv
}

func sign(t *testing.T, priv *mldsa.PrivateKey, context string, msg []byte) []byte {
	t.Helper()
	sig, err := priv.Sign(nil, msg, &mldsa.Options{Context: context})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return sig
}

func TestContextStrings_MatchTheSharedVectors(t *testing.T) {
	v := loadVectors(t)
	want := map[string]string{
		"license_file":        ContextLicenseFile,
		"machine_file":        ContextMachineFile,
		"offline_proof":       ContextOfflineProof,
		"validation_response": ContextValidationResponse,
	}
	if len(v.Contexts) != len(want) {
		t.Fatalf("vector contexts = %v, want exactly %v", v.Contexts, want)
	}
	for name, ctx := range want {
		if v.Contexts[name] != ctx {
			t.Errorf("context %s = %q, vectors say %q", name, ctx, v.Contexts[name])
		}
	}
}

func TestParseSPKI_AcceptsTheVectorKeyAndDerivesItsKID(t *testing.T) {
	v := loadVectors(t)
	der := mustB64(t, v.Key.PublicKeySPKIB64)
	if len(der) != MLDSA87SPKISize || MLDSA87SPKISize != 2614 {
		t.Fatalf("vector SPKI is %d bytes, constant is %d; both must be 2614", len(der), MLDSA87SPKISize)
	}
	pub, err := ParseSPKI(der)
	if err != nil {
		t.Fatalf("ParseSPKI(vector key) error = %v", err)
	}
	if got := MarshalSPKI(pub); string(got) != string(der) {
		t.Fatal("MarshalSPKI(ParseSPKI(der)) != der")
	}
	if got := KeyIDFromSPKI(der); got != v.Key.KID {
		t.Fatalf("KeyIDFromSPKI = %q, want %q", got, v.Key.KID)
	}
}

func TestParseSPKI_RefusesEverythingElse(t *testing.T) {
	v := loadVectors(t)
	der := mustB64(t, v.Key.PublicKeySPKIB64)
	wrongOID := append([]byte(nil), der...)
	wrongOID[16] = 0x12 // id-ml-dsa-65
	trailing := append(append([]byte(nil), der...), 0x00)
	tests := map[string][]byte{
		"empty":            nil,
		"raw key only":     der[spkiPrefixSize:],
		"truncated":        der[:len(der)-1],
		"trailing byte":    trailing,
		"other parameters": wrongOID,
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseSPKI(input); err == nil {
				t.Fatal("ParseSPKI accepted a key that is not an ML-DSA-87 SPKI")
			}
		})
	}
}

func TestVerifyMLDSA87_BindsKeyMessageAndContext(t *testing.T) {
	priv := newKey(t)
	other := newKey(t)
	msg := []byte("the signed bytes")
	sig := sign(t, priv, ContextLicenseFile, msg)
	tampered := append([]byte(nil), sig...)
	tampered[100] ^= 0x01
	emptyCtxSig, err := priv.Sign(nil, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if verifyErr := mldsa.Verify(priv.PublicKey(), msg, emptyCtxSig, &mldsa.Options{}); verifyErr != nil {
		t.Fatalf("mldsa.Verify rejects the empty-context signature by itself (%v); the guard case below would prove nothing", verifyErr)
	}
	k44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		pub  *mldsa.PublicKey
		name string
		ctx  string
		msg  []byte
		sig  []byte
		want bool
	}{
		{name: "valid", pub: priv.PublicKey(), ctx: ContextLicenseFile, msg: msg, sig: sig, want: true},
		{name: "other key", pub: other.PublicKey(), ctx: ContextLicenseFile, msg: msg, sig: sig},
		{name: "other message", pub: priv.PublicKey(), ctx: ContextLicenseFile, msg: []byte("x"), sig: sig},
		{name: "tampered signature", pub: priv.PublicKey(), ctx: ContextLicenseFile, msg: msg, sig: tampered},
		{name: "truncated signature", pub: priv.PublicKey(), ctx: ContextLicenseFile, msg: msg, sig: sig[:len(sig)-1]},
		{name: "machine-file context", pub: priv.PublicKey(), ctx: ContextMachineFile, msg: msg, sig: sig},
		{name: "proof context", pub: priv.PublicKey(), ctx: ContextOfflineProof, msg: msg, sig: sig},
		{name: "response context", pub: priv.PublicKey(), ctx: ContextValidationResponse, msg: msg, sig: sig},
		{name: "empty context refused", pub: priv.PublicKey(), ctx: "", msg: msg, sig: sig},
		// A genuine empty-context signature checked with an empty context: only
		// the guard in VerifyMLDSA87 rejects it, mldsa.Verify alone would not.
		{name: "empty-context signature under an empty context", pub: priv.PublicKey(), ctx: "", msg: msg, sig: emptyCtxSig, want: false},
		{name: "signed with empty context", pub: priv.PublicKey(), ctx: ContextLicenseFile, msg: msg, sig: emptyCtxSig},
		{name: "nil key", pub: nil, ctx: ContextLicenseFile, msg: msg, sig: sig},
		{name: "ML-DSA-44 key", pub: k44.PublicKey(), ctx: ContextLicenseFile, msg: msg, sig: sig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := VerifyMLDSA87(tt.pub, tt.ctx, tt.msg, tt.sig); got != tt.want {
				t.Fatalf("VerifyMLDSA87 = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestVerifyMLDSA87_VectorPrivateKeyRoundTrips(t *testing.T) {
	v := loadVectors(t)
	pkcs8 := mustB64(t, v.Key.PrivateKeyPKCS8B64)
	if len(pkcs8) != 54 {
		t.Fatalf("seed-form PKCS#8 is %d bytes, want 54", len(pkcs8))
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), pkcs8[len(pkcs8)-mldsa.PrivateKeySize:])
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	pub, err := ParseSPKI(mustB64(t, v.Key.PublicKeySPKIB64))
	if err != nil {
		t.Fatal(err)
	}
	if !priv.PublicKey().Equal(pub) {
		t.Fatal("the vector private key does not belong to the vector public key")
	}
	sig := sign(t, priv, ContextOfflineProof, []byte("m"))
	if !VerifyMLDSA87(pub, ContextOfflineProof, []byte("m"), sig) {
		t.Fatal("a fresh signature by the vector key does not verify")
	}
	otherPub, err := ParseSPKI(mustB64(t, v.Other))
	if err != nil {
		t.Fatal(err)
	}
	if VerifyMLDSA87(otherPub, ContextOfflineProof, []byte("m"), sig) {
		t.Fatal("the other vector key verified a signature it did not make")
	}
	if !strings.HasPrefix(v.Key.PublicKeySPKIB64, "MIIKMjALBglghkgBZQMEAxMDggohA") {
		t.Fatal("vector key does not start with the ML-DSA-87 SPKI prefix")
	}
}
