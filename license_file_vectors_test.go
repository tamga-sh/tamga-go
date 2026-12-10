package tamga

import (
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
)

// TestLicenseFileVerify_SharedVectors runs the shared conformance vectors
// (not produced by this SDK) through the real parse -> signature -> decrypt
// pipeline, at a trusted time one hour after issue. Success proves the
// signature verified with the licence-file context and, for the encrypted
// file, that the HKDF key and AES-GCM open matched what the independent
// generator produced.
// vectorIssuedAt is the iat of every file and proof in the shared vectors.
const vectorIssuedAt int64 = 1764460800

func TestLicenseFileVerify_SharedVectors(t *testing.T) {
	v := loadSharedVectors(t)
	pub := v.publicKey(t)
	cases := []struct {
		name, pem, licenseKey, wantAlg, wantPayload string
	}{
		{"plain", v.LicenceFile.Plain.Certificate, "", AlgBase64MLDSA87, v.LicenceFile.Plain.PayloadJSON},
		{"encrypted", v.LicenceFile.Encrypted.Certificate, v.LicenceFile.Encrypted.LicenseKey, AlgAES256GCMMLDSA87, v.LicenceFile.Encrypted.PayloadJSON},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file, err := ParseLicenseFile(tc.pem)
			if err != nil {
				t.Fatalf("ParseLicenseFile() error = %v", err)
			}
			if file.Alg != tc.wantAlg {
				t.Fatalf("Alg = %q, want %q", file.Alg, tc.wantAlg)
			}
			file.Now = at(vectorIssuedAt + 3600)
			payload, err := file.VerifyWithOptions(pub, tc.licenseKey,
				WithExpectedProductID("01936f3e-0000-7000-8000-00000000d001"),
				WithExpectedPolicyIDs("01936f3e-0000-7000-8000-00000000c001"),
				WithRequireExpiry())
			if err != nil {
				t.Fatalf("VerifyWithOptions() error = %v", err)
			}
			attrs := payload.Data.Attributes
			if payload.Data.ID != "01936f3e-0000-7000-8000-00000000b001" || payload.Claims.KeyID != v.Key.KID ||
				attrs.Key == nil || *attrs.Key != "TAMGA-VECTOR-KEY-0001" || attrs.Status != "ACTIVE" {
				t.Fatalf("payload = %+v / claims %+v, want the vector licence and kid", payload.Data, payload.Claims)
			}
			if string(payload.Raw) != tc.wantPayload {
				t.Fatalf("Raw = %s, want the signed payload", payload.Raw)
			}
			plaintext, err := file.decodePlaintext(tc.licenseKey)
			if err != nil {
				t.Fatalf("decodePlaintext() error = %v", err)
			}
			if string(plaintext) != tc.wantPayload {
				t.Fatalf("decoded payload = %s, want %s", plaintext, tc.wantPayload)
			}
			// The same file under the key-set entry point, with a decoy key.
			keys, err := NewSigningKeySetFromPublicKeys(v.OtherPublicKeySPKIB64, v.Key.PublicKeySPKIB64)
			if err != nil {
				t.Fatalf("key set: %v", err)
			}
			verified, err := file.VerifyWithKeySet(keys, tc.licenseKey)
			if err != nil {
				t.Fatalf("VerifyWithKeySet() error = %v", err)
			}
			if verified.Key.ID != v.Key.KID {
				t.Fatalf("verified under %q, want %q", verified.Key.ID, v.Key.KID)
			}
		})
	}
}

// TestLicenseFileVerify_SharedVectorsNegativeCases covers the rejections a
// verifier must make, on the real vector bytes.
func TestLicenseFileVerify_SharedVectorsNegativeCases(t *testing.T) {
	v := loadSharedVectors(t)
	pub := v.publicKey(t)
	otherPub := mustParseSPKI(t, v.OtherPublicKeySPKIB64)

	fresh := func(t *testing.T) *LicenseFile {
		t.Helper()
		f, err := ParseLicenseFile(v.LicenceFile.Plain.Certificate)
		if err != nil {
			t.Fatalf("ParseLicenseFile() error = %v", err)
		}
		return f
	}
	sigBytes := func(t *testing.T, f *LicenseFile) []byte {
		t.Helper()
		raw, err := base64.StdEncoding.DecodeString(f.Sig)
		if err != nil || len(raw) != mldsa.MLDSA87SignatureSize {
			t.Fatalf("vector signature: %d bytes, err %v", len(raw), err)
		}
		return raw
	}
	setSig := func(f *LicenseFile, raw []byte) { f.Sig = base64.StdEncoding.EncodeToString(raw) }
	wantInvalid := func(t *testing.T, f *LicenseFile, key *mldsa.PublicKey) {
		t.Helper()
		if _, err := f.Verify(key, ""); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("Verify() error = %v, want ErrInvalidSignature", err)
		}
	}

	t.Run("wrong key", func(t *testing.T) { wantInvalid(t, fresh(t), otherPub) })
	t.Run("nil key", func(t *testing.T) { wantInvalid(t, fresh(t), nil) })
	t.Run("key of another parameter set", func(t *testing.T) {
		k65, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		wantInvalid(t, fresh(t), k65.PublicKey())
	})
	t.Run("tampered enc", func(t *testing.T) {
		f := fresh(t)
		f.Enc = flipOneBase64Char(t, f.Enc)
		wantInvalid(t, f, pub)
	})
	t.Run("tampered signature", func(t *testing.T) {
		f := fresh(t)
		raw := sigBytes(t, f)
		raw[10] ^= 0x01
		setSig(f, raw)
		wantInvalid(t, f, pub)
	})
	for _, n := range []int{0, 96, 2420, 3309, 4626, 4628} {
		t.Run(fmt.Sprintf("signature of %d bytes", n), func(t *testing.T) {
			f := fresh(t)
			resized := make([]byte, n)
			copy(resized, sigBytes(t, f))
			setSig(f, resized)
			wantInvalid(t, f, pub)
		})
	}
	t.Run("all-zero signature", func(t *testing.T) {
		f := fresh(t)
		setSig(f, make([]byte, mldsa.MLDSA87SignatureSize))
		wantInvalid(t, f, pub)
	})
	t.Run("re-signed with the machine-file context", func(t *testing.T) {
		f := fresh(t)
		setSig(f, signMLDSA(v.privateKey(t), ctxMachineFile, []byte(f.Enc)))
		wantInvalid(t, f, pub)
	})
	t.Run("re-signed with an empty context", func(t *testing.T) {
		f := fresh(t)
		setSig(f, signMLDSA(v.privateKey(t), "", []byte(f.Enc)))
		wantInvalid(t, f, pub)
	})
	t.Run("re-signed with the licence-file context still verifies", func(t *testing.T) {
		f := fresh(t)
		setSig(f, signMLDSA(v.privateKey(t), ctxLicenseFile, []byte(f.Enc)))
		if _, err := f.Verify(pub, ""); errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("Verify() error = %v: a fresh signature by the vector key must verify", err)
		}
	})
	t.Run("signature that is not base64", func(t *testing.T) {
		f := fresh(t)
		f.Sig = "!!!not base64!!!"
		if _, err := f.Verify(pub, ""); err == nil || errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("Verify() error = %v, want a base64 error", err)
		}
	})
}
