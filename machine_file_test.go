package tamga

// machine_file_test.go covers .machine verification.
//
// The wire format is pinned by the shared ML-DSA-87 vectors
// (testdata/ml-dsa-vectors, generated outside this SDK) and by the server's
// own machine-file fixtures (server_machine_fixtures_test.go). Behaviour that
// needs many differently shaped files — expiry, encryption binding,
// tampering — uses files minted by
// buildMachinePEM, which is only ever trusted to say what the verifier does
// with them, never what a valid file looks like.

import (
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// atIssue pins Verify's clock to a fixed instant (2026-12-01T00:00:00Z).
const fixtureIssuedAt int64 = 1796083200

func atIssue() func() int64 { return func() int64 { return fixtureIssuedAt } }

func at(ts int64) func() int64 { return func() int64 { return ts } }

// flipOneBase64Char rewrites one character of s to a different base64
// character, keeping the string decodable but changing the signed bytes.
func flipOneBase64Char(t *testing.T, s string) string {
	t.Helper()
	b := []byte(s)
	for i := range b {
		if (b[i] >= 'a' && b[i] < 'z') || (b[i] >= 'A' && b[i] < 'Z') {
			b[i]++
			return string(b)
		}
	}
	t.Fatalf("no flippable base64 character in %q", s)
	return ""
}

// TestMachineFileVerify_SharedVector runs the shared machine-file vector
// through parse -> signature -> decode. Its payload is minimal (no
// license_id/policy_id), so the full pipeline ends at the payload-shape check;
// reaching it proves the signature verified under the vector key.
func TestMachineFileVerify_SharedVector(t *testing.T) {
	v := loadSharedVectors(t)
	pub := v.publicKey(t)

	file, err := ParseMachineFile(v.MachineFile.Certificate)
	if err != nil {
		t.Fatalf("ParseMachineFile() error = %v", err)
	}
	if file.Alg != AlgBase64MLDSA87 {
		t.Fatalf("Alg = %q", file.Alg)
	}
	if _, err = file.Verify(pub, "", ""); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("Verify() error = %v, want ErrInvalidPayload (signature passed; the vector payload carries no license_id/policy_id)", err)
	}
	plaintext, err := file.decodePlaintext("base64", "", "")
	if err != nil {
		t.Fatalf("decodePlaintext() error = %v", err)
	}
	if string(plaintext) != v.MachineFile.PayloadJSON {
		t.Fatalf("decoded payload = %s, want %s", plaintext, v.MachineFile.PayloadJSON)
	}

	other := mustParseSPKI(t, v.OtherPublicKeySPKIB64)
	if _, err = file.Verify(other, "", ""); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Verify(other key) error = %v, want ErrInvalidSignature", err)
	}

	keys, err := NewSigningKeySetFromPublicKeys(v.OtherPublicKeySPKIB64, v.Key.PublicKeySPKIB64)
	if err != nil {
		t.Fatalf("key set: %v", err)
	}
	if _, err := file.VerifyWithKeySet(keys, "", ""); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("VerifyWithKeySet() error = %v, want ErrInvalidPayload", err)
	}
}

// TestMachineFileVerify_SharedVectorNegativeCases mutates the real vector.
func TestMachineFileVerify_SharedVectorNegativeCases(t *testing.T) {
	v := loadSharedVectors(t)
	pub := v.publicKey(t)
	fresh := func(t *testing.T) *MachineFile {
		t.Helper()
		f, err := ParseMachineFile(v.MachineFile.Certificate)
		if err != nil {
			t.Fatalf("ParseMachineFile() error = %v", err)
		}
		return f
	}
	raw, err := base64.StdEncoding.DecodeString(fresh(t).Sig)
	if err != nil || len(raw) != mldsa.MLDSA87SignatureSize {
		t.Fatalf("vector signature: %d bytes, err %v", len(raw), err)
	}

	for _, n := range []int{0, 96, 4626, 4628} {
		t.Run(fmt.Sprintf("signature of %d bytes", n), func(t *testing.T) {
			f := fresh(t)
			resized := make([]byte, n)
			copy(resized, raw)
			f.Sig = base64.StdEncoding.EncodeToString(resized)
			if _, err := f.Verify(pub, "", ""); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("error = %v, want ErrInvalidSignature", err)
			}
		})
	}
	t.Run("tampered enc", func(t *testing.T) {
		f := fresh(t)
		f.Enc = flipOneBase64Char(t, f.Enc)
		if _, err := f.Verify(pub, "", ""); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("error = %v, want ErrInvalidSignature", err)
		}
	})
	t.Run("key of another parameter set", func(t *testing.T) {
		k44, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fresh(t).Verify(k44.PublicKey(), "", ""); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("error = %v, want ErrInvalidSignature", err)
		}
	})
	t.Run("re-signed with the licence-file context", func(t *testing.T) {
		f := fresh(t)
		f.Sig = base64.StdEncoding.EncodeToString(signMLDSA(v.privateKey(t), ctxLicenseFile, []byte(f.Enc)))
		if _, err := f.Verify(pub, "", ""); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("error = %v, want ErrInvalidSignature", err)
		}
	})
	t.Run("nil key", func(t *testing.T) {
		if _, err := fresh(t).Verify(nil, "", ""); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("error = %v, want ErrInvalidSignature", err)
		}
	})
}

// TestMachineFileVerify_RejectsEveryOtherAlg: the alg is matched exactly, before
// any crypto, from every entry point. The key handed in cannot have signed the
// file, so an ErrInvalidSignature would mean the gate ran after the crypto.
func TestMachineFileVerify_RejectsEveryOtherAlg(t *testing.T) {
	_, priv := testMLDSAKeypair(t)
	unrelated, _ := testMLDSAKeypair(t)
	keys := NewSigningKeySet([]SigningKey{newRotatedKey(t, "").resource})

	for _, alg := range []string{
		"base64+ed25519+v2", "aes-256-gcm+ed25519+v2",
		"base64+rsa-sha256+v2", "base64+rsa-pss-sha256+v2", "aes-256-gcm+rsa-pss-sha256+v2",
		"base64+ecdsa-p256+v2", "aes-256-gcm+ecdsa-p256+v2",
		"base64+ed25519", "base64+ecdsa-p256",
		"base64+ml-dsa-87+v2", "base64+ml-dsa-87+v3",
		"base64+ml-dsa-87junk", "base64+ml-dsa-87+extra",
		"xbase64+ml-dsa-87", "BASE64+ML-DSA-87",
		"base64+ecdsa-p384-sha384", "aes-256-gcm+ecdsa-p384-sha384",
		"base64", "ml-dsa-87", "+ml-dsa-87", "base64+", "",
	} {
		t.Run(alg, func(t *testing.T) {
			file, err := ParseMachineFile(buildMachinePEM(t, representativeMachinePayloadJSON(), priv, machineTestOptions{}))
			if err != nil {
				t.Fatalf("ParseMachineFile() error = %v", err)
			}
			file.Alg = alg
			file.Now = atIssue()

			if _, err := file.Verify(unrelated, "", ""); !errors.Is(err, ErrUnsupportedAlgorithm) || errors.Is(err, ErrInvalidSignature) {
				t.Errorf("Verify() error = %v, want ErrUnsupportedAlgorithm only", err)
			}
			if _, err := file.VerifyWithKeySet(keys, "", ""); !errors.Is(err, ErrUnsupportedAlgorithm) || errors.Is(err, ErrInvalidSignature) || errors.Is(err, ErrUnknownSigningKey) {
				t.Errorf("VerifyWithKeySet() error = %v, want ErrUnsupportedAlgorithm only", err)
			}
		})
	}
}

func TestMachineFileVerify_ExpiryEnforced(t *testing.T) {
	const exp = int64(1_800_000_000)
	pub, priv := testMLDSAKeypair(t)
	payload := machSpec{iat: exp - 3600, exp: exp}.json()
	build := func(t *testing.T, now int64) *MachineFile {
		t.Helper()
		f, err := ParseMachineFile(buildMachinePEM(t, payload, priv, machineTestOptions{}))
		if err != nil {
			t.Fatalf("ParseMachineFile() error = %v", err)
		}
		f.Now = at(now)
		return f
	}

	if _, err := build(t, exp+clockSkewToleranceSeconds).Verify(pub, "", testFP); err != nil {
		t.Errorf("Verify() at exp+%d error = %v, want success (skew tolerance)", clockSkewToleranceSeconds, err)
	}
	_, err := build(t, exp+clockSkewToleranceSeconds+1).Verify(pub, "", testFP)
	var expired *ExpiredError
	if !errors.As(err, &expired) || expired.Machine == nil || expired.ExpiresAt != exp {
		t.Fatalf("Verify() past exp error = %v, want *ExpiredError carrying the machine", err)
	}
	if errors.Is(err, ErrInvalidSignature) {
		t.Error("expiry surfaced as ErrInvalidSignature")
	}
}

// TestMachineFileVerify_EncryptedBindsToFingerprint covers the decrypt path:
// the right license key + fingerprint open the file, and either one wrong does
// not. The fingerprint requirement is what binds a machine file to one machine.
func TestMachineFileVerify_EncryptedBindsToFingerprint(t *testing.T) {
	pub, priv := testMLDSAKeypair(t)
	const licenseKey = testLicenseKS
	pem := buildMachinePEM(t, machSpec{}.json(), priv, machineTestOptions{encrypt: true, licenseKey: licenseKey, fingerprint: testFP})
	fresh := func(t *testing.T) *MachineFile {
		t.Helper()
		f, err := ParseMachineFile(pem)
		if err != nil {
			t.Fatalf("ParseMachineFile() error = %v", err)
		}
		f.Now = func() int64 { return verifyNow }
		return f
	}

	// An encrypted enc is two separately-base64'd halves joined by ".".
	if f := fresh(t); f.Alg != AlgAES256GCMMLDSA87 || !strings.Contains(f.Enc, ".") {
		t.Fatalf("Alg=%q Enc=%q is not the encrypted <nonce>.<cipher> form", f.Alg, f.Enc)
	}
	if _, err := fresh(t).Verify(pub, licenseKey, testFP); err != nil {
		t.Fatalf("Verify() with correct credentials error = %v", err)
	}
	if _, err := fresh(t).Verify(pub, licenseKey, "wrong-fingerprint"); !errors.Is(err, ErrDecryptionFailed) {
		t.Errorf("Verify() with the wrong fingerprint error = %v, want ErrDecryptionFailed", err)
	}
	if _, err := fresh(t).Verify(pub, "WRONG-LICENSE-KEY", testFP); !errors.Is(err, ErrDecryptionFailed) {
		t.Errorf("Verify() with the wrong license key error = %v, want ErrDecryptionFailed", err)
	}
	if _, err := fresh(t).Verify(pub, "", testFP); !errors.Is(err, ErrLicenseKeyRequired) {
		t.Errorf("Verify() with no license key error = %v, want ErrLicenseKeyRequired", err)
	}
	if _, err := fresh(t).Verify(pub, licenseKey, ""); !errors.Is(err, ErrFingerprintRequired) {
		t.Errorf("Verify() with no fingerprint error = %v, want ErrFingerprintRequired", err)
	}
}

// TestMachineFileVerify_TamperedEncFailsSignatureFirst pins the fail-closed
// ordering: the signature covers enc's STRING bytes and is checked before enc
// is decoded, split, decrypted or parsed.
func TestMachineFileVerify_TamperedEncFailsSignatureFirst(t *testing.T) {
	pub, priv := testMLDSAKeypair(t)
	for name, opts := range map[string]machineTestOptions{
		"plain":     {},
		"encrypted": {encrypt: true, licenseKey: testLicenseKS, fingerprint: testFP},
	} {
		t.Run(name, func(t *testing.T) {
			pem := buildMachinePEM(t, machSpec{}.json(), priv, opts)
			for label, mutate := range map[string]func(string) string{
				"byte-flipped enc": func(e string) string { return flipOneBase64Char(t, e) },
				"non-base64 enc":   func(e string) string { return e + "!!!not-base64!!!" },
			} {
				file, err := ParseMachineFile(pem)
				if err != nil {
					t.Fatalf("ParseMachineFile() error = %v", err)
				}
				file.Enc = mutate(file.Enc)
				if _, err := file.Verify(pub, opts.licenseKey, opts.fingerprint); !errors.Is(err, ErrInvalidSignature) {
					t.Errorf("%s: Verify() error = %v, want ErrInvalidSignature (nothing may be decoded before verification)", label, err)
				}
			}
		})
	}
}

func TestParseMachineFileAlg(t *testing.T) {
	tests := []struct {
		alg        string
		wantPrefix string
		wantErr    bool
	}{
		{alg: "base64+ml-dsa-87", wantPrefix: "base64"},
		{alg: "aes-256-gcm+ml-dsa-87", wantPrefix: "aes-256-gcm"},

		{alg: "base64+ed25519+v2", wantErr: true},
		{alg: "aes-256-gcm+rsa-pss-sha256+v2", wantErr: true},
		{alg: "base64+ecdsa-p256+v2", wantErr: true},
		{alg: "base64+ml-dsa-87+v2", wantErr: true},
		{alg: "base64+ml-dsa-87+v2+extra", wantErr: true},
		{alg: "base64+ml-dsa-87 ", wantErr: true},
		{alg: "base64", wantErr: true},
		{alg: "", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.alg, func(t *testing.T) {
			prefix, err := parseMachineFileAlg(tc.alg)
			if tc.wantErr {
				if !errors.Is(err, ErrUnsupportedAlgorithm) {
					t.Fatalf("parseMachineFileAlg(%q) = (%q, %v), want ErrUnsupportedAlgorithm", tc.alg, prefix, err)
				}
				return
			}
			if err != nil || prefix != tc.wantPrefix {
				t.Fatalf("parseMachineFileAlg(%q) = (%q, %v), want %q", tc.alg, prefix, err, tc.wantPrefix)
			}
		})
	}
}

// TestSplitEncryptedEnc is the unit-level table for the enc splitter.
func TestSplitEncryptedEnc(t *testing.T) {
	nonce := base64.StdEncoding.EncodeToString(make([]byte, 12))
	cipher := base64.StdEncoding.EncodeToString(make([]byte, 40))
	short := base64.StdEncoding.EncodeToString(make([]byte, 15))

	if n, c, err := splitEncryptedEnc(nonce + "." + cipher); err != nil {
		t.Errorf("splitEncryptedEnc() error = %v", err)
	} else if len(n) != 12 || len(c) != 40 {
		t.Errorf("split lengths = (%d, %d), want (12, 40)", len(n), len(c))
	}

	for name, enc := range map[string]string{
		"no separator":     nonce + cipher,
		"two separators":   nonce + "." + cipher + "." + cipher,
		"bad nonce b64":    "!!!." + cipher,
		"bad cipher b64":   nonce + ".!!!",
		"ciphertext short": nonce + "." + short,
	} {
		if _, _, err := splitEncryptedEnc(enc); err == nil {
			t.Errorf("splitEncryptedEnc(%s) succeeded, want an error", name)
		}
	}
}
