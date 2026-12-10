package tamga

// context_binding_test.go pins the domain separation between the signed
// formats. The caller's choice of verifier decides the expected kind: the
// parser for that kind requires its own BEGIN label, and the verifier uses
// that kind's FIPS 204 context string. Nothing in the file (label, alg,
// payload) ever selects the context, so a genuine file of one kind never
// passes as the other.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	licenceLabels = licenseFilePEMHeader + "|" + licenseFilePEMFooter
	machineLabels = machineFilePEMHeader + "|" + machineFilePEMFooter
)

// relabel swaps a certificate's BEGIN/END lines for another kind's, keeping
// the signed body byte for byte.
func relabel(pem, from, to string) string {
	f, tt := strings.Split(from, "|"), strings.Split(to, "|")
	return strings.Replace(strings.Replace(pem, f[0], tt[0], 1), f[1], tt[1], 1)
}

func TestContextBinding_WrongContextVectorsAreRejected(t *testing.T) {
	v := loadSharedVectors(t)
	pub := v.publicKey(t)
	keys, err := NewSigningKeySetFromPublicKeys(v.Key.PublicKeySPKIB64)
	if err != nil {
		t.Fatal(err)
	}
	wc := v.WrongContext
	if wc.MachineFileSignedAsLicenceFile == "" || wc.LicenceFileSignedAsMachineFile == "" || wc.MachineFileSignedWithEmptyContext == "" {
		t.Fatal("the vector file has no complete wrong_context set")
	}

	machineCases := map[string]string{
		"machine file signed with the licence-file context": wc.MachineFileSignedAsLicenceFile,
		"machine file signed with an empty context":         wc.MachineFileSignedWithEmptyContext,
	}
	for name, pem := range machineCases {
		t.Run(name, func(t *testing.T) {
			file, err := ParseMachineFile(pem)
			if err != nil {
				t.Fatalf("ParseMachineFile() error = %v", err)
			}
			file.Now = at(vectorIssuedAt + 3600)
			if _, err := file.Verify(pub, "", ""); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("Verify() error = %v, want ErrInvalidSignature", err)
			}
			if _, err := file.VerifyWithKeySet(keys, "", ""); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("VerifyWithKeySet() error = %v, want ErrInvalidSignature", err)
			}
		})
	}

	t.Run("licence file signed with the machine-file context", func(t *testing.T) {
		file, err := ParseLicenseFile(wc.LicenceFileSignedAsMachineFile)
		if err != nil {
			t.Fatalf("ParseLicenseFile() error = %v", err)
		}
		file.Now = at(vectorIssuedAt + 3600)
		if _, err := file.Verify(pub, ""); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("Verify() error = %v, want ErrInvalidSignature", err)
		}
		if _, err := file.VerifyWithKeySet(keys, ""); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("VerifyWithKeySet() error = %v, want ErrInvalidSignature", err)
		}
	})
}

// TestContextBinding_GenuineFileOfTheOtherKindIsRejected is the cross-kind
// test: a genuine machine file handed to the licence-file verifier, and a
// genuine licence file handed to the machine-file verifier, are refused —
// as delivered (wrong BEGIN label) and relabelled (right label, wrong context).
func TestContextBinding_GenuineFileOfTheOtherKindIsRejected(t *testing.T) {
	v := loadSharedVectors(t)
	pub := v.publicKey(t)
	keys, err := NewSigningKeySetFromPublicKeys(v.Key.PublicKeySPKIB64)
	if err != nil {
		t.Fatal(err)
	}
	fx := loadServerMachineFixtures(t)["ml_dsa_87_plain_valid"]
	serverPEM, err := os.ReadFile(serverMachineFixtureDir + "/" + fx.File)
	if err != nil {
		t.Fatal(err)
	}
	serverKeys, err := NewSigningKeySetFromPublicKeys(fx.PublicKeyB64)
	if err != nil {
		t.Fatal(err)
	}

	// Sanity: each genuine file verifies under its own verifier.
	lic, err := ParseLicenseFile(v.LicenceFile.Plain.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	lic.Now = at(vectorIssuedAt + 3600)
	if _, verifyErr := lic.Verify(pub, ""); verifyErr != nil {
		t.Fatalf("the genuine licence file does not verify as a licence file: %v", verifyErr)
	}
	mach, err := ParseMachineFile(string(serverPEM))
	if err != nil {
		t.Fatal(err)
	}
	mach.Now = atIssue()
	if _, err := mach.VerifyWithKeySet(serverKeys, "", fx.Fingerprint); err != nil {
		t.Fatalf("the genuine machine file does not verify as a machine file: %v", err)
	}

	machineFiles := map[string]struct {
		keys *SigningKeySet
		pem  string
	}{
		"shared-vector machine file": {keys: keys, pem: v.MachineFile.Certificate},
		"server machine file":        {keys: serverKeys, pem: string(serverPEM)},
	}
	for name, mf := range machineFiles {
		t.Run(name+" to the licence-file parser", func(t *testing.T) {
			if _, err := ParseLicenseFile(mf.pem); !errors.Is(err, ErrCertificateLabel) {
				t.Fatalf("ParseLicenseFile() error = %v, want ErrCertificateLabel", err)
			}
		})
		t.Run(name+" relabelled as a licence file", func(t *testing.T) {
			file, err := ParseLicenseFile(relabel(mf.pem, machineLabels, licenceLabels))
			if err != nil {
				t.Fatalf("ParseLicenseFile() error = %v", err)
			}
			file.Now = atIssue()
			if _, err := file.VerifyWithKeySet(mf.keys, ""); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("VerifyWithKeySet() error = %v, want ErrInvalidSignature", err)
			}
			if mf.keys == keys {
				if _, err := file.Verify(pub, ""); !errors.Is(err, ErrInvalidSignature) {
					t.Fatalf("Verify() error = %v, want ErrInvalidSignature", err)
				}
			}
		})
	}

	for name, pem := range map[string]string{
		"plain licence file":     v.LicenceFile.Plain.Certificate,
		"encrypted licence file": v.LicenceFile.Encrypted.Certificate,
	} {
		t.Run(name+" to the machine-file parser", func(t *testing.T) {
			if _, err := ParseMachineFile(pem); !errors.Is(err, ErrCertificateLabel) {
				t.Fatalf("ParseMachineFile() error = %v, want ErrCertificateLabel", err)
			}
		})
		t.Run(name+" relabelled as a machine file", func(t *testing.T) {
			file, err := ParseMachineFile(relabel(pem, licenceLabels, machineLabels))
			if err != nil {
				t.Fatalf("ParseMachineFile() error = %v", err)
			}
			file.Now = at(vectorIssuedAt + 3600)
			if _, err := file.Verify(pub, v.LicenceFile.Encrypted.LicenseKey, "any"); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("Verify() error = %v, want ErrInvalidSignature", err)
			}
			if _, err := file.VerifyWithKeySet(keys, v.LicenceFile.Encrypted.LicenseKey, "any"); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("VerifyWithKeySet() error = %v, want ErrInvalidSignature", err)
			}
		})
	}

	t.Run("pair verifier with the two files swapped", func(t *testing.T) {
		_, err := VerifyLicenseAndMachine(v.MachineFile.Certificate, v.LicenceFile.Plain.Certificate, "", "fp", keys,
			WithClock(func() int64 { return vectorIssuedAt + 3600 }))
		if !errors.Is(err, ErrCertificateLabel) || !strings.Contains(err.Error(), licenseFilePEMHeader) {
			t.Fatalf("error = %v, want ErrCertificateLabel for the missing licence-file header", err)
		}
	})
}

// TestContextBinding_ProofIsNotAFileSignature: a signature over a proof's
// payload segment made with a file context does not verify as a proof, and a
// proof signature over a licence file's enc does not verify as a licence file.
func TestContextBinding_ProofIsNotAFileSignature(t *testing.T) {
	v := loadSharedVectors(t)
	priv := v.privateKey(t)
	pub := v.publicKey(t)

	lic, err := ParseLicenseFile(v.LicenceFile.Plain.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	lic.Sig = encodeStd(signMLDSA(priv, ctxProof, []byte(lic.Enc)))
	if _, err := lic.Verify(pub, ""); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("licence file with a proof-context signature: error = %v, want ErrInvalidSignature", err)
	}
	lic.Sig = encodeStd(signMLDSA(priv, ctxResponse, []byte(lic.Enc)))
	if _, err := lic.Verify(pub, ""); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("licence file with a response-context signature: error = %v, want ErrInvalidSignature", err)
	}
}

func encodeStd(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// wrongContextExtras reads the parts of ml_dsa_vectors.json's wrong_context set
// that are not certificates.
type wrongContextExtras struct {
	OfflineProofs       map[string]string `json:"offline_proofs"`
	ValidationResponses []signatureVector `json:"validation_responses"`
}

func loadWrongContextExtras(t *testing.T) wrongContextExtras {
	t.Helper()
	raw, err := os.ReadFile(mlDSAVectorDir + "/ml_dsa_vectors.json")
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	var v struct {
		WrongContext wrongContextExtras `json:"wrong_context"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if len(v.WrongContext.OfflineProofs) == 0 || len(v.WrongContext.ValidationResponses) == 0 {
		t.Fatal("the vector file has no wrong_context offline_proofs / validation_responses")
	}
	return v.WrongContext
}

func TestContextBinding_WrongContextOfflineProofsAreRejected(t *testing.T) {
	f := loadProofVectors(t)
	keys, err := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	clock := WithClock(func() int64 { return proofVectorCreated + 3600 })
	// Sanity: the valid proof passes under these exact inputs, so a rejection
	// below can only come from the context.
	if _, err := VerifyOfflineProofV3(f.Cases[0].Proof, keys, f.expectation(), 24*time.Hour, clock); err != nil {
		t.Fatalf("the valid vector proof is rejected: %v", err)
	}
	for name, proof := range loadWrongContextExtras(t).OfflineProofs {
		t.Run(name, func(t *testing.T) {
			payload, err := VerifyOfflineProofV3(proof, keys, f.expectation(), 24*time.Hour, clock)
			requireIs(t, err, ErrInvalidSignature)
			if payload != nil {
				t.Fatal("a rejected proof returned a payload")
			}
		})
	}
}

func TestContextBinding_WrongContextValidationResponsesAreRejected(t *testing.T) {
	f := loadSignatureVectors(t)
	keys, err := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range loadWrongContextExtras(t).ValidationResponses {
		t.Run(v.Name, func(t *testing.T) {
			if v.Outcome.Verification == "OK" || v.Outcome.FailedStep == nil || *v.Outcome.FailedStep != stepSignature {
				t.Fatalf("vector %s does not expect a signature-step failure: %+v", v.Name, v.Outcome)
			}
			body, err := verifyVector(t, keys, v, v.Response.Envelope)
			wantStep(t, err, stepSignature)
			if body != nil {
				t.Fatal("a rejected reply returned a body")
			}
			if _, _, _, err := runVector(t, f, v); !errors.Is(err, ErrResponseSignatureInvalid) {
				t.Fatalf("end to end: error = %v, want ErrResponseSignatureInvalid", err)
			}
		})
	}
}

func TestParseLicenseFile_MissingFooterIsALabelError(t *testing.T) {
	pem := loadSharedVectors(t).LicenceFile.Plain.Certificate
	cut := strings.TrimSpace(pem)
	cut = cut[:strings.LastIndex(cut, "-----END")]
	if _, err := ParseLicenseFile(cut); !errors.Is(err, ErrCertificateLabel) {
		t.Fatalf("ParseLicenseFile() error = %v, want ErrCertificateLabel", err)
	}
}
