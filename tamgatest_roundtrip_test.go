package tamga_test

// Round trips of every tamgatest builder through the SDK's public verifiers,
// plus the negatives that prove the verifiers still refuse what they must.
// It is an external test package so it can import tamgatest, which imports
// tamga. CI runs the root package, so these are the tests that gate tamgatest.

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	tamga "github.com/tamga-sh/tamga-go"
	"github.com/tamga-sh/tamga-go/tamgatest"
)

func mustKey(t *testing.T) *tamgatest.Key {
	t.Helper()
	k, err := tamgatest.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	return k
}

func mustKeySet(t *testing.T, current *tamgatest.Key, retired ...*tamgatest.Key) *tamga.SigningKeySet {
	t.Helper()
	set, err := tamgatest.KeySet(current, retired...)
	if err != nil {
		t.Fatalf("KeySet() error = %v", err)
	}
	return set
}

// must unwraps a builder result and aborts the test (by panic, which the
// test binary reports as a failure) on error.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestTestSigner_PlainLicenseFileVerifies(t *testing.T) {
	key := mustKey(t)
	expiry := time.Now().Add(24 * time.Hour)
	max := int32(3)
	pem := must(key.LicenseFile(tamgatest.LicenseSpec{
		Entitlements: []string{"zeta", "alpha"},
		Expiry:       &expiry,
		MaxMachines:  &max,
		Metadata:     map[string]any{"tier": "pro"},
		Attributes:   map[string]any{"name": "Override"},
	}))

	file := must(tamga.ParseLicenseFile(pem))
	if file.Alg != tamga.AlgBase64MLDSA87 {
		t.Fatalf("alg = %q", file.Alg)
	}
	payload, err := file.Verify(key.PublicKey(), tamgatest.DefaultLicenseKey)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	attrs := payload.Data.Attributes
	if payload.Data.ID != tamgatest.DefaultLicenseID || attrs.ProductID != tamgatest.DefaultProductID ||
		attrs.PolicyID != tamgatest.DefaultPolicyID || attrs.Key == nil || *attrs.Key != tamgatest.DefaultLicenseKey {
		t.Fatalf("payload = %+v", payload.Data)
	}
	if got := strings.Join(attrs.Entitlements, ","); got != "alpha,zeta" {
		t.Fatalf("entitlements = %q, want sorted alpha,zeta", got)
	}
	if attrs.Name == nil || *attrs.Name != "Override" || attrs.MaxMachines == nil || *attrs.MaxMachines != 3 {
		t.Fatalf("overrides not applied: %+v", attrs)
	}
	if payload.Claims.KeyID != key.KeyID() {
		t.Fatalf("kid claim = %q, want %q", payload.Claims.KeyID, key.KeyID())
	}
}

func TestTestSigner_EncryptedLicenseFileVerifies(t *testing.T) {
	key := mustKey(t)
	const licenseKey = "ENCRYPTED-LICENSE-KEY"
	pem := must(key.EncryptedLicenseFile(tamgatest.LicenseSpec{Key: licenseKey}))
	file := must(tamga.ParseLicenseFile(pem))
	if file.Alg != tamga.AlgAES256GCMMLDSA87 {
		t.Fatalf("alg = %q", file.Alg)
	}
	payload, err := file.VerifyWithOptions(key.PublicKey(), licenseKey, tamga.WithRequireEncrypted())
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if k := payload.Data.Attributes.Key; k == nil || *k != licenseKey {
		t.Fatalf("key = %v", k)
	}
	if _, err := file.Verify(key.PublicKey(), "ANOTHER-KEY"); !errors.Is(err, tamga.ErrDecryptionFailed) {
		t.Fatalf("wrong licence key: error = %v, want ErrDecryptionFailed", err)
	}
	if _, err := file.Verify(key.PublicKey(), ""); !errors.Is(err, tamga.ErrLicenseKeyRequired) {
		t.Fatalf("no licence key: error = %v, want ErrLicenseKeyRequired", err)
	}
}

func TestTestSigner_MachineFilesVerify(t *testing.T) {
	key := mustKey(t)
	const fingerprint = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	spec := tamgatest.MachineSpec{Fingerprint: fingerprint, Hostname: "build-agent"}

	plain := must(tamga.ParseMachineFile(must(key.MachineFile(spec))))
	got, err := plain.Verify(key.PublicKey(), "", fingerprint)
	if err != nil {
		t.Fatalf("plain Verify() error = %v", err)
	}
	if got.Data.ID != tamgatest.DefaultMachineID || got.Data.Attributes.LicenseID != tamgatest.DefaultLicenseID ||
		got.Data.Attributes.Fingerprint != fingerprint {
		t.Fatalf("payload = %+v", got.Data)
	}
	if _, err := plain.Verify(key.PublicKey(), "", strings.Repeat("a", 64)); !errors.Is(err, tamga.ErrFingerprintMismatch) {
		t.Fatalf("another fingerprint: error = %v, want ErrFingerprintMismatch", err)
	}

	pem := must(key.EncryptedMachineFile(spec, tamgatest.DefaultLicenseKey))
	enc := must(tamga.ParseMachineFile(pem))
	if enc.Alg != tamga.AlgAES256GCMMLDSA87 {
		t.Fatalf("alg = %q", enc.Alg)
	}
	if _, err := enc.Verify(key.PublicKey(), tamgatest.DefaultLicenseKey, fingerprint); err != nil {
		t.Fatalf("encrypted Verify() error = %v", err)
	}
	if _, err := enc.Verify(key.PublicKey(), "ANOTHER-KEY", fingerprint); !errors.Is(err, tamga.ErrDecryptionFailed) {
		t.Fatalf("wrong licence key: error = %v, want ErrDecryptionFailed", err)
	}
}

func TestTestSigner_LicenseAndMachinePairVerifiesAcrossRotation(t *testing.T) {
	retired, current := mustKey(t), mustKey(t)
	keys := mustKeySet(t, current, retired)

	// The licence file was checked out before the rotation, the machine file after.
	licPEM := must(retired.EncryptedLicenseFile(tamgatest.LicenseSpec{}))
	machPEM := must(current.EncryptedMachineFile(tamgatest.MachineSpec{}, tamgatest.DefaultLicenseKey))

	pair, err := tamga.VerifyLicenseAndMachine(licPEM, machPEM, tamgatest.DefaultLicenseKey, tamgatest.DefaultFingerprint, keys)
	if err != nil {
		t.Fatalf("VerifyLicenseAndMachine() error = %v", err)
	}
	if !pair.License.Key.IsRetired() || pair.Machine.Key.IsRetired() {
		t.Fatalf("licence key retired=%v, machine key retired=%v; want true/false",
			pair.License.Key.IsRetired(), pair.Machine.Key.IsRetired())
	}

	// A machine file of another licence does not pair.
	other := must(current.MachineFile(tamgatest.MachineSpec{LicenseID: "another-license"}))
	if _, err := tamga.VerifyLicenseAndMachine(licPEM, other, tamgatest.DefaultLicenseKey, tamgatest.DefaultFingerprint, keys); !errors.Is(err, tamga.ErrLicenseMismatch) {
		t.Fatalf("another licence: error = %v, want ErrLicenseMismatch", err)
	}
}

func TestTestSigner_OfflineProofVerifies(t *testing.T) {
	retired, current := mustKey(t), mustKey(t)
	keys := mustKeySet(t, current, retired)
	spec := tamgatest.ProofSpec{Dataset: map[string]any{"nonce": "verifier-nonce-123"}}

	for name, key := range map[string]*tamgatest.Key{"current": current, "retired": retired} {
		t.Run(name, func(t *testing.T) {
			proof := must(key.OfflineProof(spec))
			payload, err := tamga.VerifyOfflineProofV3(proof, keys, spec.Expectation(), time.Hour)
			if err != nil {
				t.Fatalf("VerifyOfflineProofV3() error = %v", err)
			}
			if payload.V != 3 || payload.KeyID != key.KeyID() || payload.Machine.Fingerprint != tamgatest.DefaultFingerprint ||
				payload.Dataset["nonce"] != "verifier-nonce-123" {
				t.Fatalf("payload = %+v", payload)
			}
		})
	}

	proof := must(current.OfflineProof(spec))
	badFingerprint := spec.Expectation()
	badFingerprint.Fingerprint = strings.Repeat("a", 64)
	if _, err := tamga.VerifyOfflineProofV3(proof, keys, badFingerprint, time.Hour); !errors.Is(err, tamga.ErrFingerprintMismatch) {
		t.Fatalf("another fingerprint: error = %v, want ErrFingerprintMismatch", err)
	}
	stale := must(current.OfflineProof(tamgatest.ProofSpec{IssuedAt: time.Now().Add(-48 * time.Hour)}))
	if _, err := tamga.VerifyOfflineProofV3(stale, keys, tamgatest.ProofSpec{}.Expectation(), time.Hour); !errors.Is(err, tamga.ErrProofTooOld) {
		t.Fatalf("old proof: error = %v, want ErrProofTooOld", err)
	}
	suspended := must(current.OfflineProof(tamgatest.ProofSpec{Suspended: true}))
	if _, err := tamga.VerifyOfflineProofV3(suspended, keys, tamgatest.ProofSpec{}.Expectation(), time.Hour); !errors.Is(err, tamga.ErrLicenseSuspended) {
		t.Fatalf("suspended licence: error = %v, want ErrLicenseSuspended", err)
	}
	wrongVersion := must(current.OfflineProof(tamgatest.ProofSpec{Version: 2}))
	if _, err := tamga.VerifyOfflineProofV3(wrongVersion, keys, tamgatest.ProofSpec{}.Expectation(), time.Hour); !errors.Is(err, tamga.ErrInvalidPayload) {
		t.Fatalf("version 2: error = %v, want ErrInvalidPayload", err)
	}
}

// validationServer answers every request with a reply signed by key, the way
// the real server does when the client asks for a signature.
func validationServer(t *testing.T, key *tamgatest.Key, tamper func(envelope string) string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent, _ := io.ReadAll(r.Body)
		body, err := tamgatest.ValidationReplyBody(tamgatest.ValidationReplySpec{Flat: r.Method == http.MethodGet})
		if err != nil {
			t.Errorf("ValidationReplyBody() error = %v", err)
		}
		envelope, err := key.SignedValidationResponseFor(r, sent, http.StatusOK, body)
		if err != nil {
			t.Errorf("SignedValidationResponseFor() error = %v", err)
		}
		if tamper != nil {
			envelope = tamper(envelope)
		}
		w.Header().Set("Content-Type", "application/vnd.api+json")
		_, _ = io.Copy(w, strings.NewReader(envelope))
	}))
	t.Cleanup(server.Close)
	return server
}

func signedClient(t *testing.T, server *httptest.Server, keys *tamga.SigningKeySet) *tamga.Client {
	t.Helper()
	return must(tamga.New(tamgatest.DefaultAccountID,
		tamga.WithLicenseKey(tamgatest.DefaultLicenseKey), tamga.WithBaseURL(server.URL), tamga.WithMaxRetries(0),
		tamga.WithResponseSigning(keys, true)))
}

func TestTestSigner_SignedValidationResponseVerifiesThroughTheClient(t *testing.T) {
	key := mustKey(t)
	keys := mustKeySet(t, key)
	client := signedClient(t, validationServer(t, key, nil), keys)

	// ValidateByKey sends a body, so the body-bound signature form is covered;
	// QuickValidate sends none, which covers the other.
	lic, meta, err := client.ValidateByKey(context.Background(), tamgatest.DefaultLicenseKey)
	if err != nil {
		t.Fatalf("ValidateByKey() error = %v", err)
	}
	if !meta.IsValid() || lic.ID != tamgatest.DefaultLicenseID {
		t.Fatalf("meta = %+v, license = %+v", meta, lic)
	}
	quick, err := client.QuickValidate(context.Background(), tamgatest.DefaultLicenseID)
	if err != nil {
		t.Fatalf("QuickValidate() error = %v", err)
	}
	if !quick.IsValid() {
		t.Fatalf("quick meta = %+v", quick)
	}
}

func TestTestSigner_SignedValidationResponseNegatives(t *testing.T) {
	signer, other := mustKey(t), mustKey(t)

	t.Run("another key", func(t *testing.T) {
		client := signedClient(t, validationServer(t, signer, nil), mustKeySet(t, other))
		_, _, err := client.ValidateByKey(context.Background(), tamgatest.DefaultLicenseKey)
		if !errors.Is(err, tamga.ErrResponseSignatureInvalid) {
			t.Fatalf("error = %v, want ErrResponseSignatureInvalid", err)
		}
	})
	t.Run("retired key never vouches for a verdict", func(t *testing.T) {
		client := signedClient(t, validationServer(t, signer, nil), mustKeySet(t, other, signer))
		_, _, err := client.ValidateByKey(context.Background(), tamgatest.DefaultLicenseKey)
		if !errors.Is(err, tamga.ErrResponseSignatureInvalid) {
			t.Fatalf("error = %v, want ErrResponseSignatureInvalid", err)
		}
	})
	t.Run("tampered body", func(t *testing.T) {
		tamper := func(envelope string) string {
			// Swap one base64 character of the body, which keeps it decodable.
			i := strings.Index(envelope, `"body":"`) + len(`"body":"`) + 12
			repl := "A"
			if envelope[i] == 'A' {
				repl = "B"
			}
			return envelope[:i] + repl + envelope[i+1:]
		}
		client := signedClient(t, validationServer(t, signer, tamper), mustKeySet(t, signer))
		_, _, err := client.ValidateByKey(context.Background(), tamgatest.DefaultLicenseKey)
		if !errors.Is(err, tamga.ErrResponseSignatureInvalid) {
			t.Fatalf("error = %v, want ErrResponseSignatureInvalid", err)
		}
	})
}

func TestTestSigner_FileNegatives(t *testing.T) {
	signer, other := mustKey(t), mustKey(t)
	pem := must(signer.LicenseFile(tamgatest.LicenseSpec{}))
	file := must(tamga.ParseLicenseFile(pem))

	t.Run("another key", func(t *testing.T) {
		if _, err := file.Verify(other.PublicKey(), ""); !errors.Is(err, tamga.ErrInvalidSignature) {
			t.Fatalf("error = %v, want ErrInvalidSignature", err)
		}
	})
	t.Run("tampered byte", func(t *testing.T) {
		tampered := *file
		tampered.Enc = "A" + file.Enc[1:]
		if file.Enc[0] == 'A' {
			tampered.Enc = "B" + file.Enc[1:]
		}
		if _, err := tampered.Verify(signer.PublicKey(), ""); !errors.Is(err, tamga.ErrInvalidSignature) {
			t.Fatalf("error = %v, want ErrInvalidSignature", err)
		}
	})
	t.Run("machine-file signature presented as a licence file", func(t *testing.T) {
		machine := must(tamga.ParseMachineFile(must(signer.MachineFile(tamgatest.MachineSpec{}))))
		asLicense := &tamga.LicenseFile{Enc: machine.Enc, Sig: machine.Sig, Alg: machine.Alg}
		if _, err := asLicense.Verify(signer.PublicKey(), ""); !errors.Is(err, tamga.ErrInvalidSignature) {
			t.Fatalf("error = %v, want ErrInvalidSignature", err)
		}
	})
	t.Run("signed with an empty or foreign context", func(t *testing.T) {
		for _, ctx := range []string{"", "tamga/machine-file/v1", "tamga/license-file/v2"} {
			sig := must(signer.SignWithRawContext([]byte(file.Enc), ctx))
			forged := &tamga.LicenseFile{Enc: file.Enc, Alg: file.Alg, Sig: base64Std(sig)}
			if _, err := forged.Verify(signer.PublicKey(), ""); !errors.Is(err, tamga.ErrInvalidSignature) {
				t.Fatalf("context %q: error = %v, want ErrInvalidSignature", ctx, err)
			}
		}
	})
	t.Run("expired file", func(t *testing.T) {
		now := time.Now()
		expired := must(signer.LicenseFile(tamgatest.LicenseSpec{Claims: tamgatest.Claims{
			IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour),
		}}))
		parsed := must(tamga.ParseLicenseFile(expired))
		var expiredErr *tamga.ExpiredError
		if _, err := parsed.Verify(signer.PublicKey(), ""); !errors.As(err, &expiredErr) {
			t.Fatalf("error = %v, want *ExpiredError", err)
		}
	})
	t.Run("suspended licence", func(t *testing.T) {
		suspended := must(tamga.ParseLicenseFile(must(signer.LicenseFile(tamgatest.LicenseSpec{Suspended: true}))))
		var suspendedErr *tamga.LicenseSuspendedError
		if _, err := suspended.Verify(signer.PublicKey(), ""); !errors.As(err, &suspendedErr) {
			t.Fatalf("error = %v, want *LicenseSuspendedError", err)
		}
	})
	t.Run("file without expiry claim", func(t *testing.T) {
		perpetual := must(tamga.ParseLicenseFile(must(signer.LicenseFile(tamgatest.LicenseSpec{Claims: tamgatest.Claims{NoExpiry: true}}))))
		if _, err := perpetual.VerifyWithOptions(signer.PublicKey(), "", tamga.WithRequireExpiry()); !errors.Is(err, tamga.ErrExpiryRequired) {
			t.Fatalf("error = %v, want ErrExpiryRequired", err)
		}
	})
}

func TestTestSigner_RawPayloadEntryPoints(t *testing.T) {
	key := mustKey(t)
	// A payload with no signed claims is signed fine and then refused by the
	// verifier, which is what a negative test of an integration needs.
	pem := must(key.SignLicenseFile([]byte(`{"data":{"id":"x","attributes":{"policy_id":"p","product_id":"q"}}}`)))
	file := must(tamga.ParseLicenseFile(pem))
	if _, err := file.Verify(key.PublicKey(), ""); !errors.Is(err, tamga.ErrMissingClaims) {
		t.Fatalf("error = %v, want ErrMissingClaims", err)
	}
}

func base64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
