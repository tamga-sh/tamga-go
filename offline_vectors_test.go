package tamga_test

// The shared offline-bundle-v1 vectors (testdata/offline-vectors, copies of the
// API's, see PROVENANCE.md) run through the public OfflineActivator: every
// valid bundle imports and verifies, every other one gets the single error the
// vector names. Signatures are randomised, so nothing here compares signature
// bytes.

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	tamga "github.com/tamga-sh/tamga-go"
)

// A request is good for 30 days and the vector bundles are issued at the end of
// 2025, so each test runs its device clock shortly after the bundle's iat.
const vectorIssuedAt int64 = 1_764_460_800 // the activation bundles' iat

// vectorDefects names the "ok" vectors that contradict the spec's own rule
// ("meta.exp is present iff the machine file has an exp and equals it", A8) and
// are therefore refused. valid_renew_without_exp carries meta without exp but
// the activation bundle's machine file, which has one. The test pins the
// refusal and fails when the vector is fixed, so the entry cannot linger.
var vectorDefects = map[string]string{
	"valid_renew_without_exp": "the machine file inside has an exp but meta has none",
}

type bundleVectorFile struct {
	Key struct {
		KID string `json:"kid"`
	} `json:"key"`
	LicenceKey  string             `json:"licence_key"`
	Fingerprint string             `json:"fingerprint"`
	Cases       []bundleVectorCase `json:"cases"`
}

type bundleVectorCase struct {
	Payload     json.RawMessage `json:"payload"`
	Name        string          `json:"name"`
	Bundle      string          `json:"bundle"`
	Expect      string          `json:"expect"`
	TrustedKeys []string        `json:"trusted_keys"`
}

type vectorBundleAnswer struct {
	Data struct {
		Attributes struct {
			Kind          string `json:"kind"`
			LicenseID     string `json:"license_id"`
			MachineID     string `json:"machine_id"`
			RequestDigest string `json:"request_digest"`
			RequestNonce  string `json:"request_nonce"`
		} `json:"attributes"`
	} `json:"data"`
	Meta struct {
		EXP *int64 `json:"exp"`
		JTI string `json:"jti"`
		KID string `json:"kid"`
		IAT int64  `json:"iat"`
	} `json:"meta"`
}

const offlineVectorDir = "testdata/offline-vectors"

// readVectorFile decodes one file below the vector folder; os.Root keeps a
// name from leaving it.
func readVectorFile(t *testing.T, name string, into any) {
	t.Helper()
	root, err := os.OpenRoot(offlineVectorDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// vectorRequests returns the request vectors the bundle vectors answer, by name.
func vectorRequests(t *testing.T) (accountID, productID string, byName map[string]bundleVectorRequest) {
	t.Helper()
	var f struct {
		Cases []struct {
			Inputs *struct {
				AccountID string `json:"account_id"`
				ProductID string `json:"product_id"`
				Nonce     string `json:"nonce"`
			} `json:"inputs"`
			Name   string `json:"name"`
			Text   string `json:"text"`
			Digest string `json:"digest"`
		} `json:"cases"`
	}
	readVectorFile(t, "offline-request-v1.json", &f)
	byName = map[string]bundleVectorRequest{}
	for _, c := range f.Cases {
		if c.Inputs == nil {
			continue
		}
		accountID, productID = c.Inputs.AccountID, c.Inputs.ProductID
		byName[c.Name] = bundleVectorRequest{Text: c.Text, Digest: c.Digest, Nonce: c.Inputs.Nonce}
	}
	return accountID, productID, byName
}

type bundleVectorRequest struct{ Text, Digest, Nonce string }

// vectorActivator returns an activator configured like the vectors' device,
// trusting the keys of one case, on a fresh in-memory state.
func vectorActivator(t *testing.T, f bundleVectorFile, trusted []string, clock *atomic.Int64) (*tamga.OfflineActivator, string, string) {
	t.Helper()
	account, product, _ := vectorRequests(t)
	keys, err := tamga.NewSigningKeySetFromPublicKeys(trusted...)
	if err != nil {
		t.Fatalf("trusted keys: %v", err)
	}
	a, err := tamga.NewOfflineActivator(tamga.OfflineConfig{
		AccountID: account, ProductID: product, LicenseKey: f.LicenceKey,
		Fingerprint: tamga.CustomFingerprint(f.Fingerprint),
		TrustedKeys: keys, State: &tamga.MemoryStateBackend{},
		Clock: clock.Load,
	})
	if err != nil {
		t.Fatalf("NewOfflineActivator: %v", err)
	}
	return a, account, product
}

// pendFor makes req the activator's pending request (as if CreateRequest had
// minted exactly that text) created at `created`, then returns.
func pendFor(t *testing.T, a *tamga.OfflineActivator, kind tamga.OfflineRequestKind, req bundleVectorRequest, created int64) {
	t.Helper()
	if _, err := a.CreateRequest(tamga.OfflineActivate, tamga.OfflineMachineInfo{}); err != nil && !errors.Is(err, tamga.ErrOfflineAlreadyInstalled) {
		t.Fatal(err)
	}
	tamga.RewriteOfflineState(t, a, func(m map[string]any) {
		m["pending"] = map[string]any{
			"kind": string(kind), "nonce": req.Nonce, "digest": req.Digest, "text": req.Text, "created": created,
		}
	})
}

func TestOfflineBundleVectors(t *testing.T) {
	var f bundleVectorFile
	readVectorFile(t, "offline-bundle-v1.json", &f)
	_, _, requests := vectorRequests(t)
	if len(f.Cases) == 0 {
		t.Fatal("no bundle vectors")
	}
	ok := 0
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			if c.Expect == "ok" {
				ok++
				checkValidBundleVector(t, f, c, requests)
				return
			}
			checkRejectedBundleVector(t, f, c, requests)
		})
	}
	if ok < 5 {
		t.Fatalf("only %d valid bundle vectors ran", ok)
	}
}

func checkValidBundleVector(t *testing.T, f bundleVectorFile, c bundleVectorCase, requests map[string]bundleVectorRequest) {
	var want vectorBundleAnswer
	if err := json.Unmarshal(c.Payload, &want); err != nil {
		t.Fatal(err)
	}
	var clock atomic.Int64
	clock.Store(vectorIssuedAt + 100)
	a, _, _ := vectorActivator(t, f, c.TrustedKeys, &clock)
	if want.Data.Attributes.Kind == "renew" {
		// A renewal needs the bundle it renews: the activation vector.
		var act bundleVectorCase
		for _, x := range f.Cases {
			if x.Name == "valid_activate" {
				act = x
			}
		}
		var actWant vectorBundleAnswer
		if err := json.Unmarshal(act.Payload, &actWant); err != nil {
			t.Fatal(err)
		}
		pendFor(t, a, tamga.OfflineActivate, requests["valid_activate"], actWant.Meta.IAT)
		if _, err := a.ImportBundle(act.Bundle); err != nil {
			t.Fatalf("installing the bundle to renew: %v", err)
		}
		clock.Store(want.Meta.IAT + 100)
		pendFor(t, a, tamga.OfflineRenew, requests["valid_renew"], want.Meta.IAT)
	} else {
		pendFor(t, a, tamga.OfflineActivate, requests["valid_activate"], want.Meta.IAT)
	}
	got, err := a.ImportBundle(c.Bundle)
	if why, defect := vectorDefects[c.Name]; defect {
		if !errors.Is(err, tamga.ErrOfflineBundleInvalid) || !strings.Contains(err.Error(), "expiry") {
			t.Fatalf("known vector defect (%s): ImportBundle = %v, want the expiry refusal; if the vector was fixed, drop it from vectorDefects", why, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("ImportBundle: %v", err)
	}
	b := got.Bundle
	if string(b.Kind) != want.Data.Attributes.Kind || b.JTI != want.Meta.JTI || b.KeyID != want.Meta.KID ||
		b.IssuedAt != want.Meta.IAT || b.LicenseID != want.Data.Attributes.LicenseID || b.MachineID != want.Data.Attributes.MachineID {
		t.Fatalf("bundle info = %+v, want %+v", b, want)
	}
	if (want.Meta.EXP == nil) != (b.ExpiresAt == 0) || (want.Meta.EXP != nil && *want.Meta.EXP != b.ExpiresAt) {
		t.Fatalf("expiry = %d, want %v", b.ExpiresAt, want.Meta.EXP)
	}
	again, err := a.VerifyInstalled()
	if err != nil {
		t.Fatalf("VerifyInstalled: %v", err)
	}
	if again.Bundle.JTI != want.Meta.JTI {
		t.Fatalf("installed jti = %s", again.Bundle.JTI)
	}
}

func checkRejectedBundleVector(t *testing.T, f bundleVectorFile, c bundleVectorCase, requests map[string]bundleVectorRequest) {
	if c.Expect != "OFFLINE_BUNDLE_INVALID" {
		t.Fatalf("unexpected expectation %q", c.Expect)
	}
	if len(c.TrustedKeys) == 0 {
		// Without a trusted key there is no activator to import into: the
		// constructor refuses, which is this SDK's form of the same rejection.
		_, err := tamga.NewOfflineActivator(tamga.OfflineConfig{
			AccountID: "01936f3e-0000-7000-8000-00000000a001", ProductID: "01936f3e-0000-7000-8000-00000000d001",
			LicenseKey: f.LicenceKey, Fingerprint: tamga.CustomFingerprint(f.Fingerprint),
			State: &tamga.MemoryStateBackend{}, Clock: func() int64 { return vectorIssuedAt + 100 },
		})
		if !errors.Is(err, tamga.ErrOfflineConfig) {
			t.Fatalf("NewOfflineActivator without keys = %v, want ErrOfflineConfig", err)
		}
		return
	}
	var clock atomic.Int64
	clock.Store(vectorIssuedAt + 100)
	a, _, _ := vectorActivator(t, f, c.TrustedKeys, &clock)
	pendFor(t, a, tamga.OfflineActivate, requests["valid_activate"], vectorIssuedAt)
	_, err := a.ImportBundle(c.Bundle)
	if !errors.Is(err, tamga.ErrOfflineBundleInvalid) {
		t.Fatalf("ImportBundle = %v, want ErrOfflineBundleInvalid", err)
	}
	// A9: a failure before or at the signature check is the one bare error.
	if !strings.HasPrefix(c.Name, "signed_") && !strings.HasPrefix(c.Name, "data_id") &&
		!strings.HasPrefix(c.Name, "wrong_data") && c.Name != "signed_by_a_key_not_in_the_set" {
		if err.Error() != tamga.ErrOfflineBundleInvalid.Error() {
			t.Fatalf("pre-signature failure leaks detail: %q", err)
		}
	}
	if st, serr := a.Status(); serr != nil || st.State != tamga.OfflinePending {
		t.Fatalf("state after the refusal = %+v, %v", st, serr)
	}
}
