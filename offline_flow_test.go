package tamga_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tamga "github.com/tamga-sh/tamga-go"
	"github.com/tamga-sh/tamga-go/tamgatest"
)

func TestOffline_ActivateRoundTrip(t *testing.T) {
	h := newHarness(t)
	if st, _ := h.act.Status(); st.State != tamga.OfflineNone {
		t.Fatalf("fresh status = %+v", st)
	}
	req := h.request(tamga.OfflineActivate)
	if st, _ := h.act.Status(); st.State != tamga.OfflinePending || st.PendingKind != tamga.OfflineActivate {
		t.Fatalf("pending status = %+v", st)
	}
	v, err := h.act.ImportBundle(h.bundle(req))
	if err != nil {
		t.Fatal(err)
	}
	if v.Bundle.Kind != tamga.OfflineActivate || v.Bundle.LicenseID != tamgatest.DefaultLicenseID ||
		v.Bundle.MachineID != tamgatest.DefaultMachineID || v.Bundle.IssuedAt != t0 || v.Bundle.ExpiresAt != t0+3600 {
		t.Fatalf("bundle info = %+v", v.Bundle)
	}
	if v.License.Payload.Data.ID != tamgatest.DefaultLicenseID || v.Machine.Payload.Data.Attributes.Fingerprint != tamgatest.DefaultFingerprint {
		t.Fatal("verified files carry the wrong data")
	}
	st, _ := h.act.Status()
	if st.State != tamga.OfflineInstalled || st.PendingKind != "" || st.ExpiresAt != t0+3600 {
		t.Fatalf("installed status = %+v", st)
	}
	again, err := h.act.VerifyInstalled()
	if err != nil || again.Bundle.JTI != v.Bundle.JTI {
		t.Fatalf("VerifyInstalled = %+v, %v", again, err)
	}
}

func TestOffline_VerifyInstalledSurvivesARestartAndNeedsTheKey(t *testing.T) {
	h := newHarness(t)
	h.install()
	if _, err := h.other().VerifyInstalled(); err != nil {
		t.Fatalf("a new activator over the same state: %v", err)
	}
	_, err := h.other(func(c *tamga.OfflineConfig) { c.LicenseKey = "another-key" }).VerifyInstalled()
	wantErr(t, err, tamga.ErrStateTampered)
	_, err = h.other(func(c *tamga.OfflineConfig) { c.Fingerprint = tamga.CustomFingerprint("another-machine") }).VerifyInstalled()
	wantErr(t, err, tamga.ErrStateTampered)
}

func TestOffline_RequestCarriesPageURLAndFile(t *testing.T) {
	h := newHarness(t, func(c *tamga.OfflineConfig) { c.PageBaseURL = "https://console.example.com" })
	req := h.request(tamga.OfflineActivate)
	want := "https://console.example.com/" + tamgatest.DefaultAccountID + "/activate#r=" + req.Text
	if req.URL != want {
		t.Fatalf("url = %s", req.URL)
	}
	if !strings.HasPrefix(req.FileName, "tamga-activate-") || !strings.HasSuffix(req.FileName, ".req") ||
		string(req.FileBytes) != req.Text+"\n" {
		t.Fatalf("file = %s %q", req.FileName, req.FileBytes)
	}
	payload := decodeRequest(t, req.Text)
	if payload["kind"] != "activate" || payload["account_id"] != tamgatest.DefaultAccountID ||
		payload["license_id"] != nil || payload["machine_id"] != nil || payload["iat"] != float64(t0) {
		t.Fatalf("payload = %v", payload)
	}
	if meta := payload["fingerprint_meta"].(map[string]any); meta["scheme"] != "custom" || len(meta) != 1 {
		t.Fatalf("fingerprint_meta = %v", meta)
	}
	if !strings.HasPrefix(payload["sdk"].(string), "tamga-go/") {
		t.Fatalf("sdk = %v", payload["sdk"])
	}
}

func TestOffline_CreateRequestRules(t *testing.T) {
	h := newHarness(t)
	if _, err := h.act.CreateRequest(tamga.OfflineDeactivate, tamga.OfflineMachineInfo{}); !errors.Is(err, tamga.ErrOfflineConfig) {
		t.Fatalf("deactivate: %v", err)
	}
	if _, err := h.act.CreateRequest("bogus", tamga.OfflineMachineInfo{}); !errors.Is(err, tamga.ErrOfflineConfig) {
		t.Fatalf("bogus: %v", err)
	}
	_, err := h.act.CreateRequest(tamga.OfflineRenew, tamga.OfflineMachineInfo{})
	wantErr(t, err, tamga.ErrStateMissing)
	_, err = h.act.CreateRequest(tamga.OfflineActivate, tamga.OfflineMachineInfo{
		Name: strings.Repeat("x", 255), Hostname: strings.Repeat("x", 255), Platform: strings.Repeat("x", 255),
	})
	wantErr(t, err, tamga.ErrOfflineRequestTooLarge)
	if st, _ := h.act.Status(); st.State != tamga.OfflineNone {
		t.Fatalf("a refused request left state %+v", st)
	}
}

func TestOffline_CreateRequestIsIdempotentWhileOneIsPending(t *testing.T) {
	h := newHarness(t, func(c *tamga.OfflineConfig) { c.PageBaseURL = "https://c.example" })
	first := h.request(tamga.OfflineActivate)
	h.now.Store(t0 + 50)
	again := h.request(tamga.OfflineActivate)
	if again.Text != first.Text || again.URL != first.URL || string(again.FileBytes) != string(first.FileBytes) {
		t.Fatal("a second CreateRequest while one is pending must return the same request")
	}
	// ... also across a restart (a new activator over the same state).
	restarted := h.other()
	shown, err := restarted.PendingRequest()
	if err != nil || shown.Text != first.Text || shown.FileName != first.FileName || shown.URL != first.URL {
		t.Fatalf("PendingRequest after restart = %+v, %v", shown, err)
	}
	if _, err = restarted.ImportBundle(h.bundle(first)); err != nil {
		t.Fatalf("the original request must still be the one answered: %v", err)
	}
	_, err = restarted.PendingRequest()
	wantErr(t, err, tamga.ErrOfflineNoPendingRequest)
}

func TestOffline_DiscardPendingMakesTheNextRequestNew(t *testing.T) {
	h := newHarness(t)
	first := h.request(tamga.OfflineActivate)
	if err := h.act.DiscardPending(); err != nil {
		t.Fatal(err)
	}
	if err := h.act.DiscardPending(); err != nil {
		t.Fatalf("discarding nothing must succeed: %v", err)
	}
	second := h.request(tamga.OfflineActivate)
	if second.Text == first.Text {
		t.Fatal("a request created after DiscardPending must be new")
	}
	_, err := h.act.ImportBundle(h.bundle(first))
	wantErr(t, err, tamga.ErrOfflineNonceMismatch)
}

func TestOffline_ActivationIsRefusedWhileABundleIsInstalled(t *testing.T) {
	h := newHarness(t)
	h.install(longLived)
	_, err := h.act.CreateRequest(tamga.OfflineActivate, tamga.OfflineMachineInfo{})
	wantErr(t, err, tamga.ErrOfflineAlreadyInstalled)
	if st, _ := h.act.Status(); st.State != tamga.OfflineInstalled || st.PendingKind != "" {
		t.Fatalf("a refused request changed the state: %+v", st)
	}
	if _, err = h.act.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}
	// Renew and deactivate stay available, and after deactivating an activation is allowed.
	if _, err = h.act.CreateRequest(tamga.OfflineRenew, tamga.OfflineMachineInfo{}); err != nil {
		t.Fatal(err)
	}
	if _, err = h.act.CreateDeactivationReceipt(); err != nil {
		t.Fatal(err)
	}
	if _, err = h.act.CreateRequest(tamga.OfflineActivate, tamga.OfflineMachineInfo{}); err != nil {
		t.Fatalf("activation after deactivation: %v", err)
	}
}

func TestOffline_ImportOfAnActivateBundleOverAnInstalledOneIsRefused(t *testing.T) {
	h := newHarness(t)
	first := h.install(longLived)
	// A pending activation next to an installed bundle cannot be made through the
	// API any more, so it is planted the way an old or hand-edited record could hold it.
	stranger := newHarness(t)
	req := stranger.request(tamga.OfflineActivate)
	payload := decodeRequest(t, req.Text)
	sum := sha256.Sum256([]byte(req.Text))
	tamga.RewriteOfflineState(t, h.act, func(m map[string]any) {
		m["pending"] = map[string]any{
			"kind": "activate", "nonce": payload["nonce"], "digest": hex.EncodeToString(sum[:]),
			"text": req.Text, "created": float64(t0),
		}
	})
	second := h.bundle(req, func(s *tamgatest.OfflineBundleSpec) {
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0, 0), ExpiresAt: time.Unix(t0+9000, 0)}
	})
	_, err := h.other().ImportBundle(second)
	wantErr(t, err, tamga.ErrOfflineAlreadyInstalled)
	got, err := h.other().VerifyInstalled()
	if err != nil || got.Bundle.JTI != first.Bundle.JTI {
		t.Fatalf("the installed bundle was disturbed: %v", err)
	}
}

func TestOffline_ReplayOfAnImportedBundle(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	b := h.bundle(req)
	if _, err := h.act.ImportBundle(b); err != nil {
		t.Fatal(err)
	}
	_, err := h.act.ImportBundle(b)
	wantErr(t, err, tamga.ErrOfflineNoPendingRequest)
}

func TestOffline_ImportWithoutAnyRequest(t *testing.T) {
	h := newHarness(t)
	other := newHarness(t)
	b := other.bundle(other.request(tamga.OfflineActivate))
	// A different harness has a different key, so build a bundle the first one trusts.
	req := h.request(tamga.OfflineActivate)
	good := h.bundle(req)
	fresh := h.other(func(c *tamga.OfflineConfig) { c.State = &tamga.MemoryStateBackend{} })
	_, err := fresh.ImportBundle(good)
	wantErr(t, err, tamga.ErrOfflineNoPendingRequest)
	_, err = h.act.ImportBundle(b)
	wantErr(t, err, tamga.ErrOfflineBundleInvalid)
}

func TestOffline_MismatchedAnswers(t *testing.T) {
	cases := map[string]func(*tamgatest.OfflineBundleSpec){
		"nonce": func(s *tamgatest.OfflineBundleSpec) {
			s.RequestNonce = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
		},
		"digest": func(s *tamgatest.OfflineBundleSpec) { s.RequestDigest = strings.Repeat("0", 64) },
		"kind":   func(s *tamgatest.OfflineBundleSpec) { s.Kind = "renew" },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			req := h.request(tamga.OfflineActivate)
			_, err := h.act.ImportBundle(h.bundle(req, mod))
			wantErr(t, err, tamga.ErrOfflineNonceMismatch)
		})
	}
}

func TestOffline_BundleForAnotherDeviceOrProduct(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	_, err := h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) { s.Fingerprint = "someone-else" }))
	wantErr(t, err, tamga.ErrFingerprintMismatch)
	_, err = h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) { s.ProductID = otherUUID }))
	wantErr(t, err, tamga.ErrProductMismatch)
	_, err = h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) { s.AccountID = otherUUID }))
	wantErr(t, err, tamga.ErrInvalidPayload)
	// Bundle files encrypted for another machine do not open here.
	_, err = h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) { s.Machine.Fingerprint = "someone-else" }))
	if err == nil {
		t.Fatal("a machine file for another fingerprint was accepted")
	}
	if st, _ := h.act.Status(); st.State != tamga.OfflinePending {
		t.Fatalf("failed imports changed the state to %+v", st)
	}
	// And the pending request still takes the right bundle afterwards.
	if _, err := h.act.ImportBundle(h.bundle(req)); err != nil {
		t.Fatalf("good bundle after failures: %v", err)
	}
}

func TestOffline_ConfiguredLicenseAndPolicyAreEnforced(t *testing.T) {
	h := newHarness(t, func(c *tamga.OfflineConfig) { c.LicenseID = otherUUID })
	_, err := h.act.ImportBundle(h.bundle(h.request(tamga.OfflineActivate), func(s *tamgatest.OfflineBundleSpec) { s.LicenseID = tamgatest.DefaultLicenseID }))
	wantErr(t, err, tamga.ErrLicenseMismatch)

	h = newHarness(t, func(c *tamga.OfflineConfig) { c.PolicyIDs = []string{otherUUID} })
	_, err = h.act.ImportBundle(h.bundle(h.request(tamga.OfflineActivate)))
	wantErr(t, err, tamga.ErrPolicyMismatch)

	h = newHarness(t, func(c *tamga.OfflineConfig) {
		c.LicenseID = tamgatest.DefaultLicenseID
		c.PolicyIDs = []string{tamgatest.DefaultPolicyID}
	})
	req := h.request(tamga.OfflineActivate)
	if got := decodeRequest(t, req.Text)["license_id"]; got != tamgatest.DefaultLicenseID {
		t.Fatalf("license_id = %v", got)
	}
	if _, err := h.act.ImportBundle(h.bundle(req)); err != nil {
		t.Fatal(err)
	}
}

func TestOffline_PlainFilesAreRefused(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	_, err := h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) { s.PlainFiles = true }))
	wantErr(t, err, tamga.ErrEncryptionRequired)
}

func TestOffline_ExpiredAndFutureBundles(t *testing.T) {
	h := newHarness(t)
	// The request is older than the bundle it receives, as it must be.
	h.now.Store(t0 - 8000)
	req := h.request(tamga.OfflineActivate)
	h.now.Store(t0)
	_, err := h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) {
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0-7200, 0), ExpiresAt: time.Unix(t0-3600, 0)}
	}))
	var exp *tamga.ExpiredError
	if !errors.As(err, &exp) {
		t.Fatalf("expired bundle: %v", err)
	}
	_, err = h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) {
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+61, 0), ExpiresAt: time.Unix(t0+7200, 0)}
	}))
	wantErr(t, err, tamga.ErrFileNotYetValid)
	// Exactly 60 s ahead is tolerated.
	if _, err := h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) {
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+60, 0), ExpiresAt: time.Unix(t0+7200, 0)}
	})); err != nil {
		t.Fatalf("60 s ahead: %v", err)
	}
}

func TestOffline_InstalledBundleExpiresWithTime(t *testing.T) {
	h := newHarness(t)
	h.install()
	h.now.Store(t0 + 3600 + 60)
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatalf("inside the 60 s grace: %v", err)
	}
	h.now.Store(t0 + 3600 + 61)
	_, err := h.act.VerifyInstalled()
	var exp *tamga.ExpiredError
	if !errors.As(err, &exp) {
		t.Fatalf("after expiry: %v", err)
	}
}

func TestOffline_PerpetualBundleHasNoExpiry(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	v, err := h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) {
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0, 0), NoExpiry: true}
	}))
	if err != nil || v.Bundle.ExpiresAt != 0 {
		t.Fatalf("perpetual: %+v %v", v, err)
	}
	h.now.Store(t0 + 100*365*86400)
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatalf("far future: %v", err)
	}
}

func TestOffline_RenewReplacesTheInstalledBundle(t *testing.T) {
	h := newHarness(t)
	first := h.install()
	h.now.Store(t0 + 1800)
	req := h.request(tamga.OfflineRenew)
	payload := decodeRequest(t, req.Text)
	if payload["kind"] != "renew" || payload["license_id"] != tamgatest.DefaultLicenseID || payload["machine_id"] != tamgatest.DefaultMachineID {
		t.Fatalf("renew payload = %v", payload)
	}
	second, err := h.act.ImportBundle(h.bundle(req))
	if err != nil {
		t.Fatal(err)
	}
	if second.Bundle.JTI == first.Bundle.JTI || second.Bundle.ExpiresAt != t0+1800+3600 {
		t.Fatalf("renewed bundle = %+v", second.Bundle)
	}
	if st, _ := h.act.Status(); st.ExpiresAt != t0+1800+3600 {
		t.Fatalf("status after renew = %+v", st)
	}
}

func TestOffline_RenewMustBeNewerAndForTheSameMachine(t *testing.T) {
	h := newHarness(t)
	h.install()
	req := h.request(tamga.OfflineRenew)
	_, err := h.act.ImportBundle(h.bundle(req))
	wantErr(t, err, tamga.ErrOfflineBundleOutdated)
	h.now.Store(t0 + 10)
	_, err = h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) { s.MachineID = otherUUID }))
	wantErr(t, err, tamga.ErrOfflineBundleOutdated)
	_, err = h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) { s.LicenseID = otherUUID }))
	wantErr(t, err, tamga.ErrOfflineBundleOutdated)
	if _, err := h.act.ImportBundle(h.bundle(req)); err != nil {
		t.Fatalf("a newer renewal: %v", err)
	}
}

func TestOffline_PendingRenewalDoesNotHideTheInstalledBundle(t *testing.T) {
	h := newHarness(t)
	h.install()
	h.request(tamga.OfflineRenew)
	st, _ := h.act.Status()
	if st.State != tamga.OfflineInstalled || st.PendingKind != tamga.OfflineRenew {
		t.Fatalf("status = %+v", st)
	}
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}
}

func TestOffline_ConstructorCopiesThePolicyList(t *testing.T) {
	ids := []string{tamgatest.DefaultPolicyID}
	h := newHarness(t, func(c *tamga.OfflineConfig) { c.PolicyIDs = ids })
	ids[0] = otherUUID
	if _, err := h.act.ImportBundle(h.bundle(h.request(tamga.OfflineActivate))); err != nil {
		t.Fatalf("a caller edit of its slice changed the activator's policy set: %v", err)
	}
}

func TestOffline_ImportNeedsALiveKeyButAnInstalledBundleSurvivesRotation(t *testing.T) {
	h := newHarness(t)
	h.install()
	// The account rotates: a new key is live and the one that signed is retired.
	fresh := mustKey(t)
	rotated, err := tamgatest.KeySet(fresh, h.key)
	if err != nil {
		t.Fatal(err)
	}
	h.cfg.TrustedKeys = rotated
	after := h.other()
	if _, err = after.VerifyInstalled(); err != nil {
		t.Fatalf("an installed bundle signed by a now-retired key must keep verifying: %v", err)
	}
	// A new bundle signed by the retired key is refused; one by a live key is not.
	req, err := after.CreateRequest(tamga.OfflineRenew, tamga.OfflineMachineInfo{})
	if err != nil {
		t.Fatal(err)
	}
	spec := tamgatest.OfflineBundleSpec{Request: req.Text, Kind: "renew", Claims: tamgatest.Claims{IssuedAt: time.Unix(t0+10, 0), ExpiresAt: time.Unix(t0+9000, 0)}}
	old, _ := h.key.BuildOfflineBundle(spec)
	if _, err = after.ImportBundle(old); !errors.Is(err, tamga.ErrOfflineBundleInvalid) {
		t.Fatalf("a bundle from a retired key: %v", err)
	}
	live, _ := fresh.BuildOfflineBundle(spec)
	if _, err = after.ImportBundle(live); err != nil {
		t.Fatalf("a bundle from the live key: %v", err)
	}
}

func TestOffline_FileBackendEndToEnd(t *testing.T) {
	dir := t.TempDir()
	fb, err := tamga.NewFileStateBackend(dir)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(c *tamga.OfflineConfig) { c.State = fb })
	h.install()
	if err = os.WriteFile(filepath.Join(dir, ".state-leftover.tmp"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = h.other().VerifyInstalled(); err != nil {
		t.Fatalf("with a leftover temp file: %v", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile("offline-state-go-v1.bin")
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{tamgatest.DefaultLicenseKey, tamgatest.DefaultFingerprint, "BEGIN TAMGA"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("state file contains %q in clear", secret)
		}
	}
}

func TestOffline_DefaultStateDirectory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "xdg"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "local"))
	h := newHarness(t, func(c *tamga.OfflineConfig) { c.State = nil })
	h.request(tamga.OfflineActivate)
	dir, err := tamga.DefaultOfflineStateDir(tamgatest.DefaultAccountID, tamgatest.DefaultProductID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(dir, home) {
		t.Fatalf("default dir %s is not under the test home", dir)
	}
	if _, err := os.Stat(filepath.Join(dir, "offline-state-go-v1.bin")); err != nil {
		t.Fatalf("no state file in the default dir: %v", err)
	}
}

func TestOffline_ConfigValidation(t *testing.T) {
	good := newHarness(t).cfg
	cases := map[string]func(*tamga.OfflineConfig){
		"account":       func(c *tamga.OfflineConfig) { c.AccountID = "x" },
		"product":       func(c *tamga.OfflineConfig) { c.ProductID = "" },
		"license id":    func(c *tamga.OfflineConfig) { c.LicenseID = "x" },
		"license key":   func(c *tamga.OfflineConfig) { c.LicenseKey = "" },
		"keys":          func(c *tamga.OfflineConfig) { c.TrustedKeys = nil },
		"empty keys":    func(c *tamga.OfflineConfig) { c.TrustedKeys = &tamga.SigningKeySet{} },
		"fingerprint":   func(c *tamga.OfflineConfig) { c.Fingerprint = nil },
		"empty fp":      func(c *tamga.OfflineConfig) { c.Fingerprint = tamga.CustomFingerprint("") },
		"page base url": func(c *tamga.OfflineConfig) { c.PageBaseURL = "console" },
	}
	for name, mod := range cases {
		c := good
		mod(&c)
		if _, err := tamga.NewOfflineActivator(c); !errors.Is(err, tamga.ErrOfflineConfig) {
			t.Errorf("%s: err = %v, want ErrOfflineConfig", name, err)
		}
	}
}

func TestOffline_TheEnvelopeFingerprintIsCheckedOnItsOwn(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	// Only the signed envelope names another device: the files inside still fit
	// this one, so the pair verifier alone would accept the bundle.
	b := h.mutate(h.bundle(req), func(p map[string]any) { attrs(p)["fingerprint"] = "someone-else" })
	_, err := h.act.ImportBundle(b)
	wantErr(t, err, tamga.ErrFingerprintMismatch)
	if st, _ := h.act.Status(); st.State != tamga.OfflinePending {
		t.Fatalf("a refused bundle changed the state: %+v", st)
	}
}

func TestOffline_APendingRequestExpiresAfterThirtyDays(t *testing.T) {
	const month = 30 * 24 * 3600
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	answer := func(at int64) string {
		return h.bundle(req, func(s *tamgatest.OfflineBundleSpec) {
			s.Claims = tamgatest.Claims{IssuedAt: time.Unix(at, 0), ExpiresAt: time.Unix(at+3600, 0)}
		})
	}
	h.now.Store(t0 + month + 1)
	b := answer(t0 + month + 1)
	_, err := h.act.ImportBundle(b)
	wantErr(t, err, tamga.ErrOfflineNoPendingRequest)
	if _, err = h.act.PendingRequest(); !errors.Is(err, tamga.ErrOfflineNoPendingRequest) {
		t.Fatalf("PendingRequest of an expired request = %v", err)
	}
	if st, _ := h.act.Status(); st.State != tamga.OfflineNone || st.PendingKind != "" {
		t.Fatalf("status = %+v", st)
	}
	fresh := h.request(tamga.OfflineActivate)
	if fresh.Text == req.Text {
		t.Fatal("CreateRequest must not re-show an expired request")
	}
}

func TestOffline_AThirtyDayOldRequestIsStillAnswerable(t *testing.T) {
	const month = 30 * 24 * 3600
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	h.now.Store(t0 + month)
	if _, err := h.act.ImportBundle(h.bundle(req)); err != nil {
		t.Fatalf("a request exactly 30 days old: %v", err)
	}
}

func TestOffline_ABundleIssuedBeforeItsRequestIsNotItsAnswer(t *testing.T) {
	h := newHarness(t)
	h.now.Store(t0 + 10_000)
	req := h.request(tamga.OfflineActivate)
	at := func(iat int64) string {
		return h.bundle(req, func(s *tamgatest.OfflineBundleSpec) {
			s.Claims = tamgatest.Claims{IssuedAt: time.Unix(iat, 0), ExpiresAt: time.Unix(t0+50_000, 0)}
		})
	}
	_, err := h.act.ImportBundle(at(t0 + 10_000 - 301))
	wantErr(t, err, tamga.ErrOfflineNonceMismatch)
	if _, err = h.act.ImportBundle(at(t0 + 10_000 - 300)); err != nil {
		t.Fatalf("exactly 300 s before the request: %v", err)
	}
}

// A23: a request made while the clock ran ahead must not outlive that clock and
// block every later import with a nonce mismatch.
func TestOffline_AFutureDatedPendingRequestIsNotLive(t *testing.T) {
	h := newHarness(t)
	first := h.request(tamga.OfflineActivate)
	setCreated := func(created int64) {
		tamga.RewriteOfflineState(t, h.act, func(m map[string]any) {
			m["pending"].(map[string]any)["created"] = created
		})
	}

	setCreated(t0 + 300) // exactly at the allowance: still live
	if st, _ := h.act.Status(); st.State != tamga.OfflinePending {
		t.Fatalf("a request 300 s ahead should be live: %+v", st)
	}
	again, err := h.act.CreateRequest(tamga.OfflineActivate, tamga.OfflineMachineInfo{Name: "box", Platform: "linux", Cores: 4})
	if err != nil || again.Text != first.Text {
		t.Fatalf("the live request must be shown again: %v", err)
	}

	setCreated(t0 + 301) // past the allowance: dead
	if st, _ := h.act.Status(); st.State != tamga.OfflineNone || st.PendingKind != "" {
		t.Fatalf("status = %+v, want none", st)
	}
	if _, perr := h.act.PendingRequest(); !errors.Is(perr, tamga.ErrOfflineNoPendingRequest) {
		t.Fatalf("PendingRequest = %v", perr)
	}
	_, err = h.act.ImportBundle(h.bundle(first))
	wantErr(t, err, tamga.ErrOfflineNoPendingRequest)
	fresh := h.request(tamga.OfflineActivate)
	if fresh.Text == first.Text {
		t.Fatal("a dead request was shown again instead of replaced")
	}
	if _, err := h.act.ImportBundle(h.bundle(fresh)); err != nil {
		t.Fatalf("the replacement request cannot be answered: %v", err)
	}
}

// A25: with no state record (or nothing pending) an import answers
// OFFLINE_NO_PENDING_REQUEST whatever the bundle's kind; a renew request with
// nothing installed and a verify with no record answer STATE_MISSING.
func TestOffline_NothingInstalledAndNoStateAnswersAreFixed(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	for _, kind := range []string{"activate", "renew"} {
		fresh := h.other(func(c *tamga.OfflineConfig) { c.State = &tamga.MemoryStateBackend{} })
		_, err := fresh.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) { s.Kind = kind }))
		if !errors.Is(err, tamga.ErrOfflineNoPendingRequest) || errors.Is(err, tamga.ErrStateMissing) {
			t.Fatalf("%s import with no record = %v, want OFFLINE_NO_PENDING_REQUEST", kind, err)
		}
	}
	empty := h.other(func(c *tamga.OfflineConfig) { c.State = &tamga.MemoryStateBackend{} })
	_, err := empty.CreateRequest(tamga.OfflineRenew, tamga.OfflineMachineInfo{})
	wantErr(t, err, tamga.ErrStateMissing)
	_, err = empty.VerifyInstalled()
	wantErr(t, err, tamga.ErrStateMissing)
}
