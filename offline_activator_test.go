package tamga_test

// End-to-end tests of OfflineActivator through its public API. Bundles come
// from tamgatest (a stand-in for the server); the shared-vector and
// server-minted bundle tests are in offline_vectors_test.go.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tamga "github.com/tamga-sh/tamga-go"
	"github.com/tamga-sh/tamga-go/tamgatest"
)

const (
	t0        int64 = 1_800_000_000
	otherUUID       = "01936f3e-0000-7000-8000-00000000ffff"
)

type harness struct {
	t       testing.TB
	key     *tamgatest.Key
	keys    *tamga.SigningKeySet
	now     *atomic.Int64
	backend *countingBackend
	act     *tamga.OfflineActivator
	cfg     tamga.OfflineConfig
}

// countingBackend wraps a memory backend, counts writes and can be made to fail.
type countingBackend struct {
	failLoad error
	failSave error
	tamga.MemoryStateBackend
	stores atomic.Int32
}

func (c *countingBackend) Load() ([]byte, bool, error) {
	if c.failLoad != nil {
		return nil, false, c.failLoad
	}
	return c.MemoryStateBackend.Load()
}

func (c *countingBackend) Store(b []byte) error {
	if c.failSave != nil {
		return c.failSave
	}
	c.stores.Add(1)
	return c.MemoryStateBackend.Store(b)
}

func newHarness(t testing.TB, mods ...func(*tamga.OfflineConfig)) *harness {
	t.Helper()
	key, err := tamgatest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := tamgatest.KeySet(key)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, key: key, keys: keys, now: &atomic.Int64{}, backend: &countingBackend{}}
	h.now.Store(t0)
	h.cfg = tamga.OfflineConfig{
		AccountID:   tamgatest.DefaultAccountID,
		ProductID:   tamgatest.DefaultProductID,
		LicenseKey:  tamgatest.DefaultLicenseKey,
		Fingerprint: tamga.CustomFingerprint(tamgatest.DefaultFingerprint),
		TrustedKeys: keys,
		State:       h.backend,
		Clock:       h.now.Load,
	}
	for _, m := range mods {
		m(&h.cfg)
	}
	h.act, err = tamga.NewOfflineActivator(h.cfg)
	if err != nil {
		t.Fatalf("NewOfflineActivator: %v", err)
	}
	return h
}

func (h *harness) request(kind tamga.OfflineRequestKind) *tamga.OfflineRequest {
	h.t.Helper()
	r, err := h.act.CreateRequest(kind, tamga.OfflineMachineInfo{Name: "box", Platform: "linux", Cores: 4})
	if err != nil {
		h.t.Fatalf("CreateRequest(%s): %v", kind, err)
	}
	return r
}

// bundle answers req as the server would, valid for an hour from the harness clock.
func (h *harness) bundle(req *tamga.OfflineRequest, mods ...func(*tamgatest.OfflineBundleSpec)) string {
	h.t.Helper()
	spec := tamgatest.OfflineBundleSpec{
		Request: req.Text,
		Kind:    string(req.Kind),
		Claims:  tamgatest.Claims{IssuedAt: time.Unix(h.now.Load(), 0), ExpiresAt: time.Unix(h.now.Load()+3600, 0)},
	}
	for _, m := range mods {
		m(&spec)
	}
	b, err := h.key.BuildOfflineBundle(spec)
	if err != nil {
		h.t.Fatalf("BuildOfflineBundle: %v", err)
	}
	return b
}

func longLived(s *tamgatest.OfflineBundleSpec) {
	s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0, 0), ExpiresAt: time.Unix(t0+1_000_000, 0)}
}

func (h *harness) install(mods ...func(*tamgatest.OfflineBundleSpec)) *tamga.VerifiedOffline {
	h.t.Helper()
	v, err := h.act.ImportBundle(h.bundle(h.request(tamga.OfflineActivate), mods...))
	if err != nil {
		h.t.Fatalf("install: %v", err)
	}
	return v
}

func (h *harness) other(mods ...func(*tamga.OfflineConfig)) *tamga.OfflineActivator {
	h.t.Helper()
	cfg := h.cfg
	for _, m := range mods {
		m(&cfg)
	}
	a, err := tamga.NewOfflineActivator(cfg)
	if err != nil {
		h.t.Fatal(err)
	}
	return a
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
}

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

func decodeRequest(t *testing.T, text string) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(text, "tor1."))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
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
	_, err = h.act.CreateRequest(tamga.OfflineActivate, tamga.OfflineMachineInfo{Name: strings.Repeat("x", 2000)})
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

func TestOffline_ARequestOfTheOtherKindReplacesThePendingOne(t *testing.T) {
	h := newHarness(t)
	h.install(longLived)
	renew := h.request(tamga.OfflineRenew)
	pending, err := h.act.PendingRequest()
	if err != nil || pending.Text != renew.Text || pending.Kind != tamga.OfflineRenew {
		t.Fatalf("pending = %+v, %v", pending, err)
	}
	activate := h.request(tamga.OfflineActivate)
	if activate.Text == renew.Text {
		t.Fatal("an activation request must replace a pending renewal")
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
		"nonce":  func(s *tamgatest.OfflineBundleSpec) { s.RequestNonce = "AAAA" },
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

func TestOffline_DeactivationReceipt(t *testing.T) {
	h := newHarness(t, func(c *tamga.OfflineConfig) { c.PageBaseURL = "https://c.example" })
	installed := h.install()
	receipt, err := h.act.CreateDeactivationReceipt()
	if err != nil {
		t.Fatal(err)
	}
	payload := decodeRequest(t, receipt.Text)
	if payload["kind"] != "deactivate" || payload["license_id"] != installed.Bundle.LicenseID ||
		payload["machine_id"] != installed.Bundle.MachineID || receipt.URL == "" {
		t.Fatalf("receipt payload = %v", payload)
	}
	if st, _ := h.act.Status(); st.State != tamga.OfflineTombstoned || !st.ReceiptOutstanding || st.PendingKind != "" {
		t.Fatalf("status = %+v", st)
	}
	_, err = h.act.VerifyInstalled()
	wantErr(t, err, tamga.ErrStateMissing)
	_, err = h.act.CreateRequest(tamga.OfflineRenew, tamga.OfflineMachineInfo{})
	wantErr(t, err, tamga.ErrStateMissing)
}

func TestOffline_TheReceiptIsDurableAndClearedOnlyOnRequest(t *testing.T) {
	h := newHarness(t)
	first := h.install()
	r1, err := h.act.CreateDeactivationReceipt()
	if err != nil {
		t.Fatal(err)
	}
	// With nothing installed, asking again shows the same receipt.
	h.now.Store(t0 + 77)
	again, err := h.act.CreateDeactivationReceipt()
	if err != nil || again.Text != r1.Text {
		t.Fatalf("a second receipt call with nothing installed must re-show the receipt: %v", err)
	}
	list, err := h.other().PendingReceipts()
	if err != nil || len(list) != 1 || list[0].Request.Text != r1.Text || list[0].JTI != first.Bundle.JTI ||
		list[0].LicenseID != first.Bundle.LicenseID || list[0].MachineID != first.Bundle.MachineID {
		t.Fatalf("PendingReceipts after restart = %+v, %v", list, err)
	}
	// A new activation neither clears nor replaces the receipt.
	if _, err = h.act.ImportBundle(h.bundle(h.request(tamga.OfflineActivate))); err != nil {
		t.Fatal(err)
	}
	if st, _ := h.act.Status(); !st.ReceiptOutstanding || st.State != tamga.OfflineInstalled {
		t.Fatalf("status after re-activation = %+v", st)
	}
	if err = h.act.ClearDeactivationReceipt("no-such-jti"); err != nil {
		t.Fatalf("clearing an unknown jti must be a no-op: %v", err)
	}
	if list, _ = h.act.PendingReceipts(); len(list) != 1 {
		t.Fatalf("an unknown jti cleared something: %+v", list)
	}
	if err = h.act.ClearDeactivationReceipt(first.Bundle.JTI); err != nil {
		t.Fatal(err)
	}
	if list, _ = h.act.PendingReceipts(); len(list) != 0 {
		t.Fatalf("receipt still listed after Clear: %+v", list)
	}
	if st, _ := h.act.Status(); st.ReceiptOutstanding {
		t.Fatal("the receipt is still outstanding after Clear")
	}
}

// The exact sequence of the review: the second deactivation must release the
// second bundle, not hand back the first receipt and leave bundle two installed.
func TestOffline_DeactivateActivateDeactivateYieldsTwoReceiptsAndNothingInstalled(t *testing.T) {
	h := newHarness(t)
	b1 := h.install()
	r1, err := h.act.CreateDeactivationReceipt()
	if err != nil {
		t.Fatal(err)
	}
	h.now.Store(t0 + 10)
	b2 := h.install(func(s *tamgatest.OfflineBundleSpec) {
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+10, 0), ExpiresAt: time.Unix(t0+9000, 0)}
	})
	if b1.Bundle.JTI == b2.Bundle.JTI {
		t.Fatal("test setup: the two bundles must differ")
	}
	h.now.Store(t0 + 20)
	r2, err := h.act.CreateDeactivationReceipt()
	if err != nil {
		t.Fatal(err)
	}
	if r2.Text == r1.Text {
		t.Fatal("the second deactivation returned the first receipt")
	}
	_, err = h.act.VerifyInstalled()
	wantErr(t, err, tamga.ErrStateMissing)
	list, err := h.act.PendingReceipts()
	if err != nil || len(list) != 2 || list[0].Request.Text != r1.Text || list[1].Request.Text != r2.Text ||
		list[0].JTI != b1.Bundle.JTI || list[1].JTI != b2.Bundle.JTI {
		t.Fatalf("receipts = %+v, %v", list, err)
	}
	// With nothing installed the most recent receipt is re-shown.
	again, err := h.act.CreateDeactivationReceipt()
	if err != nil || again.Text != r2.Text {
		t.Fatalf("re-show = %v", err)
	}
	// Clearing one leaves the other.
	if err = h.act.ClearDeactivationReceipt(b1.Bundle.JTI); err != nil {
		t.Fatal(err)
	}
	if list, _ = h.act.PendingReceipts(); len(list) != 1 || list[0].JTI != b2.Bundle.JTI {
		t.Fatalf("after clearing the first = %+v", list)
	}
}

func TestOffline_TheSeventeenthReceiptIsRefusedAndLeavesTheBundleInstalled(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 16; i++ {
		h.now.Store(t0 + int64(i)*10)
		h.install(func(s *tamgatest.OfflineBundleSpec) {
			s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+int64(i)*10, 0), ExpiresAt: time.Unix(t0+100_000, 0)}
		})
		if _, err := h.act.CreateDeactivationReceipt(); err != nil {
			t.Fatalf("receipt %d: %v", i+1, err)
		}
	}
	h.now.Store(t0 + 500)
	installed := h.install(func(s *tamgatest.OfflineBundleSpec) {
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+500, 0), ExpiresAt: time.Unix(t0+100_000, 0)}
	})
	_, err := h.act.CreateDeactivationReceipt()
	wantErr(t, err, tamga.ErrOfflineReceiptLimit)
	if _, err = h.act.VerifyInstalled(); err != nil {
		t.Fatalf("a refused receipt must leave the bundle installed: %v", err)
	}
	list, _ := h.act.PendingReceipts()
	if len(list) != 16 {
		t.Fatalf("%d receipts", len(list))
	}
	if err = h.act.ClearDeactivationReceipt(list[0].JTI); err != nil {
		t.Fatal(err)
	}
	if _, err = h.act.CreateDeactivationReceipt(); err != nil {
		t.Fatalf("after clearing one the next deactivation must work: %v", err)
	}
	_ = installed
}

func TestOffline_ADeactivatedBundleIsRevokedNotNoPending(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	b := h.bundle(req)
	if _, err := h.act.ImportBundle(b); err != nil {
		t.Fatal(err)
	}
	if _, err := h.act.CreateDeactivationReceipt(); err != nil {
		t.Fatal(err)
	}
	_, err := h.act.ImportBundle(b)
	wantErr(t, err, tamga.ErrOfflineBundleRevoked)
}

func TestOffline_DeactivatingDropsAPendingRenewal(t *testing.T) {
	h := newHarness(t)
	h.install(longLived)
	h.request(tamga.OfflineRenew)
	if _, err := h.act.CreateDeactivationReceipt(); err != nil {
		t.Fatal(err)
	}
	_, err := h.act.PendingRequest()
	wantErr(t, err, tamga.ErrOfflineNoPendingRequest)
}

func TestOffline_TombstonedBundleCannotComeBack(t *testing.T) {
	h := newHarness(t)
	first := h.install()
	if _, err := h.act.CreateDeactivationReceipt(); err != nil {
		t.Fatal(err)
	}
	req := h.request(tamga.OfflineActivate)
	_, err := h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) { s.Claims.ID = first.Bundle.JTI }))
	wantErr(t, err, tamga.ErrOfflineBundleRevoked)
	if _, err := h.act.ImportBundle(h.bundle(req)); err != nil {
		t.Fatalf("a fresh activation after deactivation: %v", err)
	}
}

func TestOffline_ReceiptStoresBeforeItReturns(t *testing.T) {
	h := newHarness(t)
	h.install()
	h.backend.failSave = errors.New("disk full")
	if _, err := h.act.CreateDeactivationReceipt(); err == nil {
		t.Fatal("receipt returned although the state could not be stored")
	}
	h.backend.failSave = nil
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatalf("a failed receipt must leave the licence installed: %v", err)
	}
}

func TestOffline_ClockRollback(t *testing.T) {
	h := newHarness(t)
	h.install()
	h.now.Store(t0 + 1000)
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}
	h.now.Store(t0 + 1000 - 300)
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatalf("exactly at the tolerance: %v", err)
	}
	h.now.Store(t0 + 1000 - 301)
	_, err := h.act.VerifyInstalled()
	wantErr(t, err, tamga.ErrClockRollback)
	_, err = h.act.TrustedNow()
	wantErr(t, err, tamga.ErrClockRollback)
	// Inside the tolerance the trusted time never goes backwards.
	h.now.Store(t0 + 1000 - 100)
	if n, nowErr := h.act.TrustedNow(); nowErr != nil || n != t0+1000 {
		t.Fatalf("TrustedNow = %d, %v; want %d", n, nowErr, t0+1000)
	}
	// A fresh process sees the same mark.
	_, err = h.other().VerifyInstalled()
	if err != nil {
		t.Fatalf("a new process inside the tolerance: %v", err)
	}
	h.now.Store(t0 + 1000 - 301)
	_, err = h.other().VerifyInstalled()
	wantErr(t, err, tamga.ErrClockRollback)
	if _, err := h.other().ImportBundle("x"); !errors.Is(err, tamga.ErrOfflineBundleInvalid) {
		t.Fatalf("import of garbage: %v", err)
	}
}

func TestOffline_ImportRecoversFromAStuckClockRollback(t *testing.T) {
	h := newHarness(t)
	h.install(longLived)
	h.now.Store(t0 + 5000)
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}
	// The system clock was once set far forward and is correct again.
	h.now.Store(t0 + 100)
	_, err := h.act.VerifyInstalled()
	wantErr(t, err, tamga.ErrClockRollback)

	req := h.request(tamga.OfflineRenew)
	renewal := h.bundle(req, func(s *tamgatest.OfflineBundleSpec) {
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+150, 0), ExpiresAt: time.Unix(t0+9000, 0)}
	})
	if _, err := h.act.ImportBundle(renewal); err != nil {
		t.Fatalf("an import must not be blocked by the stored time mark: %v", err)
	}
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatalf("after the import the device verifies again: %v", err)
	}
	if now, err := h.act.TrustedNow(); err != nil || now != t0+150 {
		t.Fatalf("trusted now = %d, %v; the mark must have been set to max(system, iat) = %d", now, err, t0+150)
	}
}

func TestOffline_ImportRefusesABundleIssuedAheadOfTheSystemClock(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	_, err := h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) {
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+61, 0), ExpiresAt: time.Unix(t0+9000, 0)}
	}))
	wantErr(t, err, tamga.ErrFileNotYetValid)
}

func TestOffline_VerifyInstalledRefusesABundleIssuedAheadOfTrustedTime(t *testing.T) {
	h := newHarness(t)
	h.now.Store(t0 + 1000)
	req := h.request(tamga.OfflineActivate)
	if _, err := h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) {
		// Only the bundle's own iat is late: the files inside predate it, so the
		// files' own validity check cannot be what rejects it.
		files := tamgatest.Claims{IssuedAt: time.Unix(t0, 0), ExpiresAt: time.Unix(t0+9000, 0)}
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+1000, 0), ExpiresAt: time.Unix(t0+9000, 0)}
		s.License.Claims, s.Machine.Claims = files, files
	})); err != nil {
		t.Fatal(err)
	}
	// A record whose time mark was edited to zero while the clock reads earlier
	// than the bundle's iat: only the iat check can notice that.
	tamga.RewriteOfflineState(t, h.act, func(m map[string]any) { m["high_water"] = float64(0) })
	h.now.Store(t0 + 100)
	_, err := h.other().VerifyInstalled()
	wantErr(t, err, tamga.ErrFileNotYetValid)
}

func TestOffline_RollbackToleranceField(t *testing.T) {
	for _, tc := range []struct {
		tol    time.Duration
		behind int64
		ok     bool
	}{{60 * time.Second, 60, true}, {60 * time.Second, 61, false}, {3600 * time.Second, 3600, true}, {3600 * time.Second, 3601, false}, {0, 300, true}, {0, 301, false}} {
		h := newHarness(t, func(c *tamga.OfflineConfig) { c.RollbackTolerance = tc.tol })
		h.install(longLived)
		h.now.Store(t0 + 10_000)
		if _, err := h.act.VerifyInstalled(); err != nil {
			t.Fatal(err)
		}
		h.now.Store(t0 + 10_000 - tc.behind)
		_, err := h.act.VerifyInstalled()
		if tc.ok == errors.Is(err, tamga.ErrClockRollback) {
			t.Errorf("tolerance %s, %d s behind: err = %v", tc.tol, tc.behind, err)
		}
	}
	for _, bad := range []time.Duration{-1, time.Second, 59 * time.Second, 3601 * time.Second} {
		cfg := newHarness(t).cfg
		cfg.RollbackTolerance = bad
		if _, err := tamga.NewOfflineActivator(cfg); !errors.Is(err, tamga.ErrOfflineConfig) {
			t.Errorf("tolerance %s accepted: %v", bad, err)
		}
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

func TestOffline_HighWaterIsWrittenAtMostOncePerMinute(t *testing.T) {
	h := newHarness(t)
	h.install()
	base := h.backend.stores.Load()
	for i := int64(1); i <= 59; i++ {
		h.now.Store(t0 + i)
		if _, err := h.act.VerifyInstalled(); err != nil {
			t.Fatal(err)
		}
	}
	if got := h.backend.stores.Load(); got != base {
		t.Fatalf("%d writes inside 59 s, want none", got-base)
	}
	h.now.Store(t0 + 60)
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}
	if got := h.backend.stores.Load(); got != base+1 {
		t.Fatalf("writes after 60 s = %d, want 1", got-base)
	}
	// The mark held in memory still protects between writes.
	h.now.Store(t0 + 60 + 50)
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}
	h.now.Store(t0 + 60 + 50 - 301)
	_, err := h.act.VerifyInstalled()
	wantErr(t, err, tamga.ErrClockRollback)
}

func TestOffline_FailedHighWaterWriteFailsClosed(t *testing.T) {
	h := newHarness(t)
	h.install()
	h.now.Store(t0 + 600)
	h.backend.failSave = errors.New("read-only file system")
	if _, err := h.act.VerifyInstalled(); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("err = %v", err)
	}
}

func flip(t *testing.T, b *countingBackend, at int) {
	t.Helper()
	data, found, _ := b.Load()
	if !found {
		t.Fatal("no record to damage")
	}
	data[at] ^= 0xff
	_ = b.MemoryStateBackend.Store(data)
}

func TestOffline_StateTamper(t *testing.T) {
	h := newHarness(t)
	h.install()
	pending := h.bundle(h.request(tamga.OfflineRenew), func(s *tamgatest.OfflineBundleSpec) {
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+10, 0), ExpiresAt: time.Unix(t0+3000, 0)}
	})
	flip(t, h.backend, 20)
	_, err := h.act.VerifyInstalled()
	wantErr(t, err, tamga.ErrStateTampered)
	_, err = h.act.Status()
	wantErr(t, err, tamga.ErrStateTampered)
	_, err = h.act.TrustedNow()
	wantErr(t, err, tamga.ErrStateTampered)
	_, err = h.act.CreateDeactivationReceipt()
	wantErr(t, err, tamga.ErrStateTampered)
	_, err = h.act.CreateRequest(tamga.OfflineRenew, tamga.OfflineMachineInfo{})
	wantErr(t, err, tamga.ErrStateTampered)
	_, err = h.act.ImportBundle(pending)
	wantErr(t, err, tamga.ErrStateTampered)
}

func TestOffline_RecoveryFromDamagedOrMissingStateIsANewActivation(t *testing.T) {
	h := newHarness(t)
	h.install()
	flip(t, h.backend, 20)
	req := h.request(tamga.OfflineActivate)
	if _, err := h.act.ImportBundle(h.bundle(req)); err != nil {
		t.Fatalf("recovery import: %v", err)
	}
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}

	h = newHarness(t)
	_, err := h.act.VerifyInstalled()
	wantErr(t, err, tamga.ErrStateMissing)
	if n, err := h.act.TrustedNow(); err != nil || n != t0 {
		t.Fatalf("TrustedNow without state = %d, %v", n, err)
	}
}

func TestOffline_BackendFailuresSurface(t *testing.T) {
	h := newHarness(t)
	h.backend.failLoad = errors.New("keychain locked")
	if _, err := h.act.CreateRequest(tamga.OfflineActivate, tamga.OfflineMachineInfo{}); err == nil || !strings.Contains(err.Error(), "keychain locked") {
		t.Fatalf("load failure: %v", err)
	}
	for name, call := range map[string]func() error{
		"status":  func() error { _, e := h.act.Status(); return e },
		"verify":  func() error { _, e := h.act.VerifyInstalled(); return e },
		"now":     func() error { _, e := h.act.TrustedNow(); return e },
		"receipt": func() error { _, e := h.act.CreateDeactivationReceipt(); return e },
	} {
		if err := call(); err == nil {
			t.Errorf("%s: load failure swallowed", name)
		}
	}
	h.backend.failLoad = nil
	h.backend.failSave = errors.New("disk full")
	if _, err := h.act.CreateRequest(tamga.OfflineActivate, tamga.OfflineMachineInfo{}); err == nil {
		t.Fatal("store failure swallowed")
	}
	h.backend.failSave = nil
	req := h.request(tamga.OfflineActivate)
	b := h.bundle(req)
	h.backend.failSave = errors.New("disk full")
	if _, err := h.act.ImportBundle(b); err == nil {
		t.Fatal("import reported success without storing")
	}
	h.backend.failSave = nil
	if _, err := h.act.ImportBundle(b); err != nil {
		t.Fatalf("retry after a failed store: %v", err)
	}
}

// mutate rebuilds a bundle with an edited signed payload, correctly signed.
func (h *harness) mutate(bundle string, edit func(payload map[string]any)) string {
	h.t.Helper()
	body := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(bundle), "-----BEGIN TAMGA OFFLINE BUNDLE-----"), "-----END TAMGA OFFLINE BUNDLE-----"))
	envJSON, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		h.t.Fatal(err)
	}
	var env struct{ Enc string }
	if err = json.Unmarshal(envJSON, &env); err != nil {
		h.t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(env.Enc)
	var payload map[string]any
	if err = json.Unmarshal(raw, &payload); err != nil {
		h.t.Fatal(err)
	}
	edit(payload)
	out, _ := json.Marshal(payload)
	signed, err := h.key.SignOfflineBundle(out)
	if err != nil {
		h.t.Fatal(err)
	}
	return signed
}

func attrs(p map[string]any) map[string]any {
	return p["data"].(map[string]any)["attributes"].(map[string]any)
}

func TestOffline_SignedButMalformedPayloads(t *testing.T) {
	cases := map[string]struct {
		edit func(map[string]any)
		want error
	}{
		"wrong type":    {func(p map[string]any) { p["data"].(map[string]any)["type"] = "licenses" }, tamga.ErrOfflineBundleInvalid},
		"deactivate":    {func(p map[string]any) { attrs(p)["kind"] = "deactivate" }, tamga.ErrOfflineBundleInvalid},
		"id is not jti": {func(p map[string]any) { p["data"].(map[string]any)["id"] = "other" }, tamga.ErrOfflineBundleInvalid},
		"no meta":       {func(p map[string]any) { delete(p, "meta") }, tamga.ErrOfflineBundleInvalid},
		"no machine":    {func(p map[string]any) { attrs(p)["machine_file"] = "" }, tamga.ErrOfflineBundleInvalid},
		"no nonce":      {func(p map[string]any) { delete(attrs(p), "request_nonce") }, tamga.ErrOfflineBundleInvalid},
		"exp dropped":   {func(p map[string]any) { delete(p["meta"].(map[string]any), "exp") }, tamga.ErrOfflineBundleInvalid},
		"exp changed":   {func(p map[string]any) { p["meta"].(map[string]any)["exp"] = float64(t0 + 5) }, tamga.ErrOfflineBundleInvalid},
		"machine id":    {func(p map[string]any) { attrs(p)["machine_id"] = otherUUID }, tamga.ErrOfflineBundleInvalid},
		"license id":    {func(p map[string]any) { attrs(p)["license_id"] = otherUUID }, tamga.ErrOfflineBundleInvalid},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			req := h.request(tamga.OfflineActivate)
			_, err := h.act.ImportBundle(h.mutate(h.bundle(req), c.edit))
			wantErr(t, err, c.want)
			if st, _ := h.act.Status(); st.State != tamga.OfflinePending {
				t.Fatalf("state after refusal = %+v", st)
			}
		})
	}
	t.Run("unknown members are tolerated", func(t *testing.T) {
		h := newHarness(t)
		req := h.request(tamga.OfflineActivate)
		b := h.mutate(h.bundle(req), func(p map[string]any) { p["extra"] = 1; attrs(p)["future"] = "x" })
		if _, err := h.act.ImportBundle(b); err != nil {
			t.Fatal(err)
		}
	})
}

func TestOffline_UnauthenticatedBundlesAreOneError(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	good := h.bundle(req)
	stranger := mustKey(t)
	foreign, err := stranger.BuildOfflineBundle(tamgatest.OfflineBundleSpec{Request: req.Text, Claims: tamgatest.Claims{IssuedAt: time.Unix(t0, 0)}})
	if err != nil {
		t.Fatal(err)
	}
	enc, sig := envelopeParts(t, good)
	wrongCtx, _ := h.key.Sign([]byte(enc), tamgatest.ContextLicenseFile)
	overOther, _ := h.key.Sign([]byte(enc+"A"), tamgatest.ContextOfflineBundle)
	b64 := base64.StdEncoding.EncodeToString
	wrap := func(enc, sig, alg string) string {
		s, err := tamgatest.WrapOfflineBundle(enc, sig, alg)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	badSig := []byte(sig)
	badSigRaw, _ := base64.StdEncoding.DecodeString(string(badSig))
	badSigRaw[100] ^= 1
	cases := map[string]string{
		"foreign key":        foreign,
		"wrong context":      wrap(enc, b64(wrongCtx), "base64+ml-dsa-87"),
		"signature of other": wrap(enc, b64(overOther), "base64+ml-dsa-87"),
		"flipped bit":        wrap(enc, b64(badSigRaw), "base64+ml-dsa-87"),
		"short signature":    wrap(enc, b64(badSigRaw[:100]), "base64+ml-dsa-87"),
		"not base64 sig":     wrap(enc, "!!!", "base64+ml-dsa-87"),
		"empty signature":    wrap(enc, "", "base64+ml-dsa-87"),
	}
	var first string
	for name, b := range cases {
		_, err := h.act.ImportBundle(b)
		wantErr(t, err, tamga.ErrOfflineBundleInvalid)
		if name == "foreign key" || name == "wrong context" || name == "flipped bit" {
			if first == "" {
				first = err.Error()
			} else if err.Error() != first {
				t.Errorf("%s gave %q, others gave %q: the verdicts must not differ", name, err.Error(), first)
			}
		}
	}
}

func envelopeParts(t *testing.T, bundle string) (enc, sig string) {
	t.Helper()
	body := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(bundle), "-----BEGIN TAMGA OFFLINE BUNDLE-----"), "-----END TAMGA OFFLINE BUNDLE-----"))
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		t.Fatal(err)
	}
	var env struct{ Enc, Sig string }
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	return env.Enc, env.Sig
}

func TestOffline_NothingInsideAnUnsignedBundleIsInspected(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	// A payload that would be ErrInvalidPayload if it were looked at, with no signature.
	enc := base64.StdEncoding.EncodeToString([]byte(`{"data":{"type":"x"},"meta":null}`))
	b, _ := tamgatest.WrapOfflineBundle(enc, "", "base64+ml-dsa-87")
	_, err := h.act.ImportBundle(b)
	wantErr(t, err, tamga.ErrOfflineBundleInvalid)
	if errors.Is(err, tamga.ErrInvalidPayload) || errors.Is(err, tamga.ErrMissingClaims) {
		t.Fatalf("the payload was inspected before the signature: %v", err)
	}
	_ = req
}

func TestOffline_MalformedEnvelopes(t *testing.T) {
	h := newHarness(t)
	h.request(tamga.OfflineActivate)
	good := h.bundle(h.request(tamga.OfflineActivate))
	enc, sig := envelopeParts(t, good)
	pem := func(body string) string {
		return "-----BEGIN TAMGA OFFLINE BUNDLE-----\n" + body + "\n-----END TAMGA OFFLINE BUNDLE-----\n"
	}
	jsn := func(s string) string { return pem(base64.StdEncoding.EncodeToString([]byte(s))) }
	wrongAlg, _ := tamgatest.WrapOfflineBundle(enc, sig, "aes-256-gcm+ml-dsa-87")
	v2Alg, _ := tamgatest.WrapOfflineBundle(enc, sig, "base64+ml-dsa-87+v2")
	cases := map[string]string{
		"empty":           "",
		"garbage":         "hello",
		"licence markers": strings.ReplaceAll(strings.ReplaceAll(good, "TAMGA OFFLINE BUNDLE", "LICENSE FILE"), "  ", " "),
		"no footer":       strings.Split(good, "-----END")[0],
		"body not base64": pem("%%%%"),
		"body not json":   jsn("not json"),
		"unknown member":  jsn(`{"enc":"a","sig":"b","alg":"base64+ml-dsa-87","x":1}`),
		"trailing data":   jsn(`{"enc":"a","sig":"b","alg":"base64+ml-dsa-87"} {}`),
		"missing alg":     jsn(`{"enc":"a","sig":"b"}`),
		"encrypted alg":   wrongAlg,
		"v2 alg":          v2Alg,
		"oversized":       pem(strings.Repeat("A", 2<<20)),
	}
	for name, b := range cases {
		_, err := h.act.ImportBundle(b)
		if !errors.Is(err, tamga.ErrOfflineBundleInvalid) {
			t.Errorf("%s: err = %v, want ErrOfflineBundleInvalid", name, err)
		}
	}
	if _, err := h.act.ImportBundle("  \n" + good + "\n  "); errors.Is(err, tamga.ErrOfflineBundleInvalid) {
		t.Fatalf("surrounding whitespace rejected: %v", err)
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
	raw, err := root.ReadFile("offline-state.bin")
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
	if _, err := os.Stat(filepath.Join(dir, "offline-state.bin")); err != nil {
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

func TestOffline_ConcurrentUseLeavesOneConsistentRecord(t *testing.T) {
	h := newHarness(t)
	h.install(longLived)
	const workers, rounds = 8, 5
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		texts = map[string]int{}
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < rounds; j++ {
				if _, err := h.act.VerifyInstalled(); err != nil {
					t.Error(err)
				}
				if _, err := h.act.Status(); err != nil {
					t.Error(err)
				}
				req, err := h.act.CreateRequest(tamga.OfflineRenew, tamga.OfflineMachineInfo{})
				if err != nil {
					t.Error(err)
					continue
				}
				mu.Lock()
				texts[req.Text]++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	// CreateRequest is idempotent while a request is pending, so exactly one
	// request came out of 40 racing calls.
	if len(texts) != 1 {
		t.Fatalf("%d different renewal requests came out of %d calls, want 1", len(texts), workers*rounds)
	}
	// The stored record is intact, still installed, with that one renewal pending.
	fresh := h.other()
	st, err := fresh.Status()
	if err != nil || st.State != tamga.OfflineInstalled || st.PendingKind != tamga.OfflineRenew {
		t.Fatalf("status after the race = %+v, %v", st, err)
	}
	pending, err := fresh.PendingRequest()
	if err != nil {
		t.Fatal(err)
	}
	if texts[pending.Text] != workers*rounds {
		t.Fatalf("the stored pending request is not the one every caller got")
	}
	if _, err := fresh.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}
	renewal := h.bundle(pending, func(s *tamgatest.OfflineBundleSpec) {
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+10, 0), ExpiresAt: time.Unix(t0+9000, 0)}
	})
	if _, err := fresh.ImportBundle(renewal); err != nil {
		t.Fatalf("the surviving request must be answerable: %v", err)
	}
}

func TestOffline_ConcurrentImportsOfOneBundleInstallItOnce(t *testing.T) {
	h := newHarness(t)
	b := h.bundle(h.request(tamga.OfflineActivate))
	var (
		wg     sync.WaitGroup
		wins   atomic.Int32
		stales atomic.Int32
	)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := h.act.ImportBundle(b)
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, tamga.ErrOfflineNoPendingRequest):
				stales.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || stales.Load() != 7 {
		t.Fatalf("%d imports succeeded and %d found nothing pending, want 1 and 7", wins.Load(), stales.Load())
	}
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}
}

func TestOffline_AnyDamagedByteOfTheStoredRecordIsTamperingForEveryOperation(t *testing.T) {
	h := newHarness(t)
	h.install()
	blob, _, _ := h.backend.Load()
	for name, at := range map[string]int{"nonce": 3, "ciphertext": 20, "tag": len(blob) - 3} {
		h2 := newHarness(t)
		h2.install()
		flip(t, h2.backend, at)
		for op, call := range map[string]func() error{
			"status": func() error { _, e := h2.act.Status(); return e },
			"verify": func() error { _, e := h2.act.VerifyInstalled(); return e },
			"now":    func() error { _, e := h2.act.TrustedNow(); return e },
			"renew":  func() error { _, e := h2.act.CreateRequest(tamga.OfflineRenew, tamga.OfflineMachineInfo{}); return e },
		} {
			if err := call(); !errors.Is(err, tamga.ErrStateTampered) {
				t.Errorf("%s byte, %s: err = %v, want ErrStateTampered", name, op, err)
			}
		}
	}
	// A record cut short is the same thing.
	short := newHarness(t)
	short.install()
	data, _, _ := short.backend.Load()
	if err := short.backend.MemoryStateBackend.Store(data[:len(data)/2]); err != nil {
		t.Fatal(err)
	}
	if _, err := short.act.VerifyInstalled(); !errors.Is(err, tamga.ErrStateTampered) {
		t.Fatalf("truncated record: %v", err)
	}
}

func TestOffline_ErrorsNeverCarryTheLicenseKey(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	for _, b := range []string{"junk", h.bundle(req, func(s *tamgatest.OfflineBundleSpec) { s.PlainFiles = true })} {
		_, err := h.act.ImportBundle(b)
		if err == nil || strings.Contains(fmt.Sprint(err), tamgatest.DefaultLicenseKey) {
			t.Fatalf("err = %v", err)
		}
	}
}

func TestOffline_EverythingBeforeTheSignatureIsOneOpaqueError(t *testing.T) {
	h := newHarness(t)
	good := h.bundle(h.request(tamga.OfflineActivate))
	enc, sig := envelopeParts(t, good)
	sigRaw, _ := base64.StdEncoding.DecodeString(sig)
	flipped := bytes.Clone(sigRaw)
	flipped[7] ^= 1
	wrap := func(enc, sig, alg string) string {
		s, _ := tamgatest.WrapOfflineBundle(enc, sig, alg)
		return s
	}
	pem := func(body string) string {
		return "-----BEGIN TAMGA OFFLINE BUNDLE-----\n" + body + "\n-----END TAMGA OFFLINE BUNDLE-----\n"
	}
	stranger, _ := mustKey(t).BuildOfflineBundle(tamgatest.OfflineBundleSpec{RequestNonce: "n", RequestDigest: "d"})
	cases := map[string]string{
		"empty":         "",
		"no markers":    "hello",
		"not base64":    pem("%%%%"),
		"not json":      pem(base64.StdEncoding.EncodeToString([]byte("x"))),
		"trailing":      pem(base64.StdEncoding.EncodeToString([]byte(`{"enc":"a","sig":"b","alg":"base64+ml-dsa-87"} 1`))),
		"oversized":     pem(strings.Repeat("A", 2<<20)),
		"wrong alg":     wrap(enc, sig, "aes-256-gcm+ml-dsa-87"),
		"short sig":     wrap(enc, base64.StdEncoding.EncodeToString(sigRaw[:9]), "base64+ml-dsa-87"),
		"sig not b64":   wrap(enc, "%%", "base64+ml-dsa-87"),
		"bad signature": wrap(enc, base64.StdEncoding.EncodeToString(flipped), "base64+ml-dsa-87"),
		"foreign key":   stranger,
	}
	for name, b := range cases {
		_, err := h.act.ImportBundle(b)
		if !errors.Is(err, tamga.ErrOfflineBundleInvalid) || err.Error() != tamga.ErrOfflineBundleInvalid.Error() {
			t.Errorf("%s: err = %q, want exactly the fixed ErrOfflineBundleInvalid message", name, err)
		}
	}
}

func TestOffline_EnvelopeAndPayloadToleranceForNewMembers(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	enc, sig := envelopeParts(t, h.bundle(req))
	raw, _ := json.Marshal(map[string]any{"enc": enc, "sig": sig, "alg": "base64+ml-dsa-87", "added_by_a_newer_server": 1})
	b := "-----BEGIN TAMGA OFFLINE BUNDLE-----\n" + base64.StdEncoding.EncodeToString(raw) + "\n-----END TAMGA OFFLINE BUNDLE-----\n"
	if _, err := h.act.ImportBundle(b); err != nil {
		t.Fatalf("an envelope with an unknown member: %v", err)
	}
}

func TestOffline_ActivationOverATamperedRecordStartsFromAnEmptyOne(t *testing.T) {
	h := newHarness(t)
	first := h.install()
	if _, err := h.act.CreateDeactivationReceipt(); err != nil {
		t.Fatal(err)
	}
	h.now.Store(t0 + 100)
	flip(t, h.backend, 20)
	// No other operation resets a damaged record by itself.
	if err := h.act.DiscardPending(); !errors.Is(err, tamga.ErrStateTampered) {
		t.Fatalf("DiscardPending over a damaged record = %v", err)
	}
	req := h.request(tamga.OfflineActivate)
	// The record is new: the revoked list is gone (documented as a mark reset),
	// so the deactivated bundle is no longer refused as revoked.
	_, err := h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) { s.Claims.ID = first.Bundle.JTI }))
	if errors.Is(err, tamga.ErrOfflineBundleRevoked) {
		t.Fatal("the revoked list survived a reset record")
	}
	if list, _ := h.act.PendingReceipts(); len(list) != 0 {
		t.Fatal("the receipts survived a reset record")
	}
}

func TestOffline_TheLicenseKeyNeverAppearsInAnyFormattedValueOrError(t *testing.T) {
	h := newHarness(t)
	h.install()
	key := tamgatest.DefaultLicenseKey
	values := map[string]any{
		"config":         h.cfg,
		"config pointer": &h.cfg,
		"activator":      h.act,
	}
	// Errors of every kind the activator returns.
	req := h.request(tamga.OfflineRenew)
	_, e1 := h.act.ImportBundle("garbage")
	_, e2 := h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) { s.Fingerprint = "someone-else" }))
	if err := h.act.DiscardPending(); err != nil {
		t.Fatal(err)
	}
	flip(t, h.backend, 20)
	_, e3 := h.act.VerifyInstalled()
	_, e4 := h.act.Status()
	_, e5 := tamga.NewOfflineActivator(tamga.OfflineConfig{LicenseKey: key})
	for i, e := range []error{e1, e2, e3, e4, e5} {
		values["error "+string(rune('0'+i))] = e
	}
	for name, v := range values {
		var buf bytes.Buffer
		slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "v", v)
		slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "v", v)
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d"} {
			fmt.Fprintf(&buf, verb, v)
		}
		if strings.Contains(buf.String(), key) || strings.Contains(buf.String(), tamgatest.DefaultFingerprint) {
			t.Errorf("%s leaks the licence key or fingerprint: %s", name, buf.String())
		}
	}
	if got := fmt.Sprintf("%+v", h.cfg); !strings.Contains(got, "[REDACTED]") || !strings.Contains(got, tamgatest.DefaultAccountID) {
		t.Errorf("redacted form = %s", got)
	}
}

func TestOffline_RedactedStructuredForms(t *testing.T) {
	h := newHarness(t)
	for name, v := range map[string]any{"config": h.cfg, "activator": h.act} {
		raw, err := json.Marshal(v)
		if err != nil || strings.Contains(string(raw), tamgatest.DefaultLicenseKey) || !strings.Contains(string(raw), "[REDACTED]") {
			t.Errorf("%s json = %s, %v", name, raw, err)
		}
		lv, ok := v.(slog.LogValuer)
		if !ok {
			t.Fatalf("%s is not a slog.LogValuer", name)
		}
		var buf bytes.Buffer
		slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", slog.Any("v", lv.LogValue()))
		if strings.Contains(buf.String(), tamgatest.DefaultLicenseKey) || !strings.Contains(buf.String(), "[REDACTED]") {
			t.Errorf("%s log value = %s", name, buf.String())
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

func TestOffline_TamperedRecoveryAlsoResetsTheInProcessTimeMark(t *testing.T) {
	h := newHarness(t)
	h.install(longLived)
	h.now.Store(t0 + 5000)
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}
	// The same process: the clock is wound back past the tolerance while the
	// record is damaged, then the customer re-activates.
	h.now.Store(t0 + 100)
	flip(t, h.backend, 20)
	req := h.request(tamga.OfflineActivate)
	if now, err := h.act.TrustedNow(); err != nil || now != t0+100 {
		t.Fatalf("after the reset, trusted now = %d, %v; the old in-process mark must be gone", now, err)
	}
	if _, err := h.act.ImportBundle(h.bundle(req)); err != nil {
		t.Fatalf("a bundle for the new request: %v", err)
	}
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatalf("verifying right after recovery: %v", err)
	}
}
