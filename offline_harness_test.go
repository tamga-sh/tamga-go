package tamga_test

// End-to-end tests of OfflineActivator through its public API. Bundles come
// from tamgatest (a stand-in for the server); the shared-vector and
// server-minted bundle tests are in offline_vectors_test.go.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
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

func flip(t *testing.T, b *countingBackend, at int) {
	t.Helper()
	data, found, _ := b.Load()
	if !found {
		t.Fatal("no record to damage")
	}
	data[at] ^= 0xff
	_ = b.MemoryStateBackend.Store(data)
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
