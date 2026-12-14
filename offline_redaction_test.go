package tamga_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	tamga "github.com/tamga-sh/tamga-go"
	"github.com/tamga-sh/tamga-go/tamgatest"
)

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
