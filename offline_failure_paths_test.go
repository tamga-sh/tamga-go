package tamga_test

// Failure paths of the public OfflineActivator API: a backend that cannot read
// or write, a damaged record, and a record forged to an impossible shape.

import (
	"errors"
	"testing"

	tamga "github.com/tamga-sh/tamga-go"
	"github.com/tamga-sh/tamga-go/tamgatest"
)

func TestOffline_EveryCallSurfacesAFailingBackendLoad(t *testing.T) {
	h := newHarness(t)
	h.install()
	renewal := h.bundle(h.request(tamga.OfflineRenew), func(s *tamgatest.OfflineBundleSpec) { s.Kind = "renew" })
	boom := errors.New("disk gone")
	h.backend.failLoad = boom
	calls := map[string]func() error{
		"Status":                    func() error { _, err := h.act.Status(); return err },
		"PendingRequest":            func() error { _, err := h.act.PendingRequest(); return err },
		"DiscardPending":            h.act.DiscardPending,
		"PendingReceipts":           func() error { _, err := h.act.PendingReceipts(); return err },
		"ClearDeactivationReceipt":  func() error { return h.act.ClearDeactivationReceipt("j") },
		"CreateDeactivationReceipt": func() error { _, err := h.act.CreateDeactivationReceipt(); return err },
		"TrustedNow":                func() error { _, err := h.act.TrustedNow(); return err },
		"VerifyInstalled":           func() error { _, err := h.act.VerifyInstalled(); return err },
		"ImportBundle":              func() error { _, err := h.act.ImportBundle(renewal); return err },
		"CreateRequest renew": func() error {
			_, err := h.act.CreateRequest(tamga.OfflineRenew, tamga.OfflineMachineInfo{})
			return err
		},
		"CreateRequest activate": func() error {
			_, err := h.act.CreateRequest(tamga.OfflineActivate, tamga.OfflineMachineInfo{})
			return err
		},
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, boom) {
			t.Errorf("%s with a failing Load = %v, want the backend error", name, err)
		}
	}
}

func TestOffline_AReceiptThatCannotBeStoredFailsTheCall(t *testing.T) {
	boom := errors.New("read-only")
	h := newHarness(t)
	h.install()
	if _, err := h.act.CreateDeactivationReceipt(); err != nil {
		t.Fatal(err)
	}
	h.now.Store(t0 + 8*24*3600) // the receipt is stale and must be re-stored when shown
	h.backend.failSave = boom
	if _, err := h.act.PendingReceipts(); !errors.Is(err, boom) {
		t.Fatalf("PendingReceipts = %v, want the store error", err)
	}
	if _, err := h.act.CreateDeactivationReceipt(); !errors.Is(err, boom) {
		t.Fatalf("CreateDeactivationReceipt = %v, want the store error", err)
	}
	h.backend.failSave = nil
	if err := h.act.ClearDeactivationReceipt("nope"); err != nil {
		t.Fatal(err)
	}
}

func TestOffline_ForgedButSealedRecordsAreRefusedOrAnswered(t *testing.T) {
	t.Run("a renewal pending with nothing installed", func(t *testing.T) {
		h := newHarness(t)
		h.install()
		req := h.request(tamga.OfflineRenew)
		b := h.bundle(req, longLived, func(s *tamgatest.OfflineBundleSpec) { s.Kind = "renew" })
		tamga.RewriteOfflineState(t, h.act, func(m map[string]any) { delete(m, "installed") })
		_, err := h.act.ImportBundle(b)
		wantErr(t, err, tamga.ErrStateMissing)
	})
	t.Run("an installed bundle that is no longer a bundle", func(t *testing.T) {
		h := newHarness(t)
		h.install()
		tamga.RewriteOfflineState(t, h.act, func(m map[string]any) { m["installed"].(map[string]any)["bundle"] = "junk" })
		_, err := h.act.VerifyInstalled()
		wantErr(t, err, tamga.ErrOfflineBundleInvalid)
	})
	t.Run("more receipts than the limit", func(t *testing.T) {
		h := newHarness(t)
		h.install()
		tamga.RewriteOfflineState(t, h.act, func(m map[string]any) {
			var many []any
			for range 17 {
				many = append(many, map[string]any{"jti": "j", "text": "tor1.AA", "license_id": "l", "machine_id": "m", "created": t0})
			}
			m["receipts"] = many
		})
		_, err := h.act.Status()
		wantErr(t, err, tamga.ErrStateTampered)
	})
}

func TestOffline_AnActivatorWithoutAClockUsesTheSystemClock(t *testing.T) {
	h := newHarness(t)
	a := h.other(func(c *tamga.OfflineConfig) { c.Clock = nil; c.State = &tamga.MemoryStateBackend{} })
	now, err := a.TrustedNow()
	if err != nil || now < 1_700_000_000 {
		t.Fatalf("TrustedNow = %d, %v", now, err)
	}
}
