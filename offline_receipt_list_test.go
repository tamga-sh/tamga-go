package tamga

import (
	"testing"
)

// GO-8: a receipt whose page URL cannot be built is still listed (without its
// URL) with its jti, so it can be delivered and cleared.
func TestPendingReceipts_AnUnusablePageURLDoesNotHideAnyReceipt(t *testing.T) {
	keys, err := NewSigningKeySetFromPublicKeys(loadSharedVectors(t).Key.PublicKeySPKIB64)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewOfflineActivator(OfflineConfig{
		AccountID: testAcct, ProductID: testProd, LicenseKey: "k", Fingerprint: CustomFingerprint("fp"),
		TrustedKeys: keys, State: &MemoryStateBackend{}, Clock: func() int64 { return 1_800_000_000 },
		PageBaseURL: "https://console.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.CreateRequest(OfflineActivate, OfflineMachineInfo{}); err != nil {
		t.Fatal(err)
	}
	RewriteOfflineState(t, a, func(m map[string]any) {
		m["receipts"] = []any{
			map[string]any{"jti": "j1", "text": "tor1.AAAA", "license_id": testLic, "machine_id": testMach, "created": 1_800_000_000},
			map[string]any{"jti": "j2", "text": "tor1.BBBB", "license_id": testLic, "machine_id": testMach, "created": 1_800_000_000},
		}
	})
	a.cfg.PageBaseURL = "ftp://not-a-page"
	list, err := a.PendingReceipts()
	if err != nil || len(list) != 2 || list[0].JTI != "j1" || list[1].JTI != "j2" ||
		list[0].Request.Text != "tor1.AAAA" || list[0].Request.URL != "" {
		t.Fatalf("PendingReceipts = %+v, %v", list, err)
	}
}
