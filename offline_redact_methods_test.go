package tamga

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Every rendering method of the redacting types is called directly, because
// the Format method shadows GoString and String for fmt and would leave them
// unexercised: someone calling them by hand (a logger, a debugger) still gets
// no secret.
func TestRedactingTypes_EveryRenderingMethodHidesTheKey(t *testing.T) {
	const sentinel = "TAMGA-SECRET-LICENCE-KEY"
	keys, err := NewSigningKeySetFromPublicKeys(loadSharedVectors(t).Key.PublicKeySPKIB64)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewOfflineActivator(OfflineConfig{
		AccountID: testAcct, ProductID: testProd, LicenseKey: sentinel,
		Fingerprint: CustomFingerprint("fp"), TrustedKeys: keys, State: &MemoryStateBackend{},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := OfflineConfig{AccountID: testAcct, ProductID: testProd, LicenseKey: sentinel}
	text := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	rendered := map[string]string{
		"sentinel String":    secretString(sentinel).String(),
		"sentinel GoString":  secretString(sentinel).GoString(),
		"sentinel LogValue":  secretString(sentinel).LogValue().String(),
		"sentinel json":      text(secretString(sentinel)),
		"config String":      cfg.String(),
		"config GoString":    cfg.GoString(),
		"config LogValue":    cfg.LogValue().String(),
		"sealer String":      a.sealer.String(),
		"sealer GoString":    a.sealer.GoString(),
		"sealer %#v":         fmt.Sprintf("%#v", a.sealer),
		"activator String":   a.String(),
		"activator GoString": a.GoString(),
		"activator LogValue": a.LogValue().String(),
		"activator json":     text(a),
	}
	for name, got := range rendered {
		if strings.Contains(got, sentinel) {
			t.Errorf("%s leaks the licence key: %s", name, got)
		}
	}
}
