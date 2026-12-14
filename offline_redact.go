package tamga

import (
	"encoding/json"
	"fmt"
	"log/slog"
)

// The licence key opens the bundle and seals the state, so it must not leak
// through a log line, a %v of a config someone dumps while debugging, or a
// structured logger. OfflineConfig, *OfflineActivator and the state sealer
// therefore print a fixed redacted form under every fmt verb (Format wins over
// String, so %v, %+v, %#v, %s and %q all agree) and under log/slog (LogValue).
// Fingerprint and key are both left out; ids are not secret.

const redactedKey = "[REDACTED]"

// String implements fmt.Stringer without the licence key or the fingerprint.
func (c OfflineConfig) String() string {
	return fmt.Sprintf("tamga.OfflineConfig{AccountID: %s, ProductID: %s, LicenseID: %s, LicenseKey: %s}",
		c.AccountID, c.ProductID, c.LicenseID, redactedKey)
}

// GoString implements fmt.GoStringer.
func (c OfflineConfig) GoString() string { return c.String() }

// Format implements fmt.Formatter so that no verb can reach the fields.
func (c OfflineConfig) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, c.String()) }

// LogValue implements slog.LogValuer.
func (c OfflineConfig) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("account_id", c.AccountID),
		slog.String("product_id", c.ProductID),
		slog.String("license_id", c.LicenseID),
		slog.String("license_key", redactedKey),
	)
}

// MarshalJSON implements json.Marshaler so encoding a config (a debug dump, a
// struct log field) cannot carry the key either.
func (c OfflineConfig) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]string{
		"account_id": c.AccountID, "product_id": c.ProductID,
		"license_id": c.LicenseID, "license_key": redactedKey,
	})
}

// String implements fmt.Stringer without the licence key.
func (a *OfflineActivator) String() string {
	if a == nil {
		return "tamga.OfflineActivator(nil)"
	}
	return fmt.Sprintf("tamga.OfflineActivator{AccountID: %s, ProductID: %s, LicenseKey: %s}",
		a.cfg.AccountID, a.cfg.ProductID, redactedKey)
}

// GoString implements fmt.GoStringer.
func (a *OfflineActivator) GoString() string { return a.String() }

// Format implements fmt.Formatter.
func (a *OfflineActivator) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, a.String()) }

// MarshalJSON implements json.Marshaler.
func (a *OfflineActivator) MarshalJSON() ([]byte, error) {
	if a == nil {
		return []byte("null"), nil
	}
	return a.cfg.MarshalJSON()
}

// LogValue implements slog.LogValuer.
func (a *OfflineActivator) LogValue() slog.Value {
	if a == nil {
		return slog.StringValue("tamga.OfflineActivator(nil)")
	}
	return slog.GroupValue(
		slog.String("account_id", a.cfg.AccountID),
		slog.String("product_id", a.cfg.ProductID),
		slog.String("license_key", redactedKey),
	)
}

// String implements fmt.Stringer; the sealer holds the licence key.
func (z offlineStateSealer) String() string { return "tamga.offlineStateSealer{" + redactedKey + "}" }

// GoString implements fmt.GoStringer.
func (z offlineStateSealer) GoString() string { return z.String() }

// Format implements fmt.Formatter.
func (z offlineStateSealer) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, z.String()) }
