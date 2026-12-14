package tamga

import (
	"errors"
	"strings"
	"testing"
)

func TestFingerprintParts_CarryTheProvenanceOnlineActivationSends(t *testing.T) {
	hw := HardwareFingerprint{value: strings.Repeat("c", 64), source: SourceBootDiskSerial, strength: StrengthHardware}
	value, scheme, source, err := fingerprintParts(hw)
	if err != nil || value != hw.Value() || scheme != HardwareFingerprintScheme || source != string(SourceBootDiskSerial) {
		t.Fatalf("hardware parts = %q %q %q %v", value, scheme, source, err)
	}
	value, scheme, source, err = fingerprintParts(CustomFingerprint("abc"))
	if err != nil || value != "abc" || scheme != "custom" || source != "" {
		t.Fatalf("custom parts = %q %q %q %v", value, scheme, source, err)
	}
	if _, _, _, err := fingerprintParts(CustomFingerprint("")); !errors.Is(err, ErrOfflineConfig) {
		t.Fatalf("empty custom fingerprint: %v", err)
	}
}
