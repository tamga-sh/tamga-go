//go:build darwin && !ios

package tamga

import "testing"

// TestDarwinReaderReadsIOKit exercises the real IOKit binding. A real Mac
// always has an IOPlatformUUID; a CI virtual machine may lack the serial, so
// only the shape of what is returned is asserted, never a value.
func TestDarwinReaderReadsIOKit(t *testing.T) {
	r := darwinReader{}
	uuid, f := r.read(SourcePlatformUUID)
	if f.reason != "" {
		t.Fatalf("platform-uuid: reason %q (os code %d); every macOS machine has IOPlatformUUID", f.reason, f.osCode)
	}
	if _, ok := normaliseUUID([]byte(uuid)); !ok {
		t.Fatalf("platform-uuid is not a lower-case UUID (length %d)", len(uuid))
	}
	serial, f := r.read(SourceSMBIOSSerial)
	if f.reason != "" {
		t.Logf("smbios-serial: %s (os code %d)", f.reason, f.osCode)
	} else {
		t.Logf("smbios-serial: usable value of %d bytes", len(serial))
		if serial == "" || isPlaceholder(serial) {
			t.Fatalf("smbios-serial returned an unusable value")
		}
	}
	t.Logf("platform-uuid: usable value of %d bytes", len(uuid))
	for _, src := range []Source{SourceBootDiskSerial, SourcePermanentMAC, SourceOSMachineID, SourceSMBIOSSystemUUID} {
		if _, f := r.read(src); f.reason != ReasonNotOnThisPlatform {
			t.Errorf("%s: reason %q, want not-on-this-platform", src, f.reason)
		}
	}
	again, _ := r.read(SourcePlatformUUID)
	if again != uuid {
		t.Error("two reads of platform-uuid differ")
	}
}
