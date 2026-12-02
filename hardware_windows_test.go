//go:build windows

package tamga

import (
	"os"
	"testing"
)

// TestWindowsReaderAgainstTheRealMachine runs every Windows source on the
// machine the tests run on. Which sources a runner has differs (a VM may have
// no disk serial or only filler SMBIOS strings), so only the contract is
// asserted: a usable value has the right shape, a failure has a reason, and
// the machine GUID, which every Windows install has, is read.
func TestWindowsReaderAgainstTheRealMachine(t *testing.T) {
	r := windowsReader{}
	// On a GitHub-hosted windows-latest runner all five sources were observed
	// to read (CI log of the first run); there a failure is a regression.
	onHostedRunner := os.Getenv("GITHUB_ACTIONS") == "true"
	for _, src := range []Source{SourceSMBIOSSystemUUID, SourceSMBIOSSerial, SourceBootDiskSerial, SourcePermanentMAC, SourceOSMachineID} {
		value, f := r.read(src)
		if f.reason != "" {
			t.Logf("%s: %s (os code %d)", src, f.reason, f.osCode)
			if onHostedRunner {
				t.Errorf("%s: reason %q on a hosted runner, want a value", src, f.reason)
			}
			continue
		}
		t.Logf("%s: usable value of %d bytes", src, len(value))
		if value == "" || isPlaceholder(value) {
			t.Errorf("%s: usable result is empty or a placeholder", src)
		}
		again, _ := r.read(src)
		if again != value {
			t.Errorf("%s: two reads differ", src)
		}
	}
	if _, f := r.read(SourceOSMachineID); f.reason != "" {
		t.Errorf("os-machine-id: reason %q (os code %d); MachineGuid exists on every install", f.reason, f.osCode)
	}
	if v, f := r.read(SourceSMBIOSSystemUUID); f.reason == "" {
		if _, ok := normaliseUUID([]byte(v)); !ok {
			t.Errorf("smbios-system-uuid is not a lower-case UUID")
		}
	}
	if v, f := r.read(SourcePermanentMAC); f.reason == "" {
		if _, ok := normaliseMAC([]byte(v)); !ok || isUnusableMAC(v) {
			t.Errorf("permanent-mac is malformed or unusable")
		}
	}
	if _, f := r.read(SourcePlatformUUID); f.reason != ReasonNotOnThisPlatform {
		t.Errorf("platform-uuid: reason %q, want not-on-this-platform", f.reason)
	}
}
