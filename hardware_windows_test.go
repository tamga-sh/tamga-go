//go:build windows

package tamga

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// TestWindowsReaderAgainstTheRealMachine runs every Windows source on the
// machine the tests run on. Which sources a machine has differs (a VM may have
// no disk serial or only filler SMBIOS strings), so only the contract is
// asserted: a usable value has the right shape, a failure has a reason, the
// machine GUID, which every Windows install has, is read, and on a GitHub-
// hosted runner the four sources observed to read there must still read.
// boot-disk-serial is asserted against structural facts instead, see
// TestWindowsBootDiskSerialMatchesTheDescriptor.
func TestWindowsReaderAgainstTheRealMachine(t *testing.T) {
	r := windowsReader{}
	onHostedRunner := os.Getenv("GITHUB_ACTIONS") == "true"
	mustRead := map[Source]bool{
		SourceSMBIOSSystemUUID: true, SourceSMBIOSSerial: true, SourcePermanentMAC: true, SourceOSMachineID: true,
	}
	for _, src := range []Source{SourceSMBIOSSystemUUID, SourceSMBIOSSerial, SourceBootDiskSerial, SourcePermanentMAC, SourceOSMachineID} {
		value, f := r.read(src)
		if f.reason != "" {
			t.Logf("%s: %s (os code %d)", src, f.reason, f.osCode)
			if onHostedRunner && mustRead[src] {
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

// diskFacts are structural, non-raw facts about the boot disk, gathered by the
// test's own native calls (none of the SDK's readers). They say why the SDK
// answered what it did: a disk that reports no serial has SerialNumberOffset 0.
// String prints numbers and the stage only; the serial bytes are compared and
// zeroed, never printed.
type diskFacts struct {
	stage                                                                     string
	drive                                                                     string
	serial                                                                    []byte
	disk, extentCount, descriptorBytes, descriptorSize, serialOffset, busType uint32
}

func (f diskFacts) String() string {
	return fmt.Sprintf("stage=%s drive=%s disk=%d extents=%d descriptorBytes=%d descriptorSize=%d serialOffset=%d busType=%d",
		f.stage, f.drive, f.disk, f.extentCount, f.descriptorBytes, f.descriptorSize, f.serialOffset, f.busType)
}

func ioctlNoAccess(t *testing.T, path string, code uint32, in []byte, outSize int) (out []byte, returned uint32, err error) {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	out = make([]byte, outSize)
	var inPtr *byte
	if len(in) > 0 {
		inPtr = &in[0]
	}
	err = windows.DeviceIoControl(h, code, inPtr, uint32(len(in)), &out[0], uint32(len(out)), &returned, nil)
	return out, returned, err
}

func windowsDiskFacts(t *testing.T) diskFacts {
	t.Helper()
	sysDir, err := windows.GetSystemDirectory()
	if err != nil || len(sysDir) < 2 {
		return diskFacts{stage: "no-system-directory"}
	}
	f := diskFacts{drive: sysDir[:2]}
	ext, n, err := ioctlNoAccess(t, `\\.\`+f.drive, 0x560000, nil, 8+24*64)
	if err != nil && err != windows.ERROR_MORE_DATA {
		f.stage = fmt.Sprintf("volume-ioctl-error-%d", uint32(err.(windows.Errno)))
		return f
	}
	f.extentCount = binary.LittleEndian.Uint32(ext)
	found := false
	for i := uint32(0); i < f.extentCount && 8+24*uint64(i+1) <= uint64(n); i++ {
		d := binary.LittleEndian.Uint32(ext[8+24*i:])
		if !found || d < f.disk {
			f.disk, found = d, true
		}
	}
	if !found {
		f.stage = "no-extents"
		return f
	}
	desc, n, err := ioctlNoAccess(t, fmt.Sprintf(`\\.\PhysicalDrive%d`, f.disk), 0x2d1400, make([]byte, 12), 4096)
	if err != nil {
		f.stage = fmt.Sprintf("descriptor-ioctl-error-%d", uint32(err.(windows.Errno)))
		return f
	}
	defer func() { clear(desc) }()
	f.descriptorBytes = n
	f.descriptorSize = binary.LittleEndian.Uint32(desc[4:])
	f.serialOffset = binary.LittleEndian.Uint32(desc[24:])
	f.busType = binary.LittleEndian.Uint32(desc[28:])
	switch {
	case f.serialOffset == 0:
		f.stage = "serial-offset-zero"
	case f.serialOffset < 36 || f.serialOffset >= n:
		f.stage = "offset-out-of-range"
	default:
		end := f.serialOffset
		for end < n && desc[end] != 0 {
			end++
		}
		if end >= n {
			f.stage = "unterminated"
			break
		}
		f.serial = append([]byte(nil), desc[f.serialOffset:end]...)
		f.stage = "present"
	}
	return f
}

// plainSerial is the contract's serial rule, written out again here so the
// check does not lean on the code under test: trim the six ASCII whitespace
// bytes, then printable ASCII only.
func plainSerial(b []byte) (string, bool) {
	s := strings.Trim(string(b), " \t\r\n\v\f")
	if s == "" {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return "", false
		}
	}
	return s, true
}

func listedPlaceholder(v string) bool {
	switch strings.ToLower(v) {
	case "none", "not specified", "not settable", "not applicable", "n/a", "default string",
		"to be filled by o.e.m.", "system serial number", "chassis serial number", "base board serial number",
		"0", "123456789", "0123456789":
		return true
	}
	return strings.Count(v, v[:1]) == len(v)
}

// TestWindowsBootDiskSerialMatchesTheDescriptor holds the SDK to what the
// disk really reports. A virtual disk may or may not carry a serial, so the
// answer is not fixed: it must be a value that is the hash of the serial the
// test's own query sees, or missing because that query shows
// SerialNumberOffset 0 (or a placeholder because it shows one). Anything else
// is a bug. Remaining limit: a wrong "missing" on a host whose disk reports
// offset 0 is invisible on that host.
func TestWindowsBootDiskSerialMatchesTheDescriptor(t *testing.T) {
	const ns = "123e4567-e89b-42d3-a456-426614174000"
	detect := func() (HardwareFingerprint, Reason) {
		fp, err := NewDetector(ns).WithSources(SourceBootDiskSerial).Detect()
		if err == nil {
			return fp, ""
		}
		none, ok := err.(*NoUsableSourceError)
		if !ok || len(none.Tried) != 1 {
			t.Fatalf("unexpected error shape: %v", err)
		}
		return HardwareFingerprint{}, none.Tried[0].Reason
	}

	before := windowsDiskFacts(t)
	defer clear(before.serial)
	t.Logf("windows boot disk facts: %s", before)
	fp, reason := detect()
	serial, usable := plainSerial(before.serial)

	switch reason {
	case "":
		if before.stage != "present" || !usable || listedPlaceholder(serial) {
			t.Fatalf("boot-disk-serial was read but the descriptor shows stage=%s usable=%v", before.stage, usable)
		}
		want, err := CanonicalFingerprint(
			FingerprintComponent{Label: "scheme", Value: "tamga-hw-v1"},
			FingerprintComponent{Label: "ns", Value: ns},
			FingerprintComponent{Label: "source", Value: "boot-disk-serial"},
			FingerprintComponent{Label: "value", Value: serial},
		)
		if err != nil {
			t.Fatal(err)
		}
		if fp.Value() != want {
			t.Fatal("the SDK's boot-disk-serial fingerprint is not the hash of the serial the descriptor holds")
		}
	case ReasonMissing:
		if before.stage != "serial-offset-zero" {
			t.Fatalf("boot-disk-serial is missing but the descriptor stage is %s, not serial-offset-zero", before.stage)
		}
	case ReasonPlaceholder:
		if before.stage != "present" || !usable || !listedPlaceholder(serial) {
			t.Fatalf("boot-disk-serial is a placeholder but the descriptor shows stage=%s", before.stage)
		}
	default:
		t.Fatalf("boot-disk-serial answered %q, which no disk state explains (facts: %s)", reason, before)
	}

	// One machine must not flip within a process: repeated reads give one
	// answer, and the facts do not change.
	for i := 0; i < 50; i++ {
		again, againReason := detect()
		if againReason != reason || again != fp {
			t.Fatalf("read %d of boot-disk-serial differs from the first", i+2)
		}
	}
	after := windowsDiskFacts(t)
	defer clear(after.serial)
	if after.String() != before.String() {
		t.Fatalf("the boot disk facts changed within one process:\n before %s\n after  %s", before, after)
	}
}
