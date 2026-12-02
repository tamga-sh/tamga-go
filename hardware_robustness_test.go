package tamga

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"
)

// writeTree writes files (relative path to content) below a fresh root.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// A host with hundreds of mounts has far more than 64 KiB of mountinfo; the
// root line may be anywhere, including the very end. A capped read would drop
// it and silently fall from boot-disk-serial to permanent-mac, giving one
// machine two fingerprints.
func TestMountinfoIsStreamedWithoutACap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake tree needs ':' in a file name")
	}
	var b strings.Builder
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&b, "%d 28 0:%d / /mnt/volume-%05d rw,relatime shared:%d - tmpfs tmpfs rw,size=1024k\n", 100+i, 100+i, i, i)
	}
	b.WriteString("28 1 8:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n")
	if b.Len() < 200*1024 {
		t.Fatalf("test input is only %d bytes", b.Len())
	}
	root := writeTree(t, map[string]string{
		"proc/self/mountinfo":               b.String(),
		"sys/devices/disk0/dev":             "8:0\n",
		"sys/devices/disk0/part1/dev":       "8:1\n",
		"sys/devices/disk0/part1/partition": "1\n",
		"run/udev/data/b8:0":                "E:ID_SERIAL_SHORT=BIG-MOUNTINFO-DISK\n",
	})
	if err := os.MkdirAll(filepath.Join(root, "sys", "dev", "block"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../devices/disk0/part1", filepath.Join(root, "sys", "dev", "block", "8:1")); err != nil {
		t.Fatal(err)
	}
	value, f := newSysfsReader(sysfsRootsUnder(root)).read(SourceBootDiskSerial)
	if f.reason != "" || value != "BIG-MOUNTINFO-DISK" {
		t.Fatalf("got (%q, reason %q), want the serial behind a %d-byte mountinfo", value, f.reason, b.Len())
	}
}

func TestOversizedSmallFileIsAnIOErrorNotATruncation(t *testing.T) {
	root := writeTree(t, map[string]string{
		"etc/machine-id": strings.Repeat("a", maxSysfsFile+1),
	})
	_, f := newSysfsReader(sysfsRootsUnder(root)).read(SourceOSMachineID)
	if f.reason != ReasonIOError {
		t.Fatalf("reason = %q, want io-error", f.reason)
	}
	root = writeTree(t, map[string]string{"etc/machine-id": strings.Repeat("a", maxSysfsFile)})
	if v, f := newSysfsReader(sysfsRootsUnder(root)).read(SourceOSMachineID); f.reason != "" && f.reason != ReasonPlaceholder {
		t.Fatalf("a file of exactly the limit: (%q, %q)", v, f.reason)
	}
}

func utf16le(units ...uint16) []byte {
	b := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(b[2*i:], u)
	}
	return b
}

func TestMachineGUIDFromUTF16(t *testing.T) {
	str := func(s string) []byte { return utf16le(utf16.Encode([]rune(s))...) }
	tests := []struct {
		name   string
		want   string
		raw    []byte
		wantOK bool
	}{
		{name: "plain", raw: str("6A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9"), want: "6a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9", wantOK: true},
		{name: "terminated", raw: append(str("ABC"), 0, 0), want: "abc", wantOK: true},
		{name: "several terminators", raw: append(str("ABC"), 0, 0, 0, 0), want: "abc", wantOK: true},
		{name: "surrounding whitespace", raw: str("  ABC \r\n"), want: "abc", wantOK: true},
		{name: "NUL inside is missing, never truncated", raw: append(append(str("ABC"), 0, 0), str("DEF")...), want: "", wantOK: false},
		{name: "empty", raw: nil, want: "", wantOK: false},
		{name: "only terminators", raw: utf16le(0, 0), want: "", wantOK: false},
		{name: "odd byte count", raw: []byte{'A', 0, 'B'}, want: "", wantOK: false},
		{name: "non-ASCII unit", raw: utf16le('A', 0x00e9), want: "", wantOK: false},
		{name: "surrogate pair", raw: utf16le(0xd83d, 0xde00), want: "", wantOK: false},
		{name: "control character", raw: utf16le('A', 0x07, 'B'), want: "", wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := machineGUIDFromUTF16(tt.raw)
			if got != tt.want || ok != tt.wantOK {
				t.Fatalf("got (%q, %v), want (%q, %v)", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

// Failure paths: tainted raw values (a recognisable word hidden in bytes the
// rules refuse) must yield only a reason, through the shared text path, the
// Windows buffer parsers, the SMBIOS walker, and the Detector's error, also
// when the error is wrapped.
func TestFailurePathsNeverCarryRawValues(t *testing.T) {
	const word = "RAWSECRETWORD"
	taint := word + "\x01tail"
	var failures []readFailure
	collect := func(_ string, f readFailure) { failures = append(failures, f) }

	collect(textSourceValue([]byte(taint), normaliseSerial))
	collect(textSourceValue([]byte(taint), normaliseMachineID))
	collect(textSourceValue([]byte(taint), normaliseUUID))
	collect(textSourceValue([]byte(taint), normaliseMAC))
	collect(textSourceValue(append(utf16le(utf16.Encode([]rune(word))...), 0, 0, 'X', 0), func(b []byte) (string, bool) { return machineGUIDFromUTF16(b) }))

	desc := make([]byte, storageDescriptorHeader)
	binary.LittleEndian.PutUint32(desc[storageSerialOffsetField:], storageDescriptorHeader)
	collect(parseStorageDescriptor(append(desc, []byte(taint+"\x00")...)))
	collect(parseStorageDescriptor(append(desc, []byte(word)...))) // unterminated
	collect(screen(word))                                          // not a placeholder: passes
	collect(screen("0"))                                           // placeholder

	tainted := smbiosTable(1, 0x1b, []byte{0, 0, 0, 0, 0, 0, 0, 1}, taint)
	res := parseSMBIOS(tainted, 2, 8)
	collect("", res.systemSerial.fail)
	collect("", res.systemUUID.fail)
	if res.systemSerial.fail.reason != ReasonMissing {
		t.Fatalf("the tainted serial was not refused: %+v", res.systemSerial)
	}

	for _, f := range failures {
		for _, out := range []string{fmt.Sprintf("%v", f), fmt.Sprintf("%+v", f), fmt.Sprintf("%#v", f)} {
			if strings.Contains(out, word) {
				t.Errorf("a failure printed the raw value: %s", out)
			}
		}
	}

	rd := &fakeReader{results: map[Source]fakeResult{}}
	for i, f := range failures {
		if f.reason != "" {
			rd.results[allSources[i%len(allSources)]] = fakeResult{fail: f}
		}
	}
	_, err := detectorWith(rd, allSources...).AllowOSInstallIDs(true).Detect()
	if err == nil {
		t.Fatal("expected a failure")
	}
	wrapped := fmt.Errorf("activation failed: %w", fmt.Errorf("detect: %w", err))
	for _, e := range []error{err, wrapped} {
		if out := formatEveryWay(e); strings.Contains(out, word) {
			t.Errorf("an error chain printed the raw value:\n%s", out)
		}
	}
	if !errors.Is(wrapped, ErrNoUsableSource) {
		t.Error("the wrapped error lost ErrNoUsableSource")
	}
}

// smbiosTable builds one structure of the given type whose formatted area is
// head (padded to length) followed by a one-string set.
func smbiosTable(typ byte, length int, head []byte, str string) []byte {
	area := make([]byte, length)
	area[0], area[1] = typ, byte(length)
	copy(area[4:], head)
	area[0x07] = 1
	out := append(area, []byte(str)...)
	return append(out, 0, 0, 127, 4, 0, 0, 0, 0)
}

// bootDiskTree is a minimal tree whose root filesystem is partition 8:1 of
// the NVMe-named disk, with the given mountinfo, udev file and NVMe serial.
func bootDiskTree(t *testing.T, mountinfo string, files map[string]string) sysfsReader {
	t.Helper()
	all := map[string]string{
		"proc/self/mountinfo":                         mountinfo,
		"sys/devices/nvme/nvme0/nvme0n1/dev":          "8:0\n",
		"sys/devices/nvme/nvme0/nvme0n1/p1/dev":       "8:1\n",
		"sys/devices/nvme/nvme0/nvme0n1/p1/partition": "1\n",
	}
	for k, v := range files {
		all[k] = v
	}
	root := writeTree(t, all)
	if err := os.MkdirAll(filepath.Join(root, "sys", "dev", "block"), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"8:0": "../../devices/nvme/nvme0/nvme0n1",
		"8:1": "../../devices/nvme/nvme0/nvme0n1/p1",
	} {
		if err := os.Symlink(target, filepath.Join(root, "sys", "dev", "block", name)); err != nil {
			t.Fatal(err)
		}
	}
	return newSysfsReader(sysfsRootsUnder(root))
}

func skipWithoutColonFiles(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake tree needs ':' in a file name")
	}
}

// mountinfo escapes only space, tab, newline and backslash, so a path may hold
// any other character, a no-break space included. Splitting fields on Unicode
// whitespace would tear that line apart and lose the root mount.
func TestMountinfoFieldsSplitOnASCIISpaceOnly(t *testing.T) {
	skipWithoutColonFiles(t)
	for _, sep := range []string{" ", " ", "\u0085", "\x0b", "\x0c"} {
		mi := "36 35 8:7 /a" + sep + "b /mnt/x" + sep + "y rw - ext4 /dev/sda7 rw\n" +
			"37 35 8:1 /a" + sep + "b / rw - ext4 /dev/sda1 rw\n"
		r := bootDiskTree(t, mi, map[string]string{"run/udev/data/b8:0": "E:ID_SERIAL_SHORT=UNICODE-PATH-DISK\n"})
		if value, f := r.read(SourceBootDiskSerial); f.reason != "" || value != "UNICODE-PATH-DISK" {
			t.Errorf("separator %U in a path: got (%q, %q), want the root line's disk", []rune(sep)[0], value, f.reason)
		}
	}
}

func TestValidMajMin(t *testing.T) {
	tests := map[string]bool{
		"8:1": true, "259:0": true, "0:0": true, "": false, ":": false, "8:": false, ":1": false,
		"8": false, "8:1:2": false, "-1:0": false, "8:-1": false, "a:1": false, "8:b": false,
		"../..:1": false, "8:1/..": false, "8 :1": false, "٣:1": false,
	}
	for in, want := range tests {
		if got := validMajMin(in); got != want {
			t.Errorf("validMajMin(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestBootDiskRejectsAnInvalidMajMinBeforeTouchingTheTree(t *testing.T) {
	skipWithoutColonFiles(t)
	const udev = "E:ID_SERIAL_SHORT=SHOULD-NOT-BE-READ\n"
	// mountinfo naming a traversal instead of maj:min
	r := bootDiskTree(t, "28 1 ../../etc:0 / / rw - ext4 /dev/root rw\n", map[string]string{"run/udev/data/b8:0": udev})
	if v, f := r.read(SourceBootDiskSerial); v != "" || f.reason != ReasonMissing {
		t.Errorf("traversal in mountinfo: got (%q, %q), want missing", v, f.reason)
	}
	// a disk whose dev file holds garbage
	r = bootDiskTree(t, "28 1 8:1 / / rw - ext4 /dev/root rw\n", map[string]string{
		"sys/devices/nvme/nvme0/nvme0n1/dev": "8:0/../../x\n", "run/udev/data/b8:0": udev,
	})
	if v, f := r.read(SourceBootDiskSerial); v != "" || f.reason != ReasonMissing {
		t.Errorf("garbage dev file: got (%q, %q), want missing", v, f.reason)
	}
}

// An unreadable udev file (here a directory in its place) is an existing
// candidate that failed; the ordered fallback still reaches the NVMe serial.
func TestUnreadableUdevFileFallsThroughToTheNVMeSerial(t *testing.T) {
	skipWithoutColonFiles(t)
	mi := "28 1 8:1 / / rw - ext4 /dev/root rw\n"
	files := map[string]string{"sys/class/nvme/nvme0/serial": "NVME-SERIAL-1\n"}
	r := bootDiskTree(t, mi, files)
	if err := os.MkdirAll(filepath.Join(r.roots.run, "udev", "data", "b8:0"), 0o750); err != nil {
		t.Fatal(err)
	}
	if v, f := r.read(SourceBootDiskSerial); f.reason != "" || v != "NVME-SERIAL-1" {
		t.Fatalf("got (%q, %q), want the NVMe serial", v, f.reason)
	}
	// With no NVMe serial the unreadable udev file's own reason is reported.
	r = bootDiskTree(t, mi, nil)
	if err := os.MkdirAll(filepath.Join(r.roots.run, "udev", "data", "b8:0"), 0o750); err != nil {
		t.Fatal(err)
	}
	if v, f := r.read(SourceBootDiskSerial); v != "" || f.reason != ReasonIOError {
		t.Fatalf("got (%q, %q), want io-error", v, f.reason)
	}
}

func TestStampedForCreateDoesNotMutateTheCallersMetadata(t *testing.T) {
	md := map[string]any{"env": "prod"}
	out, err := CreateMachineOptions{Fingerprint: "fp", Metadata: md}.stampedForCreate()
	if err != nil {
		t.Fatal(err)
	}
	if _, leaked := md["fingerprint"]; leaked || len(md) != 1 {
		t.Fatalf("the caller's map was modified: %v", md)
	}
	if out.Metadata["fingerprint"] == nil {
		t.Fatal("the stamp is missing from the copy")
	}
	hw := HardwareFingerprint{value: strings.Repeat("e", 64), source: SourcePermanentMAC, strength: StrengthHardwareWeak}
	with, err := CreateMachineOptions{Metadata: md}.WithFingerprint(hw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := with.stampedForCreate(); err != nil {
		t.Fatal(err)
	}
	if _, leaked := md["fingerprint"]; leaked {
		t.Fatalf("WithFingerprint/stampedForCreate modified the caller's map: %v", md)
	}
}

// The stamp belongs to the value it was made for: editing the options after
// WithFingerprint must not send a stamp for a different fingerprint.
func TestStampIsBoundToTheFingerprintItDescribes(t *testing.T) {
	hw := HardwareFingerprint{value: strings.Repeat("f", 64), source: SourceBootDiskSerial, strength: StrengthHardware}
	base, err := CreateMachineOptions{LicenseID: "lic"}.WithFingerprint(hw)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("changed fingerprint is refused", func(t *testing.T) {
		o := base
		o.Fingerprint = "totally-different"
		if _, err := o.stampedForCreate(); !errors.Is(err, ErrFingerprintInput) {
			t.Fatalf("err = %v, want ErrFingerprintInput", err)
		}
	})
	t.Run("forged metadata entry is refused", func(t *testing.T) {
		o := base
		o.Metadata = map[string]any{"fingerprint": map[string]any{"scheme": "tamga-hw-v1", "source": "smbios-system-uuid", "strength": "hardware"}}
		if _, err := o.stampedForCreate(); !errors.Is(err, ErrReservedMetadataKey) {
			t.Fatalf("err = %v, want ErrReservedMetadataKey", err)
		}
	})
	t.Run("dropped metadata gets the stamp back", func(t *testing.T) {
		o := base
		o.Metadata = nil
		out, err := o.stampedForCreate()
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(out.Metadata["fingerprint"], hw.Metadata()["fingerprint"]) {
			t.Fatalf("metadata = %v", out.Metadata)
		}
	})
	t.Run("added keys and an untouched stamp are fine", func(t *testing.T) {
		o := base
		o.Metadata = map[string]any{"fingerprint": base.Metadata["fingerprint"], "extra": 1}
		out, err := o.stampedForCreate()
		if err != nil || out.Metadata["extra"] != 1 {
			t.Fatalf("out = %v, err = %v", out.Metadata, err)
		}
	})
}

// restamped must work on a copy: a caller who dropped the entry from their own
// non-nil map must not find it written back into that map.
func TestRestampDoesNotWriteIntoTheCallersMetadataMap(t *testing.T) {
	c, bodies, _ := capturingClient(t)
	hw := HardwareFingerprint{value: strings.Repeat("a", 64), source: SourceBootDiskSerial, strength: StrengthHardware}
	opts, err := CreateMachineOptions{LicenseID: "lic", Metadata: map[string]any{"team": "x"}}.WithFingerprint(hw)
	if err != nil {
		t.Fatal(err)
	}
	delete(opts.Metadata, "fingerprint")
	callers := opts.Metadata
	if _, err := c.CreateMachine(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	if _, written := callers["fingerprint"]; written || len(callers) != 1 {
		t.Fatalf("the caller's map was written to: %v", callers)
	}
	if got := sentMetadata(t, (*bodies)[0]); !reflect.DeepEqual(got["fingerprint"], hw.Metadata()["fingerprint"]) || got["team"] != "x" {
		t.Fatalf("sent metadata = %v", got)
	}
}

// An unreadable (mode 000) udev file is an existing candidate that failed with
// permission-denied; with no NVMe serial behind it that is the reason reported.
func TestUnreadableUdevFileReportsPermissionDenied(t *testing.T) {
	skipWithoutColonFiles(t)
	if os.Geteuid() == 0 {
		t.Skip("root reads mode-000 files")
	}
	r := bootDiskTree(t, "28 1 8:1 / / rw - ext4 /dev/root rw\n", map[string]string{"run/udev/data/b8:0": "E:ID_SERIAL_SHORT=HIDDEN-SERIAL\n"})
	udev := filepath.Join(r.roots.run, "udev", "data", "b8:0")
	if err := os.Chmod(udev, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(udev, 0o600) })
	if v, f := r.read(SourceBootDiskSerial); v != "" || f.reason != ReasonPermissionDenied {
		t.Fatalf("got (%q, %q), want permission-denied", v, f.reason)
	}
	// With an NVMe serial behind it the fallback still reaches it.
	if err := os.MkdirAll(filepath.Join(r.roots.sys, "class", "nvme", "nvme0"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.roots.sys, "class", "nvme", "nvme0", "serial"), []byte("NVME-AFTER-DENIED\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, f := r.read(SourceBootDiskSerial); f.reason != "" || v != "NVME-AFTER-DENIED" {
		t.Fatalf("got (%q, %q), want the NVMe serial", v, f.reason)
	}
}
