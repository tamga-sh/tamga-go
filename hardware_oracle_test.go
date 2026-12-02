package tamga

import (
	"encoding/binary"
	"slices"
	"strings"
	"testing"
)

// The oracle below re-states the contract's rules for a storage descriptor
// (sections 3.3, 3.4, 3.5) independently of the code under test, so a test can
// derive what a correct implementation must answer for ANY descriptor, not
// only for the shapes a vector names. It is shared by the pure-buffer table
// test and the live Windows runner test.

// oraclePlaceholderStrings and oraclePlaceholderUUIDs are the contract's lists.
// TestOraclePlaceholderListsMatchTheVectors compares them with the frozen
// vectors' placeholders.json, so they cannot drift.
var (
	oraclePlaceholderStrings = []string{
		"none", "not specified", "not settable", "not applicable", "n/a",
		"default string", "to be filled by o.e.m.",
		"system serial number", "chassis serial number", "base board serial number",
		"0", "123456789", "0123456789",
	}
	oraclePlaceholderUUIDs = []string{
		"00000000-0000-0000-0000-000000000000",
		"ffffffff-ffff-ffff-ffff-ffffffffffff",
		"03000200-0400-0500-0006-000700080009",
		"00020003-0004-0005-0006-000700080009",
	}
)

// oracleIsPlaceholder: a listed string or UUID (ASCII case-insensitive, whole
// value), or one repeated character (case-sensitive, a single character counts).
func oracleIsPlaceholder(v string) bool {
	if v == "" {
		return false
	}
	var lower strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		lower.WriteByte(c)
	}
	l := lower.String()
	if slices.Contains(oraclePlaceholderStrings, l) || slices.Contains(oraclePlaceholderUUIDs, l) {
		return true
	}
	return strings.Count(v, v[:1]) == len(v)
}

type oracleOutcome int

const (
	outcomeValue oracleOutcome = iota
	outcomeMissing
	outcomePlaceholder
)

func (o oracleOutcome) String() string { return [...]string{"value", "missing", "placeholder"}[o] }

// oracleDescriptor is what a correct implementation answers for the bytes a
// STORAGE_DEVICE_DESCRIPTOR query returned: missing for a buffer under 36
// bytes, a SerialNumberOffset (u32 at byte 24) of 0, below 36 or not below the
// length, a string with no NUL before the end, a string blank after trimming
// the six ASCII whitespace bytes, or any byte outside 0x20-0x7E; placeholder
// for a listed value; otherwise the trimmed serial.
func oracleDescriptor(buf []byte) (oracleOutcome, string) {
	if len(buf) < 36 {
		return outcomeMissing, ""
	}
	off := uint64(binary.LittleEndian.Uint32(buf[24:]))
	if off < 36 || off >= uint64(len(buf)) {
		return outcomeMissing, ""
	}
	end := -1
	for i := int(off); i < len(buf); i++ {
		if buf[i] == 0 {
			end = i
			break
		}
	}
	if end < 0 {
		return outcomeMissing, ""
	}
	serial := strings.Trim(string(buf[off:end]), " \t\r\n\v\f")
	if serial == "" {
		return outcomeMissing, ""
	}
	for i := 0; i < len(serial); i++ {
		if serial[i] < 0x20 || serial[i] > 0x7e {
			return outcomeMissing, ""
		}
	}
	if oracleIsPlaceholder(serial) {
		return outcomePlaceholder, serial
	}
	return outcomeValue, serial
}

func TestOraclePlaceholderListsMatchTheVectors(t *testing.T) {
	var f struct {
		Lists struct {
			UUIDs   []string `json:"uuids"`
			Strings []string `json:"strings"`
		} `json:"lists"`
	}
	loadVectors(t, "placeholders.json", &f)
	if !slices.Equal(f.Lists.Strings, oraclePlaceholderStrings) {
		t.Errorf("oracle placeholder strings differ from the vectors:\n got %q\nwant %q", oraclePlaceholderStrings, f.Lists.Strings)
	}
	if !slices.Equal(f.Lists.UUIDs, oraclePlaceholderUUIDs) {
		t.Errorf("oracle placeholder UUIDs differ from the vectors:\n got %q\nwant %q", oraclePlaceholderUUIDs, f.Lists.UUIDs)
	}
}

// descriptorWith builds a descriptor buffer: a 36-byte header with the given
// SerialNumberOffset, then tail.
func descriptorWith(offset uint32, tail []byte) []byte {
	b := make([]byte, 36, 36+len(tail))
	binary.LittleEndian.PutUint32(b[24:], offset)
	return append(b, tail...)
}

// Every descriptor shape a runner VM or a driver could produce is answered the
// way the contract says, by the SDK parser and by the oracle alike; the
// expected class of each shape is also stated, so the oracle itself is pinned.
func TestStorageDescriptorShapesAgainstTheOracle(t *testing.T) {
	tests := []struct {
		name   string
		serial string
		buf    []byte
		want   oracleOutcome
	}{
		{name: "normal serial", buf: descriptorWith(36, []byte("WD-1234\x00")), want: outcomeValue, serial: "WD-1234"},
		{name: "serial after other strings", buf: descriptorWith(40, []byte("abcdSN-9\x00")), want: outcomeValue, serial: "SN-9"},
		{name: "surrounding ASCII whitespace is trimmed", buf: descriptorWith(36, []byte(" \t SN-7 \r\n\x00")), want: outcomeValue, serial: "SN-7"},
		{name: "case is kept", buf: descriptorWith(36, []byte("aBcD\x00")), want: outcomeValue, serial: "aBcD"},
		{name: "offset zero", buf: descriptorWith(0, []byte("WD-1234\x00")), want: outcomeMissing, serial: ""},
		{name: "offset 1 inside the header", buf: descriptorWith(1, []byte("WD-1234\x00")), want: outcomeMissing, serial: ""},
		{name: "offset 35 inside the header", buf: descriptorWith(35, []byte("WD-1234\x00")), want: outcomeMissing, serial: ""},
		{name: "offset equal to the length", buf: descriptorWith(43, []byte("WD-1234\x00")), want: outcomeMissing, serial: ""},
		{name: "offset past the length", buf: descriptorWith(9999, []byte("WD-1234\x00")), want: outcomeMissing, serial: ""},
		{name: "offset 0xffffffff", buf: descriptorWith(0xffffffff, []byte("WD-1234\x00")), want: outcomeMissing, serial: ""},
		{name: "no NUL terminator", buf: descriptorWith(36, []byte("WD-1234")), want: outcomeMissing, serial: ""},
		{name: "empty string", buf: descriptorWith(36, []byte("\x00")), want: outcomeMissing, serial: ""},
		{name: "spaces only", buf: descriptorWith(36, []byte("   \x00")), want: outcomeMissing, serial: ""},
		{name: "whitespace bytes only", buf: descriptorWith(36, []byte("\t\r\n\v\f\x00")), want: outcomeMissing, serial: ""},
		{name: "control byte inside", buf: descriptorWith(36, []byte("AB\x01CD\x00")), want: outcomeMissing, serial: ""},
		{name: "DEL inside", buf: descriptorWith(36, []byte("AB\x7fCD\x00")), want: outcomeMissing, serial: ""},
		{name: "non-ASCII byte", buf: descriptorWith(36, []byte("AB\xc3\xa9\x00")), want: outcomeMissing, serial: ""},
		{name: "invalid UTF-8", buf: descriptorWith(36, []byte("AB\xff\x00")), want: outcomeMissing, serial: ""},
		{name: "too short for a header", buf: make([]byte, 35), want: outcomeMissing, serial: ""},
		{name: "nil buffer", buf: nil, want: outcomeMissing, serial: ""},
		{name: "listed string", buf: descriptorWith(36, []byte("To Be Filled By O.E.M.\x00")), want: outcomePlaceholder, serial: "To Be Filled By O.E.M."},
		{name: "listed string after trimming", buf: descriptorWith(36, []byte("  NONE \x00")), want: outcomePlaceholder, serial: "NONE"},
		{name: "listed digits", buf: descriptorWith(36, []byte("0123456789\x00")), want: outcomePlaceholder, serial: "0123456789"},
		{name: "listed UUID as a serial", buf: descriptorWith(36, []byte("03000200-0400-0500-0006-000700080009\x00")), want: outcomePlaceholder, serial: "03000200-0400-0500-0006-000700080009"},
		{name: "all-zero UUID as a serial", buf: descriptorWith(36, []byte("00000000-0000-0000-0000-000000000000\x00")), want: outcomePlaceholder, serial: "00000000-0000-0000-0000-000000000000"},
		{name: "one repeated character", buf: descriptorWith(36, []byte("XXXXXXXX\x00")), want: outcomePlaceholder, serial: "XXXXXXXX"},
		{name: "a single character", buf: descriptorWith(36, []byte("Z\x00")), want: outcomePlaceholder, serial: "Z"},
		{name: "near miss is a value", buf: descriptorWith(36, []byte("Default string.\x00")), want: outcomeValue, serial: "Default string."},
		{name: "mixed repeated case is a value", buf: descriptorWith(36, []byte("aAaA\x00")), want: outcomeValue, serial: "aAaA"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotOutcome, gotSerial := oracleDescriptor(tt.buf)
			if gotOutcome != tt.want || gotSerial != tt.serial {
				t.Fatalf("oracle says (%s, %q), the case says (%s, %q)", gotOutcome, gotSerial, tt.want, tt.serial)
			}
			value, f := parseStorageDescriptor(tt.buf)
			switch tt.want {
			case outcomeValue:
				if f.reason != "" || value != tt.serial {
					t.Errorf("parser: (%q, %q), want value %q", value, f.reason, tt.serial)
				}
			case outcomeMissing:
				if f.reason != ReasonMissing || value != "" {
					t.Errorf("parser: (%q, %q), want missing", value, f.reason)
				}
			case outcomePlaceholder:
				if f.reason != ReasonPlaceholder || value != "" {
					t.Errorf("parser: (%q, %q), want placeholder", value, f.reason)
				}
			}
		})
	}
}

// Two extents on different disks: the lowest disk number wins whichever order
// they come in, compared as unsigned values. A single-extent host cannot tell
// a correct choice from a wrong one.
func TestLowestDiskNumberChoosesAmongSeveralExtents(t *testing.T) {
	extents := func(disks ...uint32) []byte {
		b := make([]byte, diskExtentsHeaderSize, diskExtentsHeaderSize+diskExtentSize*len(disks))
		binary.LittleEndian.PutUint32(b, uint32(len(disks)))
		for _, d := range disks {
			rec := make([]byte, diskExtentSize)
			binary.LittleEndian.PutUint32(rec, d)
			b = append(b, rec...)
		}
		return b
	}
	tests := []struct {
		name  string
		disks []uint32
		want  uint32
	}{
		{"lowest first", []uint32{2, 7}, 2},
		{"lowest last", []uint32{7, 2}, 2},
		{"lowest in the middle", []uint32{5, 1, 9}, 1},
		{"unsigned compare", []uint32{0xffffffff, 1}, 1},
		{"unsigned compare, high bit set", []uint32{0x80000000, 0x7fffffff}, 0x7fffffff},
		{"duplicates", []uint32{3, 3}, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, ok := lowestDiskNumber(extents(tt.disks...)); !ok || got != tt.want {
				t.Fatalf("got (%d, %v), want %d", got, ok, tt.want)
			}
		})
	}
}
