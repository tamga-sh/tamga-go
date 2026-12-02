package tamga

import "bytes"

// Text rules are ASCII-only and byte-based on purpose: a language's default
// trim, lower-case or digit test can be Unicode- or locale-aware, and eight
// SDKs must agree byte for byte. Nothing here uses strings.TrimSpace,
// strings.ToLower, unicode.* or a regular expression.

const asciiSpace = " \t\r\n\v\f"

func trimASCII(b []byte) []byte { return bytes.Trim(b, asciiSpace) }

// plainText trims b and reports whether what is left is usable text: not
// empty and made only of bytes 0x20-0x7E.
func plainText(b []byte) ([]byte, bool) {
	t := trimASCII(b)
	if len(t) == 0 {
		return nil, false
	}
	for _, c := range t {
		if c < 0x20 || c > 0x7e {
			return nil, false
		}
	}
	return t, true
}

// normaliseSerial trims ASCII whitespace and keeps the case. Anything empty
// or outside 0x20-0x7E is not a value.
func normaliseSerial(raw []byte) (string, bool) {
	t, ok := plainText(raw)
	return string(t), ok
}

// normaliseMachineID is normaliseSerial plus an ASCII-only lower-casing.
func normaliseMachineID(raw []byte) (string, bool) {
	t, ok := plainText(raw)
	if !ok {
		return "", false
	}
	out := make([]byte, len(t))
	for i, c := range t {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return string(out), true
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func lowerHex(c byte) byte {
	if c >= 'A' && c <= 'F' {
		return c + 'a' - 'A'
	}
	return c
}

// normaliseUUID parses sysfs or IOKit text: trimmed, exactly 8-4-4-4-12 ASCII
// hex digits, emitted in lower case.
func normaliseUUID(raw []byte) (string, bool) {
	t := trimASCII(raw)
	if len(t) != 36 {
		return "", false
	}
	out := make([]byte, 36)
	for i, c := range t {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return "", false
			}
			out[i] = c
		default:
			if !isHexDigit(c) {
				return "", false
			}
			out[i] = lowerHex(c)
		}
	}
	return string(out), true
}

// uuidFromSMBIOSBytes renders the 16 UUID bytes of an SMBIOS type-1
// structure. From SMBIOS 2.6 on the first three fields are little-endian, so
// bytes 0-3, 4-5 and 6-7 are swapped; the tuple (major, minor) is compared as
// a whole, so 3.0 swaps too. Anything but 16 bytes is not a value.
func uuidFromSMBIOSBytes(b []byte, major, minor int) (string, bool) {
	if len(b) != 16 {
		return "", false
	}
	var u [16]byte
	copy(u[:], b)
	if major > 2 || (major == 2 && minor >= 6) {
		u[0], u[1], u[2], u[3] = u[3], u[2], u[1], u[0]
		u[4], u[5] = u[5], u[4]
		u[6], u[7] = u[7], u[6]
	}
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 36)
	for i, c := range u {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out = append(out, '-')
		}
		out = append(out, digits[c>>4], digits[c&0xf])
	}
	return string(out), true
}

func macFromBytes(b []byte) (string, bool) {
	if len(b) != 6 {
		return "", false
	}
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 17)
	for i, c := range b {
		if i > 0 {
			out = append(out, ':')
		}
		out = append(out, digits[c>>4], digits[c&0xf])
	}
	return string(out), true
}

// normaliseMAC parses sysfs text: trimmed, six groups of two ASCII hex digits
// separated by ':', emitted in lower case.
func normaliseMAC(raw []byte) (string, bool) {
	t := trimASCII(raw)
	if len(t) != 17 {
		return "", false
	}
	out := make([]byte, 17)
	for i, c := range t {
		if i%3 == 2 {
			if c != ':' {
				return "", false
			}
			out[i] = c
			continue
		}
		if !isHexDigit(c) {
			return "", false
		}
		out[i] = lowerHex(c)
	}
	return string(out), true
}

func isUnusableMAC(mac string) bool {
	return mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff"
}

// Placeholder values that identify no machine. The canonical list lives in
// the vectors (testdata/hardware-vectors/placeholders.json); a test compares
// these tables with it.
var (
	placeholderUUIDs = []string{
		"00000000-0000-0000-0000-000000000000",
		"ffffffff-ffff-ffff-ffff-ffffffffffff",
		"03000200-0400-0500-0006-000700080009",
		"00020003-0004-0005-0006-000700080009",
	}
	placeholderStrings = []string{
		"none", "not specified", "not settable", "not applicable", "n/a",
		"default string", "to be filled by o.e.m.",
		"system serial number", "chassis serial number", "base board serial number",
		"0", "123456789", "0123456789",
	}
)

// isPlaceholder judges a normalised value as a whole. The listed strings and
// UUIDs match ASCII case-insensitively and exactly (no substring or
// punctuation tolerance); a value made of one repeated character, a single
// character included, is a placeholder too, compared case-sensitively.
func isPlaceholder(value string) bool {
	if value == "" {
		return false
	}
	folded := asciiLower(value)
	for _, p := range placeholderStrings {
		if folded == p {
			return true
		}
	}
	for _, p := range placeholderUUIDs {
		if folded == p {
			return true
		}
	}
	for i := 1; i < len(value); i++ {
		if value[i] != value[0] {
			return false
		}
	}
	return true
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// smbiosField is one extracted SMBIOS value after the whole pipeline (walk,
// normalise, placeholder gate): a value, or a failure whose reason is
// missing or placeholder.
type smbiosField struct {
	value string
	fail  readFailure
}

type smbiosResult struct {
	systemUUID, systemSerial, boardSerial smbiosField
}

const (
	smbiosHeaderLen     = 4
	smbiosTypeSystem    = 1
	smbiosTypeBaseboard = 2
	smbiosTypeEnd       = 127
	smbiosUUIDOffset    = 0x08
	smbiosUUIDMinLen    = 0x18
	smbiosSerialOffset  = 0x07
	smbiosSerialMinLen  = 0x08
	rawSMBIOSHeaderLen  = 8
)

func missingField() smbiosField { return smbiosField{fail: fail(ReasonMissing)} }

func gatedField(value string, ok bool) smbiosField {
	if !ok {
		return missingField()
	}
	if isPlaceholder(value) {
		return smbiosField{fail: fail(ReasonPlaceholder)}
	}
	return smbiosField{value: value}
}

// parseRawSMBIOS parses the buffer GetSystemFirmwareTable('RSMB') returns:
// byte 1 major, byte 2 minor, bytes 4-7 the little-endian length of the table
// that follows. The table is bounded by that length, clamped to the bytes
// present; bytes beyond it are never read.
func parseRawSMBIOS(raw []byte) smbiosResult {
	if len(raw) < rawSMBIOSHeaderLen {
		return smbiosResult{missingField(), missingField(), missingField()}
	}
	length := uint64(raw[4]) | uint64(raw[5])<<8 | uint64(raw[6])<<16 | uint64(raw[7])<<24
	table := raw[rawSMBIOSHeaderLen:]
	if length < uint64(len(table)) {
		table = table[:length]
	}
	return parseSMBIOS(table, int(raw[1]), int(raw[2]))
}

// parseSMBIOS walks an SMBIOS structure table and returns the system UUID,
// the system serial and the baseboard serial. The first type-1 and the first
// type-2 structure are used with no fall-through to later ones. The walk
// stops at type 127, at a structure shorter than its own header, and at a
// structure whose formatted area or string set runs past the table; such a
// structure is truncated and gives no value. Every offset is bounds-checked
// against the table: arbitrary input never panics.
func parseSMBIOS(table []byte, major, minor int) smbiosResult {
	res := smbiosResult{missingField(), missingField(), missingField()}
	seenSystem, seenBoard := false, false
	for off := 0; off+smbiosHeaderLen <= len(table); {
		typ, length := table[off], int(table[off+1])
		if typ == smbiosTypeEnd || length < smbiosHeaderLen {
			return res
		}
		end := off + length
		if end > len(table) {
			return res
		}
		strings, next, ok := smbiosStrings(table, end)
		if !ok {
			return res
		}
		area := table[off:end]
		switch {
		case typ == smbiosTypeSystem && !seenSystem:
			seenSystem = true
			res.systemUUID = smbiosUUID(area, major, minor)
			res.systemSerial = smbiosSerial(area, strings)
		case typ == smbiosTypeBaseboard && !seenBoard:
			seenBoard = true
			res.boardSerial = smbiosSerial(area, strings)
		}
		if seenSystem && seenBoard {
			return res
		}
		off = next
	}
	return res
}

// smbiosStrings splits the string set that starts at p. The set ends at the
// first double NUL (an empty set is two NULs); next is the offset just past
// it. ok is false when no double NUL lies inside the table.
func smbiosStrings(table []byte, p int) (set [][]byte, next int, ok bool) {
	for q := p; q+1 < len(table); q++ {
		if table[q] == 0 && table[q+1] == 0 {
			if q > p {
				set = bytes.Split(table[p:q], []byte{0})
			}
			return set, q + 2, true
		}
	}
	return nil, 0, false
}

func smbiosUUID(area []byte, major, minor int) smbiosField {
	if len(area) < smbiosUUIDMinLen {
		return missingField()
	}
	value, ok := uuidFromSMBIOSBytes(area[smbiosUUIDOffset:smbiosUUIDOffset+16], major, minor)
	return gatedField(value, ok)
}

func smbiosSerial(area []byte, set [][]byte) smbiosField {
	if len(area) < smbiosSerialMinLen {
		return missingField()
	}
	idx := int(area[smbiosSerialOffset])
	if idx == 0 || idx > len(set) {
		return missingField()
	}
	value, ok := normaliseSerial(set[idx-1])
	return gatedField(value, ok)
}

// keyedValue is one udev property: whether its key is present, and the raw
// bytes after the first '='.
type keyedValue struct {
	value   []byte
	present bool
}

// udevKeys extracts ID_SERIAL_SHORT and ID_SCSI_SERIAL from the text of
// /run/udev/data/b<maj>:<min>. Lines end at LF only; a line counts only if it
// starts exactly with "E:"; keys match exactly; for a repeated key the first
// line wins. The file is never decoded as a whole.
func udevKeys(text []byte) (short, scsi keyedValue) {
	for _, line := range bytes.Split(text, []byte{'\n'}) {
		rest, ok := bytes.CutPrefix(line, []byte("E:"))
		if !ok {
			continue
		}
		key, value, ok := bytes.Cut(rest, []byte{'='})
		if !ok {
			continue
		}
		switch string(key) {
		case "ID_SERIAL_SHORT":
			if !short.present {
				short = keyedValue{value: value, present: true}
			}
		case "ID_SCSI_SERIAL":
			if !scsi.present {
				scsi = keyedValue{value: value, present: true}
			}
		}
	}
	return short, scsi
}

// keyedCandidate turns a udev property into an ordered-fallback candidate: an
// absent key is skipped, an unusable value is missing.
func keyedCandidate(kv keyedValue) candidate {
	return func() (string, readFailure) {
		if !kv.present {
			return "", absent()
		}
		value, ok := normaliseSerial(kv.value)
		if !ok {
			return "", fail(ReasonMissing)
		}
		return value, readFailure{}
	}
}

// parseUdevSerial returns the disk serial in udev data, or the reason there
// is none.
func parseUdevSerial(text []byte) (string, Reason) {
	short, scsi := udevKeys(text)
	value, f := firstUsable(keyedCandidate(short), keyedCandidate(scsi))
	return value, f.reason
}
