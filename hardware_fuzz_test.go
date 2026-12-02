package tamga

import (
	"testing"
)

// The parsers below take bytes from firmware, the kernel or a driver and must
// never trust a length or an offset in them. The fuzz targets run their seed
// corpus (every vector input) as ordinary tests; CI also runs each for a short
// time. The invariant is the contract's: any input yields, per field, either a
// printable usable value or the reason missing/placeholder, and never a panic.

func checkSMBIOSInvariants(t *testing.T, res smbiosResult) {
	t.Helper()
	for name, f := range map[string]smbiosField{
		"system_uuid": res.systemUUID, "system_serial": res.systemSerial, "board_serial": res.boardSerial,
	} {
		if f.fail.reason != "" {
			if f.value != "" || (f.fail.reason != ReasonMissing && f.fail.reason != ReasonPlaceholder) {
				t.Fatalf("%s: value %q with reason %q", name, f.value, f.fail.reason)
			}
			continue
		}
		if f.value == "" || isPlaceholder(f.value) {
			t.Fatalf("%s: usable result %q is empty or a placeholder", name, f.value)
		}
		for i := 0; i < len(f.value); i++ {
			if f.value[i] < 0x20 || f.value[i] > 0x7e {
				t.Fatalf("%s: value has byte %#x outside 0x20-0x7e", name, f.value[i])
			}
		}
	}
	if u := res.systemUUID.value; u != "" {
		if _, ok := normaliseUUID([]byte(u)); !ok || u != asciiLower(u) {
			t.Fatalf("system_uuid %q is not lower-case 8-4-4-4-12", u)
		}
	}
}

func FuzzParseSMBIOS(f *testing.F) {
	var tables struct {
		Cases []struct {
			TableHex string `json:"table_hex"`
			Version  [2]int `json:"version"`
		} `json:"cases"`
	}
	loadVectors(f, "smbios.json", &tables)
	for _, c := range tables.Cases {
		f.Add(mustHex(f, c.TableHex), uint8(c.Version[0]), uint8(c.Version[1]))
	}
	var raws struct {
		Cases []struct {
			RawHex string `json:"raw_hex"`
		} `json:"cases"`
	}
	loadVectors(f, "smbios-raw.json", &raws)
	for _, c := range raws.Cases {
		raw := mustHex(f, c.RawHex)
		if len(raw) >= rawSMBIOSHeaderLen {
			f.Add(raw[rawSMBIOSHeaderLen:], raw[1], raw[2])
		}
		f.Add(raw, uint8(0), uint8(0))
	}
	f.Fuzz(func(t *testing.T, data []byte, major, minor uint8) {
		checkSMBIOSInvariants(t, parseSMBIOS(data, int(major), int(minor)))
		checkSMBIOSInvariants(t, parseRawSMBIOS(data))
		// Every prefix is a truncated table and must behave too.
		for i := 0; i < len(data) && i < 64; i++ {
			checkSMBIOSInvariants(t, parseSMBIOS(data[:i], int(major), int(minor)))
		}
	})
}

func FuzzParseUdev(f *testing.F) {
	var udev struct {
		Cases []struct {
			Text    *string `json:"text"`
			TextHex *string `json:"text_hex"`
		} `json:"cases"`
	}
	loadVectors(f, "linux-udev.json", &udev)
	for _, c := range udev.Cases {
		if c.Text != nil {
			f.Add([]byte(*c.Text))
		} else if c.TextHex != nil {
			f.Add(mustHex(f, *c.TextHex))
		}
	}
	f.Fuzz(func(t *testing.T, text []byte) {
		value, reason := parseUdevSerial(text)
		if reason != "" && (value != "" || (reason != ReasonMissing && reason != ReasonPlaceholder)) {
			t.Fatalf("value %q with reason %q", value, reason)
		}
		if reason == "" {
			if value == "" || isPlaceholder(value) {
				t.Fatalf("usable result %q is empty or a placeholder", value)
			}
			for i := 0; i < len(value); i++ {
				if value[i] < 0x20 || value[i] > 0x7e {
					t.Fatalf("usable result has byte %#x outside 0x20-0x7e", value[i])
				}
			}
		}
	})
}

func FuzzWindowsBuffers(f *testing.F) {
	var w struct {
		Descriptors []struct {
			BufferHex string `json:"buffer_hex"`
		} `json:"storage_descriptors"`
		Extents []struct {
			BufferHex string `json:"buffer_hex"`
		} `json:"disk_extents"`
	}
	loadVectors(f, "windows-buffers.json", &w)
	for _, c := range w.Descriptors {
		f.Add(mustHex(f, c.BufferHex))
	}
	for _, c := range w.Extents {
		f.Add(mustHex(f, c.BufferHex))
	}
	f.Fuzz(func(t *testing.T, buf []byte) {
		if value, fl := parseStorageDescriptor(buf); fl.reason != "" && value != "" {
			t.Fatalf("value %q with reason %q", value, fl.reason)
		}
		lowestDiskNumber(buf)
		storageDescriptorSize(buf)
	})
}
