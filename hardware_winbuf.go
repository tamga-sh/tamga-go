package tamga

import (
	"bytes"
	"encoding/binary"
	"slices"
)

// The functions in this file parse the byte buffers the Windows disk and
// adapter APIs fill in, and choose among adapters. They touch no OS API, so
// they are built and tested on every platform; hardware_windows.go is the
// only caller.

const (
	// VOLUME_DISK_EXTENTS: a u32 count, 4 bytes of padding, then DISK_EXTENT
	// records whose first u32 is the disk number, 24 bytes each.
	diskExtentsHeaderSize = 8
	diskExtentSize        = 24
	// STORAGE_DEVICE_DESCRIPTOR has a 36-byte header; SerialNumberOffset is
	// the u32 at byte 24.
	storageDescriptorHeader  = 36
	storageSerialOffsetField = 24
)

// lowestDiskNumber returns the smallest disk number, compared unsigned, among
// the counted extents of a VOLUME_DISK_EXTENTS buffer. A count of 0, or a
// count whose records do not fit in the buffer, reports ok = false; the
// product is computed in 64 bits, so no count can overflow it.
func lowestDiskNumber(buf []byte) (n uint32, ok bool) {
	if len(buf) < diskExtentsHeaderSize {
		return 0, false
	}
	count := uint64(binary.LittleEndian.Uint32(buf))
	if count == 0 || diskExtentsHeaderSize+diskExtentSize*count > uint64(len(buf)) {
		return 0, false
	}
	for i := range int(count) {
		disk := binary.LittleEndian.Uint32(buf[diskExtentsHeaderSize+i*diskExtentSize:])
		if !ok || disk < n {
			n, ok = disk, true
		}
	}
	return n, ok
}

// parseStorageDescriptor returns the normalised, placeholder-gated serial of
// a STORAGE_DEVICE_DESCRIPTOR buffer. An offset of 0, below the 36-byte
// header, or not below the buffer length is missing, as is a string with no
// NUL before the end. The descriptor's Size field is not consulted.
func parseStorageDescriptor(buf []byte) (string, readFailure) {
	if len(buf) < storageDescriptorHeader {
		return "", fail(ReasonMissing)
	}
	off := uint64(binary.LittleEndian.Uint32(buf[storageSerialOffsetField:]))
	if off < storageDescriptorHeader || off >= uint64(len(buf)) {
		return "", fail(ReasonMissing)
	}
	str := buf[off:]
	end := bytes.IndexByte(str, 0)
	if end < 0 {
		return "", fail(ReasonMissing)
	}
	value, ok := normaliseSerial(str[:end])
	if !ok {
		return "", fail(ReasonMissing)
	}
	return screen(value)
}

// storageDescriptorSize returns the Size field of a descriptor header, used
// only to retry the query with a buffer big enough for the whole descriptor.
func storageDescriptorSize(buf []byte) uint32 {
	if len(buf) < 8 {
		return 0
	}
	return binary.LittleEndian.Uint32(buf[4:])
}

const (
	ifTypeEthernet = 6
	ifType80211    = 71
)

// adapterInfo is what the selection needs from one IP_ADAPTER_ADDRESSES
// record.
type adapterInfo struct {
	name   string // AdapterName, a GUID string
	mac    []byte // PhysicalAddress[:PhysicalAddressLength]
	ifType uint32
}

// selectAdapterMAC keeps Ethernet and IEEE 802.11 adapters with a six-byte
// address that is neither all-zero nor broadcast, orders them by AdapterName
// bytewise (never by IfIndex, which changes across reboots) and returns the
// first one's MAC. Virtual Ethernet adapters report IfType 6 and may be
// selected.
func selectAdapterMAC(adapters []adapterInfo) (string, readFailure) {
	var kept []adapterInfo
	for _, a := range adapters {
		if a.ifType != ifTypeEthernet && a.ifType != ifType80211 {
			continue
		}
		if mac, ok := macFromBytes(a.mac); !ok || isUnusableMAC(mac) {
			continue
		}
		kept = append(kept, a)
	}
	if len(kept) == 0 {
		return "", fail(ReasonMissing)
	}
	slices.SortStableFunc(kept, func(x, y adapterInfo) int { return bytes.Compare([]byte(x.name), []byte(y.name)) })
	mac, _ := macFromBytes(kept[0].mac)
	return mac, readFailure{}
}

// machineGUIDFromUTF16 decodes the raw bytes of the MachineGuid registry value
// (REG_SZ, UTF-16LE, usually NUL-terminated). Trailing NULs are terminators;
// a NUL anywhere else, an odd byte count, or any code unit above 0x7F makes
// the value missing, so nothing is truncated at a NUL and no raw character
// can reach an error. The units are then judged like any text source.
func machineGUIDFromUTF16(raw []byte) (string, bool) {
	if len(raw)%2 != 0 {
		return "", false
	}
	units := raw
	for len(units) >= 2 && units[len(units)-2] == 0 && units[len(units)-1] == 0 {
		units = units[:len(units)-2]
	}
	text := make([]byte, 0, len(units)/2)
	defer func() { wipe(text) }()
	for i := 0; i < len(units); i += 2 {
		if units[i+1] != 0 || units[i] > 0x7f {
			return "", false
		}
		text = append(text, units[i])
	}
	return normaliseMachineID(text)
}
