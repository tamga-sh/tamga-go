package tamga

import "encoding/binary"

// The functions in this file parse the byte buffers the Windows disk and
// adapter APIs fill in. They touch no OS API, so they are built and tested
// on every platform; hardware_windows.go is the only caller.

const (
	// VOLUME_DISK_EXTENTS: a uint32 count, 4 bytes of padding, then
	// DISK_EXTENT records of {DiskNumber uint32, pad uint32, StartingOffset
	// int64, ExtentLength int64}.
	diskExtentsHeaderSize = 8
	diskExtentSize        = 24
	// STORAGE_DEVICE_DESCRIPTOR.SerialNumberOffset lives at byte 24.
	storageSerialOffsetField = 24
	storageDescriptorMinSize = storageSerialOffsetField + 4
)

// lowestDiskNumber returns the smallest DiskNumber among the extents in a
// VOLUME_DISK_EXTENTS buffer. ok is false when the buffer holds no complete
// extent; a count larger than the buffer is clamped to what fits.
func lowestDiskNumber(buf []byte) (n uint32, ok bool) {
	if len(buf) < diskExtentsHeaderSize {
		return 0, false
	}
	count := uint64(binary.LittleEndian.Uint32(buf))
	fit := uint64(len(buf)-diskExtentsHeaderSize) / diskExtentSize
	count = min(count, fit)
	for i := range count {
		off := diskExtentsHeaderSize + int(i)*diskExtentSize
		disk := binary.LittleEndian.Uint32(buf[off:])
		if !ok || disk < n {
			n, ok = disk, true
		}
	}
	return n, ok
}

// storageDescriptorSerial extracts the NUL-terminated serial string from a
// STORAGE_DEVICE_DESCRIPTOR buffer. A zero offset, an offset outside the
// buffer or a string with no terminator all report ok = false.
func storageDescriptorSerial(buf []byte) (serial []byte, ok bool) {
	if len(buf) < storageDescriptorMinSize {
		return nil, false
	}
	off := uint64(binary.LittleEndian.Uint32(buf[storageSerialOffsetField:]))
	if off == 0 || off >= uint64(len(buf)) {
		return nil, false
	}
	for i := int(off); i < len(buf); i++ {
		if buf[i] == 0 {
			if i == int(off) {
				return nil, false
			}
			return buf[off:i], true
		}
	}
	return nil, false
}

// storageDescriptorSize returns the Size field of a descriptor header, used
// to retry with a buffer big enough for the whole descriptor.
func storageDescriptorSize(buf []byte) uint32 {
	if len(buf) < 8 {
		return 0
	}
	return binary.LittleEndian.Uint32(buf[4:])
}
