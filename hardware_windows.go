//go:build windows

package tamga

import (
	"errors"
	"slices"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// This file is the only place that calls Windows APIs for fingerprint
// detection. Every call goes through x/sys/windows or a lazily bound
// kernel32 procedure; no process is started and no PATH lookup happens.

const (
	maxRegistryValue = 4096
	// maxFirmwareTable bounds the SMBIOS table; real ones are tens of KiB.
	maxFirmwareTable = 16 << 20
	// maxStorageDescriptor bounds the retry size of the storage query.
	maxStorageDescriptor = 1 << 20
)

const (
	firmwareSigRSMB = 0x52534D42 // 'RSMB'

	ioctlVolumeGetVolumeDiskExtents = 0x00560000
	ioctlStorageQueryProperty       = 0x002D1400

	storageDeviceProperty = 0
	propertyStandardQuery = 0

	// GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER.
	// GAA_FLAG_SKIP_UNICAST and GAA_FLAG_INCLUDE_ALL_INTERFACES stay unset.
	adapterSkipFlags = 0x2 | 0x4 | 0x8

	// MachineGuid is read from the 64-bit registry view so a 32-bit process
	// sees the same value.
	cryptoKeyPath = `SOFTWARE\Microsoft\Cryptography`
)

var procGetSystemFirmwareTable = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemFirmwareTable")

type windowsReader struct{}

func platformReader() (hardwareReader, platformSpec) {
	return windowsReader{}, specFor("windows")
}

func (w windowsReader) read(src Source) (string, readFailure) {
	switch src {
	case SourceSMBIOSSystemUUID, SourceSMBIOSSerial:
		raw, f := readRawSMBIOS()
		if f.reason != "" {
			return "", f
		}
		defer wipe(raw)
		res := parseRawSMBIOS(raw)
		if src == SourceSMBIOSSystemUUID {
			return res.systemUUID.value, res.systemUUID.fail
		}
		// Both serial candidates always exist, so an unusable chain reports
		// the system serial's reason.
		return firstUsable(
			func() (string, readFailure) { return res.systemSerial.value, res.systemSerial.fail },
			func() (string, readFailure) { return res.boardSerial.value, res.boardSerial.fail })
	case SourceBootDiskSerial:
		return readBootDiskSerial()
	case SourcePermanentMAC:
		return readPermanentMAC()
	case SourceOSMachineID:
		return readMachineGUID()
	default:
		return "", fail(ReasonNotOnThisPlatform)
	}
}

func failFromWindowsErr(err error) readFailure {
	var errno windows.Errno
	if errors.As(err, &errno) {
		switch errno {
		case windows.ERROR_ACCESS_DENIED:
			return fail(ReasonPermissionDenied)
		case windows.ERROR_FILE_NOT_FOUND, windows.ERROR_PATH_NOT_FOUND:
			return fail(ReasonMissing)
		}
		return readFailure{reason: ReasonIOError, osCode: int(errno)}
	}
	return failFromErr(err)
}

// readRawSMBIOS returns the RawSMBIOSData buffer GetSystemFirmwareTable
// produces: an 8-byte header followed by the structure table. The size call
// and the data call are repeated if the table grew in between (the API then
// returns the larger size).
func readRawSMBIOS() ([]byte, readFailure) {
	for attempt := 0; attempt < 3; attempt++ {
		size, _, callErr := procGetSystemFirmwareTable.Call(firmwareSigRSMB, 0, 0, 0)
		if size == 0 {
			return nil, failFromWindowsErr(callErr)
		}
		if size > maxFirmwareTable {
			return nil, fail(ReasonIOError)
		}
		buf := make([]byte, size)
		// SAFETY: buf is a live, writable allocation of exactly size bytes,
		// and size is passed as the buffer length, so the API cannot write
		// past it.
		got, _, callErr := procGetSystemFirmwareTable.Call(firmwareSigRSMB, 0, uintptr(unsafe.Pointer(&buf[0])), size)
		switch {
		case got == 0:
			wipe(buf)
			return nil, failFromWindowsErr(callErr)
		case got > size:
			wipe(buf) // the table grew: ask again with the new size
		default:
			return buf[:got], readFailure{}
		}
	}
	return nil, fail(ReasonIOError)
}

// openNoAccess opens a device with desired access 0: enough for the query
// IOCTLs, and it needs no administrator rights.
func openNoAccess(path string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
}

func readBootDiskSerial() (string, readFailure) {
	diskNo, f := systemDiskNumber()
	if f.reason != "" {
		return "", f
	}
	drive, err := openNoAccess(`\\.\PhysicalDrive` + strconv.FormatUint(uint64(diskNo), 10))
	if err != nil {
		return "", failFromWindowsErr(err)
	}
	defer func() { _ = windows.CloseHandle(drive) }()
	out, f := queryStorageDescriptor(drive)
	if f.reason != "" {
		return "", f
	}
	defer wipe(out)
	// Used exactly as returned: a byte-pair-swapped ATA serial is not unswapped.
	return parseStorageDescriptor(out)
}

// systemDiskNumber returns the lowest physical disk number behind the system
// volume.
func systemDiskNumber() (uint32, readFailure) {
	sysDir, err := windows.GetSystemDirectory()
	if err != nil || len(sysDir) < 2 || sysDir[1] != ':' {
		return 0, fail(ReasonMissing)
	}
	vol, err := openNoAccess(`\\.\` + sysDir[:2])
	if err != nil {
		return 0, failFromWindowsErr(err)
	}
	defer func() { _ = windows.CloseHandle(vol) }()

	extents := make([]byte, diskExtentsHeaderSize+diskExtentSize*128)
	var returned uint32
	// SAFETY: extents is a live buffer and its length is passed alongside
	// its pointer; the input buffer is empty (nil, 0).
	err = windows.DeviceIoControl(vol, ioctlVolumeGetVolumeDiskExtents, nil, 0, &extents[0], uint32(len(extents)), &returned, nil)
	if err != nil && !errors.Is(err, windows.ERROR_MORE_DATA) {
		return 0, failFromWindowsErr(err)
	}
	diskNo, ok := lowestDiskNumber(extents[:min(int(returned), len(extents))])
	if !ok {
		return 0, fail(ReasonMissing)
	}
	return diskNo, readFailure{}
}

// queryStorageDescriptor runs IOCTL_STORAGE_QUERY_PROPERTY (StorageDeviceProperty,
// PropertyStandardQuery) and returns the descriptor bytes. If the descriptor
// is larger than the buffer, whether the call reports ERROR_MORE_DATA or
// succeeds with a truncated result, it asks once more with the size the
// header names.
func queryStorageDescriptor(drive windows.Handle) ([]byte, readFailure) {
	// STORAGE_PROPERTY_QUERY: PropertyId, QueryType, one byte of AdditionalParameters (padded to 12).
	query := [12]byte{storageDeviceProperty, 0, 0, 0, propertyStandardQuery, 0, 0, 0}
	out := make([]byte, 1024)
	for attempt := 0; ; attempt++ {
		var returned uint32
		// SAFETY: query and out are live buffers whose lengths are passed
		// with their pointers.
		err := windows.DeviceIoControl(drive, ioctlStorageQueryProperty, &query[0], uint32(len(query)), &out[0], uint32(len(out)), &returned, nil)
		if err != nil && !errors.Is(err, windows.ERROR_MORE_DATA) {
			wipe(out)
			return nil, failFromWindowsErr(err)
		}
		need := storageDescriptorSize(out)
		if (err != nil || need > returned) && need > uint32(len(out)) {
			if attempt == 1 || need > maxStorageDescriptor {
				wipe(out)
				return nil, fail(ReasonIOError)
			}
			wipe(out)
			out = make([]byte, need)
			continue
		}
		if err != nil {
			wipe(out)
			return nil, readFailure{reason: ReasonIOError, osCode: int(windows.ERROR_MORE_DATA)}
		}
		return out[:min(int(returned), len(out))], readFailure{}
	}
}

func readPermanentMAC() (string, readFailure) {
	var size uint32 = 16 * 1024
	var buf []byte
	for attempt := 0; attempt < 4; attempt++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, adapterSkipFlags, 0, adapterHead(buf), &size)
		if err == nil {
			break
		}
		if errors.Is(err, windows.ERROR_NO_DATA) {
			// No adapter at all: nothing eligible, not a failure.
			return "", fail(ReasonMissing)
		}
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) || attempt == 3 {
			return "", failFromWindowsErr(err)
		}
	}

	var adapters []adapterInfo
	defer func() {
		wipe(buf)
		for _, a := range adapters {
			wipe(a.mac)
		}
	}()
	// The API wrote a linked list of IP_ADAPTER_ADDRESSES records into buf;
	// each Next pointer and each AdapterName point inside buf, and the walk
	// is capped at 4096 records.
	for aa, n := adapterHead(buf), 0; aa != nil && n < 4096; aa, n = aa.Next, n+1 {
		length := min(int(aa.PhysicalAddressLength), len(aa.PhysicalAddress))
		adapters = append(adapters, adapterInfo{
			name:   windows.BytePtrToString(aa.AdapterName),
			mac:    slices.Clone(aa.PhysicalAddress[:length]),
			ifType: aa.IfType,
		})
	}
	return selectAdapterMAC(adapters)
}

// adapterHead views the start of buf as the first IP_ADAPTER_ADDRESSES
// record. It is the one pointer cast of the adapter path; buf must stay
// reachable while the result or anything it links to is used.
func adapterHead(buf []byte) *windows.IpAdapterAddresses {
	// SAFETY: buf is non-empty (callers allocate at least 16 KiB), a []byte
	// allocation is aligned for any record type, and the API fills it with a
	// valid IP_ADAPTER_ADDRESSES list; the Windows API itself requires this
	// untyped buffer, and a typed Go slice would let the GC read the API's
	// string data as pointers.
	return (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
}

func readMachineGUID() (string, readFailure) {
	return firstUsable(func() (string, readFailure) {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, cryptoKeyPath, registry.QUERY_VALUE|registry.WOW64_64KEY)
		if err != nil {
			return "", failFromWindowsErr(err)
		}
		defer func() { _ = k.Close() }()
		// The raw value, not GetStringValue: that decodes with a NUL cut-off
		// and would turn a value holding a NUL into a shorter, valid-looking id.
		size, valType, err := k.GetValue("MachineGuid", nil)
		if err != nil {
			return "", failFromWindowsErr(err)
		}
		if valType != registry.SZ || size > maxRegistryValue {
			return "", fail(ReasonMissing)
		}
		buf := make([]byte, size)
		defer wipe(buf)
		n, _, err := k.GetValue("MachineGuid", buf)
		if err != nil {
			return "", failFromWindowsErr(err)
		}
		return textSourceValue(buf[:n], func(b []byte) (string, bool) { return machineGUIDFromUTF16(b) })
	})
}
