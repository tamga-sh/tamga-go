//go:build windows

package tamga

import (
	"errors"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// This file is the only place that calls Windows APIs for fingerprint
// detection. Every call goes through x/sys/windows or a lazily bound
// kernel32 procedure; no process is started and no PATH lookup happens.

const (
	firmwareSigRSMB = 0x52534D42 // 'RSMB'

	ioctlVolumeGetVolumeDiskExtents = 0x00560000
	ioctlStorageQueryProperty       = 0x002D1400

	storageDeviceProperty = 0
	propertyStandardQuery = 0

	ifTypeEthernet = 6
	ifType80211    = 71

	// GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER.
	// GAA_FLAG_SKIP_UNICAST and GAA_FLAG_INCLUDE_ALL_INTERFACES stay unset.
	adapterSkipFlags = 0x2 | 0x4 | 0x8

	// MachineGuid is read from the 64-bit registry view so a 32-bit process
	// sees the same value.
	cryptoKeyPath = `SOFTWARE\Microsoft\Cryptography`
)

var procGetSystemFirmwareTable = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemFirmwareTable")

type windowsReader struct{}

func platformReader() (hardwareReader, []Source) {
	return windowsReader{}, []Source{
		SourceSMBIOSSystemUUID, SourceSMBIOSSerial, SourceBootDiskSerial, SourcePermanentMAC,
	}
}

func (w windowsReader) read(src Source) (string, readFailure) {
	switch src {
	case SourceSMBIOSSystemUUID:
		table, major, minor, f := readSMBIOSTable()
		if f.reason != "" {
			return "", f
		}
		defer wipe(table)
		res := parseSMBIOS(table, major, minor)
		if res.systemUUIDFail.reason != "" {
			return "", res.systemUUIDFail
		}
		return screen(src, res.systemUUID)
	case SourceSMBIOSSerial:
		table, major, minor, f := readSMBIOSTable()
		if f.reason != "" {
			return "", f
		}
		defer wipe(table)
		res := parseSMBIOS(table, major, minor)
		return firstUsable(src,
			func() (string, readFailure) { return res.systemSerial, res.systemSerialFail },
			func() (string, readFailure) { return res.boardSerial, res.boardSerialFail })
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

// readSMBIOSTable returns the SMBIOS structure table (without the
// RawSMBIOSData header) and the SMBIOS version.
func readSMBIOSTable() (table []byte, major, minor int, f readFailure) {
	const headerSize = 8 // Used20CallingMethod, major, minor, DmiRevision, Length(4)
	size, _, callErr := procGetSystemFirmwareTable.Call(firmwareSigRSMB, 0, 0, 0)
	if size == 0 {
		return nil, 0, 0, failFromWindowsErr(callErr)
	}
	if size < headerSize || size > 16<<20 {
		return nil, 0, 0, fail(ReasonMissing)
	}
	buf := make([]byte, size)
	// SAFETY: buf is a live, writable allocation of exactly size bytes, and
	// size is passed as the buffer length, so the API cannot write past it.
	got, _, callErr := procGetSystemFirmwareTable.Call(firmwareSigRSMB, 0, uintptr(unsafe.Pointer(&buf[0])), size)
	if got == 0 || got > size {
		wipe(buf)
		return nil, 0, 0, failFromWindowsErr(callErr)
	}
	buf = buf[:got]
	major, minor = int(buf[1]), int(buf[2])
	declared := uint64(buf[4]) | uint64(buf[5])<<8 | uint64(buf[6])<<16 | uint64(buf[7])<<24
	avail := uint64(len(buf) - headerSize)
	table = append([]byte(nil), buf[headerSize:headerSize+int(min(declared, avail))]...)
	wipe(buf)
	return table, major, minor, readFailure{}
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
	sysDir, err := windows.GetSystemDirectory()
	if err != nil || len(sysDir) < 2 || sysDir[1] != ':' {
		return "", fail(ReasonMissing)
	}
	vol, err := openNoAccess(`\\.\` + sysDir[:2])
	if err != nil {
		return "", failFromWindowsErr(err)
	}
	defer windows.CloseHandle(vol) //nolint:errcheck // nothing to do on a failed close of a query handle

	extents := make([]byte, diskExtentsHeaderSize+diskExtentSize*128)
	var returned uint32
	// SAFETY: extents is a live buffer and its length is passed alongside
	// its pointer; the input buffer is empty (nil, 0).
	err = windows.DeviceIoControl(vol, ioctlVolumeGetVolumeDiskExtents, nil, 0, &extents[0], uint32(len(extents)), &returned, nil)
	if err != nil && !errors.Is(err, windows.ERROR_MORE_DATA) {
		return "", failFromWindowsErr(err)
	}
	diskNo, ok := lowestDiskNumber(extents[:min(int(returned), len(extents))])
	if !ok {
		return "", fail(ReasonMissing)
	}

	drive, err := openNoAccess(`\\.\PhysicalDrive` + uitoa(diskNo))
	if err != nil {
		return "", failFromWindowsErr(err)
	}
	defer windows.CloseHandle(drive) //nolint:errcheck // nothing to do on a failed close of a query handle

	// STORAGE_PROPERTY_QUERY: PropertyId, QueryType, one byte of AdditionalParameters (padded to 12).
	query := [12]byte{storageDeviceProperty, 0, 0, 0, propertyStandardQuery, 0, 0, 0}
	out := make([]byte, 1024)
	for attempt := 0; attempt < 2; attempt++ {
		returned = 0
		// SAFETY: query and out are live buffers whose lengths are passed
		// with their pointers.
		err = windows.DeviceIoControl(drive, ioctlStorageQueryProperty, &query[0], uint32(len(query)), &out[0], uint32(len(out)), &returned, nil)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_MORE_DATA) || attempt == 1 {
			return "", failFromWindowsErr(err)
		}
		need := storageDescriptorSize(out)
		if need <= uint32(len(out)) || need > 1<<20 {
			return "", failFromWindowsErr(err)
		}
		out = make([]byte, need)
	}
	defer wipe(out)
	raw, ok := storageDescriptorSerial(out[:min(int(returned), len(out))])
	if !ok {
		return "", fail(ReasonMissing)
	}
	// Used exactly as returned: a byte-pair-swapped ATA serial is not unswapped.
	value, ok := normaliseSerial(string(raw))
	if !ok {
		return "", fail(ReasonMissing)
	}
	return screen(SourceBootDiskSerial, value)
}

func uitoa(n uint32) string {
	if n == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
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
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) || attempt == 3 {
			return "", failFromWindowsErr(err)
		}
	}

	type adapter struct{ name, mac string }
	var found []adapter
	// The API wrote a linked list of IP_ADAPTER_ADDRESSES records into buf;
	// each Next pointer and each AdapterName point inside buf, and the walk
	// is capped at 4096 records.
	for aa, n := adapterHead(buf), 0; aa != nil && n < 4096; aa, n = aa.Next, n+1 {
		if aa.IfType != ifTypeEthernet && aa.IfType != ifType80211 {
			continue
		}
		if aa.PhysicalAddressLength != 6 {
			continue
		}
		addr := aa.PhysicalAddress[:6]
		mac, _ := normaliseMAC(formatMAC(addr))
		if mac == "" || isUnusableMAC(mac) {
			continue
		}
		found = append(found, adapter{name: windows.BytePtrToString(aa.AdapterName), mac: mac})
	}
	if len(found) == 0 {
		return "", fail(ReasonMissing)
	}
	// Sorted by AdapterName (a GUID), never by IfIndex, which changes across reboots.
	sort.Slice(found, func(i, j int) bool { return found[i].name < found[j].name })
	return found[0].mac, readFailure{}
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

func formatMAC(b []byte) string {
	const hexdigits = "0123456789abcdef"
	var sb strings.Builder
	for i, c := range b {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteByte(hexdigits[c>>4])
		sb.WriteByte(hexdigits[c&0xf])
	}
	return sb.String()
}

func readMachineGUID() (string, readFailure) {
	return firstUsable(SourceOSMachineID, func() (string, readFailure) {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, cryptoKeyPath, registry.QUERY_VALUE|registry.WOW64_64KEY)
		if err != nil {
			return "", failFromWindowsErr(err)
		}
		defer func() { _ = k.Close() }()
		s, _, err := k.GetStringValue("MachineGuid")
		if err != nil {
			return "", failFromWindowsErr(err)
		}
		v := normaliseMachineID(s)
		return v, readFailure{}
	})
}
