//go:build darwin

package tamga

import (
	"sync"

	"github.com/ebitengine/purego"
)

// This file is the only place that calls IOKit and CoreFoundation. They are
// loaded with purego, which calls C functions without cgo, so
// CGO_ENABLED=0 cross-builds keep working. Only plain calls are made: no
// callbacks and no struct arguments.

const (
	iokitPath = "/System/Library/Frameworks/IOKit.framework/IOKit"
	cfPath    = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"

	kCFStringEncodingUTF8 = 0x08000100
	// kIOMainPortDefault is MACH_PORT_NULL (0); passing it asks IOKit for
	// the default main port.
	kIOMainPortDefault = 0

	maxCFStringBytes = 256
)

type ioKit struct {
	ioServiceMatching           func(name string) uintptr
	ioServiceGetMatchingService func(mainPort uint32, matching uintptr) uint32
	ioRegistryEntryCreateCFProp func(entry uint32, key, allocator uintptr, options uint32) uintptr
	ioObjectRelease             func(obj uint32) int32
	cfStringCreateWithCString   func(alloc uintptr, cstr string, encoding uint32) uintptr
	cfStringGetTypeID           func() uintptr
	cfGetTypeID                 func(cf uintptr) uintptr
	cfStringGetCString          func(s uintptr, buf *byte, size int, encoding uint32) bool
	cfRelease                   func(cf uintptr)
}

var (
	iokitOnce sync.Once
	iokitLib  *ioKit
)

func loadIOKit() *ioKit {
	iokitOnce.Do(func() {
		io, err := purego.Dlopen(iokitPath, purego.RTLD_LAZY|purego.RTLD_LOCAL)
		if err != nil {
			return
		}
		cf, err := purego.Dlopen(cfPath, purego.RTLD_LAZY|purego.RTLD_LOCAL)
		if err != nil {
			return
		}
		k := &ioKit{}
		bind := func(lib uintptr, fn any, name string) bool {
			addr, err := purego.Dlsym(lib, name)
			if err != nil || addr == 0 {
				return false
			}
			purego.RegisterFunc(fn, addr)
			return true
		}
		ok := bind(io, &k.ioServiceMatching, "IOServiceMatching") &&
			bind(io, &k.ioServiceGetMatchingService, "IOServiceGetMatchingService") &&
			bind(io, &k.ioRegistryEntryCreateCFProp, "IORegistryEntryCreateCFProperty") &&
			bind(io, &k.ioObjectRelease, "IOObjectRelease") &&
			bind(cf, &k.cfStringCreateWithCString, "CFStringCreateWithCString") &&
			bind(cf, &k.cfStringGetTypeID, "CFStringGetTypeID") &&
			bind(cf, &k.cfGetTypeID, "CFGetTypeID") &&
			bind(cf, &k.cfStringGetCString, "CFStringGetCString") &&
			bind(cf, &k.cfRelease, "CFRelease")
		if ok {
			iokitLib = k
		}
	})
	return iokitLib
}

type darwinReader struct{}

func platformReader() (hardwareReader, []Source) {
	return darwinReader{}, []Source{SourcePlatformUUID, SourceSMBIOSSerial}
}

func (darwinReader) read(src Source) (string, readFailure) {
	switch src {
	case SourcePlatformUUID:
		return firstUsable(src, func() (string, readFailure) {
			raw, f := platformExpertProperty("IOPlatformUUID")
			if f.reason != "" {
				return "", f
			}
			defer wipe(raw)
			v, ok := normaliseUUID(string(raw))
			if !ok {
				return "", fail(ReasonMissing)
			}
			return v, readFailure{}
		})
	case SourceSMBIOSSerial:
		return firstUsable(src, func() (string, readFailure) {
			raw, f := platformExpertProperty("IOPlatformSerialNumber")
			if f.reason != "" {
				return "", f
			}
			defer wipe(raw)
			v, ok := normaliseSerial(string(raw))
			if !ok {
				return "", fail(ReasonMissing)
			}
			return v, readFailure{}
		})
	default:
		// SourceOSMachineID has no macOS equivalent; the rest are not macOS sources.
		return "", fail(ReasonNotOnThisPlatform)
	}
}

// platformExpertProperty reads one string property of IOPlatformExpertDevice.
// Every IO and CF object it creates is released on every path.
func platformExpertProperty(name string) ([]byte, readFailure) {
	k := loadIOKit()
	if k == nil {
		return nil, fail(ReasonIOError)
	}

	// IOServiceMatching returns a dictionary whose single reference is
	// consumed by IOServiceGetMatchingService, so it is not released here.
	matching := k.ioServiceMatching("IOPlatformExpertDevice")
	if matching == 0 {
		return nil, fail(ReasonIOError)
	}
	service := k.ioServiceGetMatchingService(kIOMainPortDefault, matching)
	if service == 0 {
		return nil, fail(ReasonMissing)
	}
	defer k.ioObjectRelease(service)

	key := k.cfStringCreateWithCString(0, name, kCFStringEncodingUTF8)
	if key == 0 {
		return nil, fail(ReasonIOError)
	}
	defer k.cfRelease(key)

	prop := k.ioRegistryEntryCreateCFProp(service, key, 0, 0)
	if prop == 0 {
		return nil, fail(ReasonMissing)
	}
	defer k.cfRelease(prop)

	if k.cfGetTypeID(prop) != k.cfStringGetTypeID() {
		return nil, fail(ReasonMissing)
	}
	buf := make([]byte, maxCFStringBytes)
	// buf is a live allocation of len(buf) bytes and that length is passed as
	// the buffer size, so CFStringGetCString writes at most that many bytes
	// including the NUL; it returns false instead of truncating.
	if !k.cfStringGetCString(prop, &buf[0], len(buf), kCFStringEncodingUTF8) {
		wipe(buf)
		return nil, fail(ReasonMissing)
	}
	n := 0
	for n < len(buf) && buf[n] != 0 {
		n++
	}
	out := append([]byte(nil), buf[:n]...)
	wipe(buf)
	return out, readFailure{}
}
