package tamga

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// sysfsRoots are the directories the Linux reader looks under. They are
// injectable so tests can point them at a fake tree on any OS.
type sysfsRoots struct {
	proc   string // /proc
	sys    string // /sys
	run    string // /run
	etc    string // /etc
	varLib string // /var/lib
}

func defaultSysfsRoots() sysfsRoots {
	return sysfsRoots{proc: "/proc", sys: "/sys", run: "/run", etc: "/etc", varLib: "/var/lib"}
}

// sysfsReader reads the Linux sources from plain files. It is kept free of
// build tags so the same code is exercised on every CI runner.
type sysfsReader struct {
	roots sysfsRoots
}

func newSysfsReader(roots sysfsRoots) sysfsReader { return sysfsReader{roots: roots} }

// maxBlockDepth bounds the dm/md/partition walk so a malformed tree cannot
// loop forever.
const maxBlockDepth = 16

// maxSysfsFile bounds every file read; no source here is larger than a few
// hundred bytes.
const maxSysfsFile = 64 * 1024

func (r sysfsReader) read(src Source) (string, readFailure) {
	switch src {
	case SourceBootDiskSerial:
		return r.bootDiskSerial()
	case SourcePermanentMAC:
		return r.permanentMAC()
	case SourceSMBIOSSystemUUID:
		return firstUsable(src, r.fileValue(filepath.Join(r.roots.sys, "class", "dmi", "id", "product_uuid"), normUUIDValue))
	case SourceSMBIOSSerial:
		dmi := filepath.Join(r.roots.sys, "class", "dmi", "id")
		return firstUsable(src,
			r.fileValue(filepath.Join(dmi, "product_serial"), normSerialValue),
			r.fileValue(filepath.Join(dmi, "board_serial"), normSerialValue))
	case SourceOSMachineID:
		return firstUsable(src,
			r.fileValue(filepath.Join(r.roots.etc, "machine-id"), normMachineIDValue),
			r.fileValue(filepath.Join(r.roots.varLib, "dbus", "machine-id"), normMachineIDValue))
	default:
		return "", fail(ReasonNotOnThisPlatform)
	}
}

func normUUIDValue(s string) (string, bool)   { return normaliseUUID(s) }
func normSerialValue(s string) (string, bool) { return normaliseSerial(s) }
func normMachineIDValue(s string) (string, bool) {
	v := normaliseMachineID(s)
	return v, v != ""
}

// fileValue reads path and normalises its content. A value the normaliser
// refuses is reported as missing.
func (r sysfsReader) fileValue(path string, norm func(string) (string, bool)) candidate {
	return func() (string, readFailure) {
		raw, err := readSmallFile(path)
		if err != nil {
			return "", failFromErr(err)
		}
		defer wipe(raw)
		value, ok := norm(string(raw))
		if !ok {
			return "", fail(ReasonMissing)
		}
		return value, readFailure{}
	}
}

func readSmallFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- path is built from fixed roots and fixed names
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxSysfsFile))
}

func readTrimmed(path string) (string, error) {
	raw, err := readSmallFile(path)
	if err != nil {
		return "", err
	}
	defer wipe(raw)
	return strings.TrimSpace(string(raw)), nil
}

// rootMajMin returns the maj:min of the filesystem mounted at "/". With
// several mounts on "/" the last one listed is the visible one.
func (r sysfsReader) rootMajMin() (string, bool, error) {
	f, err := os.Open(filepath.Join(r.roots.proc, "self", "mountinfo")) // #nosec G304 -- fixed root and name
	if err != nil {
		return "", false, err
	}
	defer func() { _ = f.Close() }()
	var found string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		// id parent maj:min root mountpoint ...
		if len(fields) >= 5 && fields[4] == "/" {
			found = fields[2]
		}
	}
	if err := sc.Err(); err != nil {
		return "", false, err
	}
	return found, found != "", nil
}

var nvmeDiskName = regexp.MustCompile(`^(nvme[0-9]+)n[0-9]+$`)

func (r sysfsReader) bootDiskSerial() (string, readFailure) {
	majMin, ok, err := r.rootMajMin()
	if err != nil {
		return "", failFromErr(err)
	}
	if !ok {
		return "", fail(ReasonMissing)
	}
	diskPath, f := r.physicalDisk(majMin)
	if f.reason != "" {
		return "", f
	}
	diskMajMin, err := readTrimmed(filepath.Join(diskPath, "dev"))
	if err != nil {
		return "", failFromErr(err)
	}

	denied := false
	udev := filepath.Join(r.roots.run, "udev", "data", "b"+diskMajMin)
	if raw, err := readSmallFile(udev); err == nil {
		serial, reason := parseUdevSerial(raw)
		wipe(raw)
		if reason == "" {
			if v, f := screen(SourceBootDiskSerial, serial); f.reason == "" {
				return v, readFailure{}
			} else if f.reason == ReasonPlaceholder {
				return "", f
			}
		}
	} else if f := failFromErr(err); f.reason == ReasonPermissionDenied {
		denied = true
	}

	if m := nvmeDiskName.FindStringSubmatch(filepath.Base(diskPath)); m != nil {
		serialFile := filepath.Join(r.roots.sys, "class", "nvme", m[1], "serial")
		v, f := firstUsable(SourceBootDiskSerial, r.fileValue(serialFile, normSerialValue))
		if f.reason == "" || f.reason != ReasonMissing {
			return v, f
		}
	}
	if denied {
		return "", fail(ReasonPermissionDenied)
	}
	return "", fail(ReasonMissing)
}

// physicalDisk walks from the maj:min of the root filesystem to the sysfs
// directory of the physical disk: dm and md devices are followed through
// slaves/ (the slave whose name sorts first bytewise), a partition resolves
// to its parent disk.
func (r sysfsReader) physicalDisk(majMin string) (string, readFailure) {
	path, err := filepath.EvalSymlinks(filepath.Join(r.roots.sys, "dev", "block", majMin))
	if err != nil {
		return "", failFromErr(err)
	}
	for range maxBlockDepth {
		if _, err := os.Stat(filepath.Join(path, "partition")); err == nil {
			path = filepath.Dir(path)
			continue
		}
		entries, err := os.ReadDir(filepath.Join(path, "slaves"))
		if err != nil || len(entries) == 0 {
			return path, readFailure{}
		}
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		slices.Sort(names)
		next, err := filepath.EvalSymlinks(filepath.Join(path, "slaves", names[0]))
		if err != nil {
			return "", failFromErr(err)
		}
		path = next
	}
	return "", fail(ReasonMissing)
}

func (r sysfsReader) permanentMAC() (string, readFailure) {
	netDir := filepath.Join(r.roots.sys, "class", "net")
	entries, err := os.ReadDir(netDir)
	if err != nil {
		return "", failFromErr(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	for _, name := range names {
		if name == "lo" {
			continue
		}
		dir := filepath.Join(netDir, name)
		if assign, err := readTrimmed(filepath.Join(dir, "addr_assign_type")); err != nil || assign != "0" {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, "device")); err != nil {
			continue
		}
		if sub, err := filepath.EvalSymlinks(filepath.Join(dir, "device", "subsystem")); err == nil && filepath.Base(sub) == "usb" {
			continue
		}
		raw, err := readTrimmed(filepath.Join(dir, "address"))
		if err != nil {
			continue
		}
		mac, ok := normaliseMAC(raw)
		if !ok || isUnusableMAC(mac) {
			continue
		}
		return mac, readFailure{}
	}
	return "", fail(ReasonMissing)
}

func isUnusableMAC(mac string) bool {
	return mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff"
}
