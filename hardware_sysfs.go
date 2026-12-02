package tamga

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// sysfsRoots are the directories the Linux reader looks under. One prefix
// covers all of them; tests point it at a fake tree on any OS.
type sysfsRoots struct {
	proc   string // /proc
	sys    string // /sys
	run    string // /run
	etc    string // /etc
	varDir string // /var
}

// sysfsRootsUnder returns the five roots below prefix; "/" is the real system.
func sysfsRootsUnder(prefix string) sysfsRoots {
	return sysfsRoots{
		proc:   filepath.Join(prefix, "proc"),
		sys:    filepath.Join(prefix, "sys"),
		run:    filepath.Join(prefix, "run"),
		etc:    filepath.Join(prefix, "etc"),
		varDir: filepath.Join(prefix, "var"),
	}
}

// sysfsReader reads the Linux sources from plain files. It carries no build
// tag, so the same code runs on every CI runner against a fake tree.
type sysfsReader struct {
	roots sysfsRoots
}

func newSysfsReader(roots sysfsRoots) sysfsReader { return sysfsReader{roots: roots} }

// maxBlockSteps bounds the partition/dm/md walk; more is an io-error.
const maxBlockSteps = 32

// maxSysfsFile bounds every small file read (udev data, sysfs and /etc
// files: a few hundred bytes in practice); a larger one is an io-error, never
// a silent truncation. /proc/self/mountinfo is streamed and has no cap: a
// host with hundreds of mounts has far more than 64 KiB of it.
const maxSysfsFile = 1 << 20

func (r sysfsReader) read(src Source) (string, readFailure) {
	dmi := filepath.Join(r.roots.sys, "class", "dmi", "id")
	switch src {
	case SourceBootDiskSerial:
		return r.bootDiskSerial()
	case SourcePermanentMAC:
		return r.permanentMAC()
	case SourceSMBIOSSystemUUID:
		return firstUsable(fileCandidate(filepath.Join(dmi, "product_uuid"), normaliseUUID))
	case SourceSMBIOSSerial:
		return firstUsable(
			fileCandidate(filepath.Join(dmi, "product_serial"), normaliseSerial),
			fileCandidate(filepath.Join(dmi, "board_serial"), normaliseSerial))
	case SourceOSMachineID:
		return firstUsable(
			fileCandidate(filepath.Join(r.roots.etc, "machine-id"), normaliseMachineID),
			fileCandidate(filepath.Join(r.roots.varDir, "lib", "dbus", "machine-id"), normaliseMachineID))
	default:
		return "", fail(ReasonNotOnThisPlatform)
	}
}

// failOrAbsent maps an OS error for an ordered-fallback candidate: a thing
// that does not exist is skipped, everything else keeps its reason.
func failOrAbsent(err error) readFailure {
	if errors.Is(err, fs.ErrNotExist) {
		return absent()
	}
	return failFromErr(err)
}

// fileCandidate reads path and normalises its bytes. A value the normaliser
// refuses is missing.
func fileCandidate(path string, norm func([]byte) (string, bool)) candidate {
	return func() (string, readFailure) {
		raw, err := readSmallFile(path)
		if err != nil {
			return "", failOrAbsent(err)
		}
		defer wipe(raw)
		return textSourceValue(raw, norm)
	}
}

func readSmallFile(path string) ([]byte, error) {
	// Every path is built from the injected roots, fixed names, a maj:min that
	// validMajMin accepted, and directory entries the OS listed; Clean makes
	// that explicit (gosec's documented remedy for G304).
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	// One byte more than the limit tells "exactly the limit" from "too big":
	// a file is never silently truncated.
	raw, err := io.ReadAll(io.LimitReader(f, maxSysfsFile+1))
	if err == nil && len(raw) > maxSysfsFile {
		wipe(raw)
		return nil, errFileTooLarge
	}
	return raw, err
}

var errFileTooLarge = errors.New("tamga: file larger than the read limit")

func readTrimmed(path string) (string, error) {
	raw, err := readSmallFile(path)
	if err != nil {
		return "", err
	}
	defer wipe(raw)
	return string(trimASCII(raw)), nil
}

// rootMajMin returns field 3 (maj:min) of the last mountinfo line whose
// mount point (field 5) is exactly "/". The last wins: it is the topmost
// mount, so an initramfs rootfs line does not beat the real root.
func (r sysfsReader) rootMajMin() (string, bool, error) {
	f, err := os.Open(filepath.Join(r.roots.proc, "self", "mountinfo"))
	if err != nil {
		return "", false, err
	}
	defer func() { _ = f.Close() }()
	var found string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	for sc.Scan() {
		fields := mountinfoFields(sc.Text())
		if len(fields) >= 5 && fields[4] == "/" {
			found = fields[2]
		}
	}
	if err := sc.Err(); err != nil {
		return "", false, err
	}
	return found, found != "", nil
}

// mountinfoFields splits a line on the ASCII space only. The kernel escapes
// space, tab, newline and backslash in paths and nothing else, so a path may
// hold a no-break space or any other Unicode whitespace that strings.Fields
// would tear apart.
func mountinfoFields(line string) []string {
	return strings.FieldsFunc(line, func(r rune) bool { return r == ' ' })
}

// validMajMin accepts "<digits>:<digits>" only, so the value can never walk
// out of /sys/dev/block.
func validMajMin(s string) bool {
	maj, min, ok := strings.Cut(s, ":")
	if !ok || maj == "" || min == "" {
		return false
	}
	for _, part := range []string{maj, min} {
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return false
			}
		}
	}
	return true
}

func (r sysfsReader) bootDiskSerial() (string, readFailure) {
	majMin, ok, err := r.rootMajMin()
	if err != nil {
		return "", failFromErr(err)
	}
	if !ok || !validMajMin(majMin) {
		return "", fail(ReasonMissing)
	}
	disk, f := r.physicalDisk(majMin)
	if f.reason != "" {
		return "", f
	}
	diskMajMin, err := readTrimmed(filepath.Join(disk, "dev"))
	if err != nil {
		return "", failFromErr(err)
	}
	if !validMajMin(diskMajMin) {
		return "", fail(ReasonMissing)
	}

	var short, scsi keyedValue
	var udevFail readFailure
	// The udev values alias raw, so it is wiped only when the lookup is done.
	raw, err := readSmallFile(filepath.Join(r.roots.run, "udev", "data", "b"+diskMajMin))
	if err == nil {
		defer wipe(raw)
		short, scsi = udevKeys(raw)
	} else {
		udevFail = failOrAbsent(err)
	}
	candidates := []candidate{keyedCandidate(short), keyedCandidate(scsi)}
	if udevFail.reason != "" {
		// An unreadable udev file is one existing candidate that failed.
		candidates = []candidate{func() (string, readFailure) { return "", udevFail }}
	}
	if ctrl, ok := nvmeController(filepath.Base(disk)); ok {
		candidates = append(candidates,
			fileCandidate(filepath.Join(r.roots.sys, "class", "nvme", ctrl, "serial"), normaliseSerial))
	}
	return firstUsable(candidates...)
}

// nvmeController returns "nvme<N>" for a disk named exactly nvme<N>n<M>.
// Native-multipath names such as nvme0c1n1 do not match, and the controller
// is never taken from a parent directory.
func nvmeController(disk string) (string, bool) {
	rest, ok := strings.CutPrefix(disk, "nvme")
	if !ok {
		return "", false
	}
	n, rest, ok := cutDigits(rest)
	if !ok {
		return "", false
	}
	rest, ok = strings.CutPrefix(rest, "n")
	if !ok {
		return "", false
	}
	if _, rest, ok = cutDigits(rest); !ok || rest != "" {
		return "", false
	}
	return "nvme" + n, true
}

func cutDigits(s string) (digits, rest string, ok bool) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i], s[i:], i > 0
}

func isDir(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

func isFile(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// physicalDisk walks from the maj:min of the root filesystem to the sysfs
// directory of the physical disk. Devices are recognised by markers, never by
// name: a directory with a file "partition" continues with its parent (the
// disk); one with a subdirectory "dm" or "md" continues with the target of
// its first slaves/ entry in bytewise order; anything else is the disk. More
// than maxBlockSteps hops is an io-error.
func (r sysfsReader) physicalDisk(majMin string) (string, readFailure) {
	path, err := filepath.EvalSymlinks(filepath.Join(r.roots.sys, "dev", "block", majMin))
	if err != nil {
		return "", failFromErr(err)
	}
	for steps := 0; ; steps++ {
		var next string
		switch {
		case isFile(filepath.Join(path, "partition")):
			next = filepath.Dir(path)
		case isDir(filepath.Join(path, "dm")) || isDir(filepath.Join(path, "md")):
			entries, err := os.ReadDir(filepath.Join(path, "slaves"))
			if err != nil {
				return "", failFromErr(err)
			}
			if len(entries) == 0 {
				return "", fail(ReasonMissing)
			}
			names := make([]string, len(entries))
			for i, e := range entries {
				names[i] = e.Name()
			}
			slices.Sort(names)
			if next, err = filepath.EvalSymlinks(filepath.Join(path, "slaves", names[0])); err != nil {
				return "", failFromErr(err)
			}
		default:
			return path, readFailure{}
		}
		if steps+1 > maxBlockSteps {
			return "", readFailure{reason: ReasonIOError}
		}
		path = next
	}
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
		if mac, ok := r.eligibleMAC(filepath.Join(netDir, name), name); ok {
			return mac, readFailure{}
		}
	}
	return "", fail(ReasonMissing)
}

// eligibleMAC applies the NIC eligibility rule; any failing test skips the
// interface, never an error.
func (r sysfsReader) eligibleMAC(dir, name string) (string, bool) {
	if name == "lo" {
		return "", false
	}
	if assign, err := readTrimmed(filepath.Join(dir, "addr_assign_type")); err != nil || assign != "0" {
		return "", false
	}
	if st, err := os.Lstat(filepath.Join(dir, "device")); err != nil || st.Mode()&fs.ModeSymlink == 0 {
		return "", false
	}
	sub, err := os.Readlink(filepath.Join(dir, "device", "subsystem"))
	if err != nil || path.Base(sub) == "usb" {
		return "", false
	}
	raw, err := readSmallFile(filepath.Join(dir, "address"))
	if err != nil {
		return "", false
	}
	defer wipe(raw)
	mac, ok := normaliseMAC(raw)
	if !ok || isUnusableMAC(mac) {
		return "", false
	}
	return mac, true
}
