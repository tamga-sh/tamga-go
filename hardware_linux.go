//go:build linux

package tamga

func platformReader() (hardwareReader, []Source) {
	return newSysfsReader(defaultSysfsRoots()), []Source{SourceBootDiskSerial, SourcePermanentMAC}
}
