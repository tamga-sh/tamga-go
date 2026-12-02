//go:build linux && !android

package tamga

func platformReader() (hardwareReader, platformSpec) {
	return newSysfsReader(sysfsRootsUnder("/")), specFor("linux")
}
