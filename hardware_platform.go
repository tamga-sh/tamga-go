package tamga

// platformSpec describes what a platform offers: the default order of
// hardware sources (os-machine-id is appended by the opt-in), and the
// sources it implements at all. A source outside implemented is
// not-on-this-platform without a read.
type platformSpec struct {
	order       []Source
	implemented []Source
	// noOSID is set for platforms with no hardware source at all: even the
	// os-machine-id opt-in adds nothing to try there.
	noOSID bool
}

// specFor returns the contract's table (section 3.2) for a platform name:
// windows, macos, linux, ios, android or other. Go itself runs only on some
// of these; the full table is kept so the shared vectors can exercise it.
func specFor(platform string) platformSpec {
	switch platform {
	case "windows":
		return platformSpec{
			order:       []Source{SourceSMBIOSSystemUUID, SourceSMBIOSSerial, SourceBootDiskSerial, SourcePermanentMAC},
			implemented: []Source{SourceSMBIOSSystemUUID, SourceSMBIOSSerial, SourceBootDiskSerial, SourcePermanentMAC, SourceOSMachineID},
		}
	case "macos":
		return platformSpec{
			order:       []Source{SourcePlatformUUID, SourceSMBIOSSerial},
			implemented: []Source{SourcePlatformUUID, SourceSMBIOSSerial},
		}
	case "linux":
		return platformSpec{
			order:       []Source{SourceBootDiskSerial, SourcePermanentMAC},
			implemented: []Source{SourceBootDiskSerial, SourcePermanentMAC, SourceSMBIOSSystemUUID, SourceSMBIOSSerial, SourceOSMachineID},
		}
	case "ios", "android":
		return platformSpec{implemented: []Source{SourceOSMachineID}}
	default:
		return platformSpec{noOSID: true}
	}
}
