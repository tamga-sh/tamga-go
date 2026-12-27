package tamga

import "strings"

// FingerprintStrength is how far a machine's fingerprint can be trusted to
// identify the hardware, as the SERVER rates it: MachineAttributes.
// FingerprintStrength on a machine, PolicyAttributes.FingerprintMinStrength
// on a policy, and ListMachinesOptions.FingerprintStrengths on the machine
// list.
//
// It is distinct from Strength, which is what this SDK CLAIMS in
// metadata.fingerprint when it activates (lower-case labels such as
// "hardware-weak"). The server does not trust that claim: it rates the
// machine from the source label alone, in the upper-case spelling below,
// so a patched client cannot talk its way up.
//
// Like HeartbeatStatus it is a plain string type, so a level a newer server
// adds decodes cleanly and keeps its string instead of making a whole
// machine or policy undecodable; compare it against the constants and treat
// anything else as "a level this SDK does not know". There is deliberately
// no ordering here: whether a machine is below its policy's minimum is the
// server's verdict, MachineAttributes.FingerprintBelowMinimum, and a
// client-side re-derivation would have to guess where an unknown level ranks.
type FingerprintStrength string

const (
	// FingerprintStrengthHardware was read from firmware or the boot disk:
	// smbios-system-uuid, smbios-serial, platform-uuid or boot-disk-serial.
	FingerprintStrengthHardware FingerprintStrength = "HARDWARE"
	// FingerprintStrengthHardwareWeak is real hardware, but easy to change:
	// permanent-mac.
	FingerprintStrengthHardwareWeak FingerprintStrength = "HARDWARE_WEAK"
	// FingerprintStrengthOSInstall is an id the operating system generated at
	// install time (os-machine-id): it survives neither a reinstall nor a
	// cloned disk.
	FingerprintStrengthOSInstall FingerprintStrength = "OS_INSTALL"
	// FingerprintStrengthInstallation is an installation id the application
	// generated and stored itself (tamga-install-v1, see InstallationIdentity).
	FingerprintStrengthInstallation FingerprintStrength = "INSTALLATION"
	// FingerprintStrengthCustom is a fingerprint the vendor chose. The server
	// can say nothing about it.
	FingerprintStrengthCustom FingerprintStrength = "CUSTOM"
	// FingerprintStrengthUnreported means the activation reported no
	// provenance, or the machine predates it. It is also what a response
	// that lacks the attribute decodes to (an older server, or a signed
	// .machine file issued before the server tracked this).
	FingerprintStrengthUnreported FingerprintStrength = "UNREPORTED"
)

// String returns the wire spelling, which is what
// ListMachinesOptions.FingerprintStrengths sends and what a policy's
// FingerprintMinStrength holds. An unrecognized level returns its own string.
func (s FingerprintStrength) String() string { return string(s) }

// joinFingerprintStrengths renders a strength list as the ONE comma-separated
// value the server's filter[fingerprint_strength] takes (a repeated key
// collapses to its last occurrence). Empty in, empty out, so the caller sends
// no parameter at all.
func joinFingerprintStrengths(strengths []FingerprintStrength) string {
	parts := make([]string, len(strengths))
	for i, s := range strengths {
		parts[i] = string(s)
	}
	return strings.Join(parts, ",")
}
