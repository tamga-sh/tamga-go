package tamga

import (
	"fmt"
)

// VerifiedPair is the result of VerifyLicenseAndMachine: both files verified
// and bound to each other.
type VerifiedPair struct {
	License *VerifiedLicenseFile
	Machine *VerifiedMachineFile
}

// VerifyLicenseAndMachine is the recommended single entry point for offline
// activation: it verifies a .lic and the .machine issued under it against one
// signing key set and proves the two belong together, so a license file
// cannot be paired with another license's machine file.
//
// On top of every individual check it requires that the machine's license_id
// is the license's id (ErrLicenseMismatch), that the machine's policy_id is
// the license's policy_id (ErrPolicyMismatch), that fingerprint is non-empty
// and equals the machine file's (ErrFingerprintRequired /
// ErrFingerprintMismatch), and that both files carry the ids to compare
// (ErrInvalidPayload).
//
// opts apply to the license exactly as in (*LicenseFile).VerifyWithOptions;
// the machine file additionally honours WithRequireEncrypted,
// WithRequireExpiry, WithExpectedPolicyIDs and WithClock. Pass
// WithExpectedProductID, WithRequireEncrypted and WithRequireExpiry, and a
// trusted clock.
//
// The key set must hold the account's Ed25519 keys, and the machine file must
// be Ed25519-signed (SchemeEd25519Sign); an RSA/ECDSA-signed machine file is
// verified with (*MachineFile).Verify and its own public key.
//
// The key set must be compiled into your build — see GetSigningKeySet for why
// a set fetched at runtime is not a trust anchor.
func VerifyLicenseAndMachine(licensePEM, machinePEM, licenseKey, fingerprint string, keys *SigningKeySet, opts ...VerifyOption) (*VerifiedPair, error) {
	if fingerprint == "" {
		return nil, ErrFingerprintRequired
	}
	licFile, err := ParseLicenseFile(licensePEM)
	if err != nil {
		return nil, err
	}
	machFile, err := ParseMachineFile(machinePEM)
	if err != nil {
		return nil, err
	}

	lic, err := licFile.VerifyWithKeySetOptions(keys, licenseKey, opts...)
	if err != nil {
		return nil, err
	}
	machOpts := append(append([]VerifyOption(nil), opts...), requireMachineIDs())
	mach, err := machFile.VerifyWithKeySetOptions(SchemeEd25519Sign, keys, licenseKey, fingerprint, machOpts...)
	if err != nil {
		return nil, err
	}

	if !constantTimeEqual(mach.Payload.Data.Attributes.LicenseID, lic.Payload.Data.ID) {
		return nil, fmt.Errorf("%w: the machine file was issued under another license", ErrLicenseMismatch)
	}
	if !constantTimeEqual(mach.Payload.Data.Attributes.PolicyID, lic.Payload.Data.Attributes.PolicyID) {
		return nil, fmt.Errorf("%w: the machine file and the license name different policies", ErrPolicyMismatch)
	}
	return &VerifiedPair{License: lic, Machine: mach}, nil
}
