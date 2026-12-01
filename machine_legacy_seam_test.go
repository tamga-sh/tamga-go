package tamga

import "crypto"

// legacyMachineNoIDs is a TEST SEAM, deliberately defined in a _test.go file so
// no production code path (and no importer) can reach it. It lets the 12
// server-minted .machine fixtures — which predate license_id/policy_id — keep
// exercising the signature, decrypt, scheme and expiry stages. Their payloads
// are "legacy, no ids"; every other test uses files that carry the ids.
func legacyMachineNoIDs() VerifyOption {
	return func(c *verifyConfig) { c.legacyNoMachineIDs = true }
}

// verifyLegacy is (*MachineFile).Verify through the legacy seam.
func (f *MachineFile) verifyLegacy(scheme LicenseScheme, pub crypto.PublicKey, licenseKey, fingerprint string) (*MachinePayload, error) {
	return f.VerifyWithOptions(scheme, pub, licenseKey, fingerprint, legacyMachineNoIDs())
}

// verifyWithKeySetLegacy is (*MachineFile).VerifyWithKeySet through the seam.
func (f *MachineFile) verifyWithKeySetLegacy(scheme LicenseScheme, keys *SigningKeySet, licenseKey, fingerprint string) (*VerifiedMachineFile, error) {
	return f.VerifyWithKeySetOptions(scheme, keys, licenseKey, fingerprint, legacyMachineNoIDs())
}
