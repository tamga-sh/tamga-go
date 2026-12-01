package tamga

import "testing"

// license_id and policy_id are REQUIRED on every verified .machine, at every
// verify entry point: the server signs MachineResource, which has had both
// since 2026-09-06. A file without them is a payload error, never a pass.
// Files minted before that date lack them and are rejected; apps must
// re-check-out such cached files.

func machineIDVariants() map[string]machSpec {
	return map[string]machSpec{
		"no license_id": {omitLicenseID: true},
		"no policy_id":  {omitPolicyID: true},
		"neither id":    {omitIDs: true},
	}
}

func TestMachineVerify_RequiresLicenseAndPolicyIDsAtEveryEntryPoint(t *testing.T) {
	for name, spec := range machineIDVariants() {
		t.Run(name, func(t *testing.T) {
			file, pub := plainMachine(t, spec)
			keys := pairKeySet(t, pub)

			_, err := file.Verify(SchemeEd25519Sign, pub, "", testFP)
			requireIs(t, err, ErrInvalidPayload)
			_, err = file.VerifyWithOptions(SchemeEd25519Sign, pub, "", testFP)
			requireIs(t, err, ErrInvalidPayload)
			_, err = file.VerifyWithKeySet(SchemeEd25519Sign, keys, "", testFP)
			requireIs(t, err, ErrInvalidPayload)
			_, err = file.VerifyWithKeySetOptions(SchemeEd25519Sign, keys, "", testFP)
			requireIs(t, err, ErrInvalidPayload)
			// With no fingerprint to compare and no expectation either.
			_, err = file.Verify(SchemeEd25519Sign, pub, "", "")
			requireIs(t, err, ErrInvalidPayload)
		})
	}
}

func TestVerifyLicenseAndMachine_RequiresLicenseAndPolicyIDsOnTheMachine(t *testing.T) {
	for name, spec := range machineIDVariants() {
		t.Run(name, func(t *testing.T) {
			licPEM, machPEM, keys := signedPair(t, licSpec{key: strp(testLicenseKS)}, spec)
			_, err := VerifyLicenseAndMachine(licPEM, machPEM, testLicenseKS, testFP, keys, WithClock(func() int64 { return verifyNow }))
			requireIs(t, err, ErrInvalidPayload)
		})
	}
}

func TestMachineVerify_FullyFormedFileExposesEveryID(t *testing.T) {
	file, pub := plainMachine(t, machSpec{withRelationships: true})
	got, err := file.Verify(SchemeEd25519Sign, pub, "", testFP)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	a := got.Data.Attributes
	if a.LicenseID != testLicenseID || a.PolicyID != testPolicyID {
		t.Fatalf("ids = %q/%q", a.LicenseID, a.PolicyID)
	}
	if a.OwnerID == nil || *a.OwnerID != "owner-1" || a.GroupID == nil || *a.GroupID != "group-1" ||
		a.EnvironmentID == nil || *a.EnvironmentID != "env-1" {
		t.Fatalf("relationship ids = %v/%v/%v", a.OwnerID, a.GroupID, a.EnvironmentID)
	}
}
