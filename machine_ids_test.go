package tamga

import (
	"crypto/ed25519"
	"errors"
	"testing"
)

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

// TODO(server-fixtures): the 12 server-minted fixtures under
// testdata/server-machine-file-fixtures predate license_id/policy_id. They are
// kept only for the crypto-stage tests, through the unexported legacy seam;
// swap them for server-regenerated fixtures when the API team supplies them,
// then delete the seam.
func TestServerMachineFixtures_PredateTheIDsAndAreRejectedByDefault(t *testing.T) {
	var checked int
	for _, fx := range loadServerMachineFixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			file := fx.parse(t)
			file.Now = atIssue()
			licenseKey, fingerprint := fx.creds()
			_, err := file.Verify(fx.scheme(t), fx.publicKey(t), licenseKey, fingerprint)
			requireIs(t, err, ErrInvalidPayload)
			var expired *ExpiredError
			if errors.As(err, &expired) {
				t.Fatalf("an id-less file reached the expiry check: %v", err)
			}
			checked++
		})
	}
	if checked != 12 {
		t.Fatalf("checked %d legacy fixtures, want 12", checked)
	}
}

func TestLegacySeamIsNotReachableFromTheExportedAPI(t *testing.T) {
	// The seam is defined in a _test.go file only; the production option
	// constructors never set it.
	for name, opt := range map[string]VerifyOption{
		"WithRequireEncrypted":  WithRequireEncrypted(),
		"WithRequireExpiry":     WithRequireExpiry(),
		"WithExpectedLicenseID": WithExpectedLicenseID("x"),
		"WithExpectedPolicyIDs": WithExpectedPolicyIDs("x"),
		"WithEnforceLicense":    WithEnforceLicenseState(false),
		"WithClock":             WithClock(func() int64 { return 0 }),
	} {
		if cfg := newVerifyConfig([]VerifyOption{opt}); cfg.legacyNoMachineIDs {
			t.Errorf("%s sets the legacy seam", name)
		}
	}
	var _ ed25519.PublicKey
}
