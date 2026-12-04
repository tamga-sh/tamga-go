package tamga

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	internalcrypto "github.com/tamga-sh/tamga-go/internal/crypto"
)

const (
	testProductID = "01936f3e-0000-7000-8000-00000000d001"
	testPolicyID  = "01936f3e-0000-7000-8000-00000000c001"
	testLicenseID = "01936f3e-0000-7000-8000-00000000b001"
	testMachineID = "01936f3e-0000-7000-8000-00000000e001"
	testLicenseKS = "KEY-AAAA-BBBB-CCCC"
	testFP        = "fp-abc123"

	// verifyNow is the trusted clock the option tests run at.
	verifyNow int64 = 1_800_000_000
)

// licSpec describes a signed licence payload; zero values give a healthy,
// unexpiring, unsuspended licence issued one minute before verifyNow.
type licSpec struct {
	productID    string
	policyID     string
	key          *string
	expiry       *string
	entitlements []string // nil omits the field
	iat          int64
	exp          int64
	suspended    bool
	omitIDs      bool
}

func (s licSpec) json() string {
	if s.productID == "" {
		s.productID = testProductID
	}
	if s.policyID == "" {
		s.policyID = testPolicyID
	}
	if s.iat == 0 {
		s.iat = verifyNow - 60
	}
	attrs := map[string]any{
		"name": "Acme", "status": "ACTIVE", "suspended": s.suspended, "expiry": s.expiry,
		"metadata": map[string]any{"tier": "gold"}, "machines_count": 0,
		"owner_id": nil, "group_id": nil, "environment_id": "env-1",
		"max_cores": 8, "max_memory": 16384, "max_disk": 512000, "max_processes": nil,
		"created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
	}
	if !s.omitIDs {
		attrs["policy_id"], attrs["product_id"] = s.policyID, s.productID
	}
	if s.key != nil {
		attrs["key"] = *s.key
	}
	if s.entitlements != nil {
		attrs["entitlements"] = s.entitlements
	}
	meta := map[string]any{"iat": s.iat, "jti": "jti-1", "kid": "kid-1"}
	if s.exp != 0 {
		meta["exp"] = s.exp
	}
	out, err := json.Marshal(map[string]any{
		"data": map[string]any{"id": testLicenseID, "type": "licenses", "attributes": attrs},
		"meta": meta,
	})
	if err != nil {
		panic(err)
	}
	return string(out)
}

func strp(s string) *string { return &s }

func plainLicense(t *testing.T, spec licSpec) (*LicenseFile, ed25519.PublicKey) {
	t.Helper()
	pub, priv := testEd25519Keypair(t)
	file, err := ParseLicenseFile(buildLicensePEM(t, spec.json(), priv, nil, false))
	if err != nil {
		t.Fatalf("ParseLicenseFile() error = %v", err)
	}
	file.Now = func() int64 { return verifyNow }
	return file, pub
}

func encryptedLicense(t *testing.T, spec licSpec) (*LicenseFile, ed25519.PublicKey) {
	t.Helper()
	pub, priv := testEd25519Keypair(t)
	derived, err := internalcrypto.DeriveLicenseFileKey(testLicenseKS)
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	file, perr := ParseLicenseFile(buildLicensePEM(t, spec.json(), priv, &derived, false))
	if perr != nil {
		t.Fatalf("ParseLicenseFile() error = %v", perr)
	}
	file.Now = func() int64 { return verifyNow }
	return file, pub
}

func TestLicenseVerify_ExposesEveryModelledFieldAndTheRawPayload(t *testing.T) {
	spec := licSpec{key: strp(testLicenseKS), entitlements: []string{"api", "export"}}
	file, pub := plainLicense(t, spec)
	got, err := file.Verify(pub, testLicenseKS)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	a := got.Data.Attributes
	if a.ProductID != testProductID || a.PolicyID != testPolicyID {
		t.Fatalf("ids = %q/%q, want %q/%q", a.ProductID, a.PolicyID, testProductID, testPolicyID)
	}
	if a.OwnerID != nil || a.GroupID != nil || a.EnvironmentID == nil || *a.EnvironmentID != "env-1" {
		t.Fatalf("relationship ids = %v/%v/%v", a.OwnerID, a.GroupID, a.EnvironmentID)
	}
	if a.MaxCores == nil || *a.MaxCores != 8 || a.MaxMemory == nil || *a.MaxMemory != 16384 ||
		a.MaxDisk == nil || *a.MaxDisk != 512000 || a.MaxProcesses != nil {
		t.Fatalf("limits = %v/%v/%v/%v", a.MaxCores, a.MaxMemory, a.MaxDisk, a.MaxProcesses)
	}
	if strings.Join(a.Entitlements, ",") != "api,export" {
		t.Fatalf("Entitlements = %v", a.Entitlements)
	}
	if string(got.Raw) != spec.json() {
		t.Fatalf("Raw payload does not round-trip the verified bytes:\n got %s\nwant %s", got.Raw, spec.json())
	}
}

func TestLicenseVerify_AbsentEntitlementsAreNilNotEmpty(t *testing.T) {
	file, pub := plainLicense(t, licSpec{})
	got, err := file.Verify(pub, "")
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if got.Data.Attributes.Entitlements != nil {
		t.Fatalf("Entitlements = %#v, want nil for an absent field", got.Data.Attributes.Entitlements)
	}
	file2, pub2 := plainLicense(t, licSpec{entitlements: []string{}})
	got2, err := file2.Verify(pub2, "")
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if got2.Data.Attributes.Entitlements == nil || len(got2.Data.Attributes.Entitlements) != 0 {
		t.Fatalf("Entitlements = %#v, want a non-nil empty slice", got2.Data.Attributes.Entitlements)
	}
}

func TestLicenseVerify_VerifiedFileMustCarryPolicyAndProductIDs(t *testing.T) {
	file, pub := plainLicense(t, licSpec{omitIDs: true})
	if _, err := file.Verify(pub, ""); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("Verify() error = %v, want ErrInvalidPayload", err)
	}
}

func TestLicenseVerify_PlainFileWithWrongLicenseKeyIsKeyMismatch(t *testing.T) {
	file, pub := plainLicense(t, licSpec{key: strp(testLicenseKS)})
	if _, err := file.Verify(pub, "OTHER-KEY"); !errors.Is(err, ErrLicenseKeyMismatch) {
		t.Fatalf("Verify(wrong key) error = %v, want ErrLicenseKeyMismatch", err)
	}
	if _, err := file.Verify(pub, testLicenseKS); err != nil {
		t.Fatalf("Verify(right key) error = %v", err)
	}
	if _, err := file.Verify(pub, ""); err != nil {
		t.Fatalf("Verify(no key) error = %v, want nil: nothing to compare", err)
	}
}

func TestLicenseVerify_KeyMismatchMessageNeverEchoesEitherKey(t *testing.T) {
	file, pub := plainLicense(t, licSpec{key: strp(testLicenseKS)})
	_, err := file.Verify(pub, "OTHER-KEY")
	if err == nil || strings.Contains(err.Error(), testLicenseKS) || strings.Contains(err.Error(), "OTHER-KEY") {
		t.Fatalf("error = %v, must not contain either licence key", err)
	}
}

func TestLicenseVerify_IssuedInTheFutureIsNotYetValid(t *testing.T) {
	file, pub := plainLicense(t, licSpec{iat: verifyNow + 3600})
	if _, err := file.Verify(pub, ""); !errors.Is(err, ErrFileNotYetValid) {
		t.Fatalf("Verify() error = %v, want ErrFileNotYetValid", err)
	}
	within, pub2 := plainLicense(t, licSpec{iat: verifyNow + 30})
	if _, err := within.Verify(pub2, ""); err != nil {
		t.Fatalf("iat inside the 60s tolerance: error = %v", err)
	}
}

func TestLicenseVerify_ExpiredFileErrorCarriesTheVerifiedPayload(t *testing.T) {
	file, pub := plainLicense(t, licSpec{exp: verifyNow - 3600})
	_, err := file.Verify(pub, "")
	var exp *ExpiredError
	if !errors.As(err, &exp) {
		t.Fatalf("Verify() error = %v, want *ExpiredError", err)
	}
	if exp.License == nil || exp.License.Data.ID != testLicenseID || exp.License.Claims.ExpiresAt != verifyNow-3600 {
		t.Fatalf("ExpiredError.License = %+v, want the verified payload", exp.License)
	}
}

func TestLicenseVerify_ExpectedProductAndPolicy(t *testing.T) {
	file, pub := plainLicense(t, licSpec{})
	if _, err := file.VerifyWithOptions(pub, "", WithExpectedProductID(testProductID)); err != nil {
		t.Fatalf("matching product: %v", err)
	}
	if _, err := file.VerifyWithOptions(pub, "", WithExpectedProductID("other")); !errors.Is(err, ErrProductMismatch) {
		t.Fatalf("other product: error = %v, want ErrProductMismatch", err)
	}
	if _, err := file.VerifyWithOptions(pub, "", WithExpectedPolicyIDs("x", testPolicyID)); err != nil {
		t.Fatalf("policy in set: %v", err)
	}
	if _, err := file.VerifyWithOptions(pub, "", WithExpectedPolicyIDs("x", "y")); !errors.Is(err, ErrPolicyMismatch) {
		t.Fatalf("policy not in set: error = %v, want ErrPolicyMismatch", err)
	}
}

func TestLicenseVerify_RequireEncrypted(t *testing.T) {
	plain, pub := plainLicense(t, licSpec{})
	if _, err := plain.VerifyWithOptions(pub, "", WithRequireEncrypted()); !errors.Is(err, ErrEncryptionRequired) {
		t.Fatalf("plain file: error = %v, want ErrEncryptionRequired", err)
	}
	enc, pub2 := encryptedLicense(t, licSpec{})
	if _, err := enc.VerifyWithOptions(pub2, testLicenseKS, WithRequireEncrypted()); err != nil {
		t.Fatalf("encrypted file: error = %v", err)
	}
}

func TestLicenseVerify_RequireEncryptedRunsAfterTheSignatureCheck(t *testing.T) {
	plain, _ := plainLicense(t, licSpec{})
	otherPub, _ := testEd25519Keypair(t)
	if _, err := plain.VerifyWithOptions(otherPub, "", WithRequireEncrypted()); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("error = %v, want ErrInvalidSignature before the encryption requirement", err)
	}
}

func TestLicenseVerify_RequireExpiry(t *testing.T) {
	noExp, pub := plainLicense(t, licSpec{})
	if _, err := noExp.VerifyWithOptions(pub, "", WithRequireExpiry()); !errors.Is(err, ErrExpiryRequired) {
		t.Fatalf("no exp: error = %v, want ErrExpiryRequired", err)
	}
	withExp, pub2 := plainLicense(t, licSpec{exp: verifyNow + 3600})
	if _, err := withExp.VerifyWithOptions(pub2, "", WithRequireExpiry()); err != nil {
		t.Fatalf("with exp: error = %v", err)
	}
}

func TestLicenseVerify_EnforcesSuspendedByDefaultAndCarriesThePayload(t *testing.T) {
	file, pub := plainLicense(t, licSpec{suspended: true})
	_, err := file.Verify(pub, "")
	var sus *LicenseSuspendedError
	if !errors.As(err, &sus) || sus.Payload == nil || sus.Payload.Data.ID != testLicenseID {
		t.Fatalf("Verify() error = %v, want *LicenseSuspendedError carrying the payload", err)
	}
	if !errors.Is(err, ErrLicenseSuspended) {
		t.Fatalf("error = %v, want it to match the existing ErrLicenseSuspended sentinel", err)
	}
	if _, err := file.VerifyWithOptions(pub, "", WithEnforceLicenseState(false)); err != nil {
		t.Fatalf("state enforcement off: error = %v", err)
	}
}

func TestLicenseVerify_EnforcesLicenceExpiryWithSixtySecondTolerance(t *testing.T) {
	past := time.Unix(verifyNow-3600, 0).UTC().Format(time.RFC3339)
	file, pub := plainLicense(t, licSpec{expiry: &past})
	_, err := file.Verify(pub, "")
	var expired *LicenseExpiredError
	if !errors.As(err, &expired) || expired.Payload == nil {
		t.Fatalf("Verify() error = %v, want *LicenseExpiredError carrying the payload", err)
	}
	if !errors.Is(err, ErrLicenseExpired) {
		t.Fatalf("error = %v, want it to match the existing ErrLicenseExpired sentinel", err)
	}
	if _, err := file.VerifyWithOptions(pub, "", WithEnforceLicenseState(false)); err != nil {
		t.Fatalf("state enforcement off: error = %v", err)
	}

	inside := time.Unix(verifyNow-30, 0).UTC().Format(time.RFC3339)
	grace, pub2 := plainLicense(t, licSpec{expiry: &inside})
	if _, err := grace.Verify(pub2, ""); err != nil {
		t.Fatalf("expiry 30s ago must be inside the tolerance: %v", err)
	}
}

func TestLicenseVerify_RequiredEntitlements(t *testing.T) {
	absent, pub := plainLicense(t, licSpec{})
	if _, err := absent.VerifyWithOptions(pub, "", WithRequiredEntitlements("api")); !errors.Is(err, ErrEntitlementsUnavailable) {
		t.Fatalf("absent field: error = %v, want ErrEntitlementsUnavailable", err)
	}
	held, pub2 := plainLicense(t, licSpec{entitlements: []string{"api", "export"}})
	if _, err := held.VerifyWithOptions(pub2, "", WithRequiredEntitlements("api", "export")); err != nil {
		t.Fatalf("held: error = %v", err)
	}
	// Exact, case-sensitive: a code that matches online only by case-folding
	// is missing offline.
	pro, pub3 := plainLicense(t, licSpec{entitlements: []string{"pro"}})
	if _, err := pro.VerifyWithOptions(pub3, "", WithRequiredEntitlements("Pro")); !errors.Is(err, ErrEntitlementsMissing) {
		t.Fatalf("\"Pro\" required, \"pro\" signed: error = %v, want ErrEntitlementsMissing", err)
	}
	_, err := held.VerifyWithOptions(pub2, "", WithRequiredEntitlements("api", "billing"))
	if !errors.Is(err, ErrEntitlementsMissing) || !strings.Contains(err.Error(), "billing") {
		t.Fatalf("missing: error = %v, want ErrEntitlementsMissing naming the code", err)
	}
}

func TestLicenseVerifyWithKeySetOptions_AppliesTheSameChecks(t *testing.T) {
	pub, priv := testEd25519Keypair(t)
	set, err := NewSigningKeySetFromPublicKeys(base64.StdEncoding.EncodeToString(pub))
	if err != nil {
		t.Fatalf("key set: %v", err)
	}
	file, perr := ParseLicenseFile(buildLicensePEM(t, licSpec{suspended: true}.json(), priv, nil, false))
	if perr != nil {
		t.Fatalf("parse: %v", perr)
	}
	file.Now = func() int64 { return verifyNow }
	_, err = file.VerifyWithKeySetOptions(set, "")
	if !errors.Is(err, ErrLicenseSuspended) {
		t.Fatalf("suspended: error = %v", err)
	}
	_, err = file.VerifyWithKeySetOptions(set, "", WithEnforceLicenseState(false), WithExpectedProductID("nope"))
	if !errors.Is(err, ErrProductMismatch) {
		t.Fatalf("product: error = %v", err)
	}
	ok, err := file.VerifyWithKeySetOptions(set, "", WithEnforceLicenseState(false))
	if err != nil || ok.Payload.Data.Attributes.ProductID != testProductID {
		t.Fatalf("happy path: %v / %+v", err, ok)
	}
}

// ----- machine files -----

type machSpec struct {
	// extraAttrs are merged into the attributes last, e.g. the server's
	// fingerprint provenance fields.
	extraAttrs  map[string]any
	licenseID   string
	policyID    string
	fingerprint string
	iat         int64
	exp         int64
	omitIDs     bool
	// omitLicenseID / omitPolicyID drop just one of the two ids.
	omitLicenseID bool
	omitPolicyID  bool
	// withRelationships fills owner_id / group_id / environment_id.
	withRelationships bool
}

func (s machSpec) json() string {
	if s.licenseID == "" {
		s.licenseID = testLicenseID
	}
	if s.policyID == "" {
		s.policyID = testPolicyID
	}
	if s.fingerprint == "" {
		s.fingerprint = testFP
	}
	if s.iat == 0 {
		s.iat = verifyNow - 60
	}
	attrs := map[string]any{
		"fingerprint": s.fingerprint, "cores": 4, "hostname": "h", "platform": "linux",
		"heartbeat_status": "NOT_STARTED", "owner_id": nil, "group_id": nil, "environment_id": nil,
		"metadata": map[string]any{}, "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
	}
	if !s.omitIDs && !s.omitLicenseID {
		attrs["license_id"] = s.licenseID
	}
	if !s.omitIDs && !s.omitPolicyID {
		attrs["policy_id"] = s.policyID
	}
	if s.withRelationships {
		attrs["owner_id"], attrs["group_id"], attrs["environment_id"] = "owner-1", "group-1", "env-1"
	}
	for k, v := range s.extraAttrs {
		attrs[k] = v
	}
	meta := map[string]any{"iat": s.iat, "jti": "jti-m", "kid": "kid-1"}
	if s.exp != 0 {
		meta["exp"] = s.exp
	}
	out, err := json.Marshal(map[string]any{
		"data": map[string]any{"id": testMachineID, "type": "machines", "attributes": attrs},
		"meta": meta,
	})
	if err != nil {
		panic(err)
	}
	return string(out)
}

func plainMachine(t *testing.T, spec machSpec) (*MachineFile, ed25519.PublicKey) {
	t.Helper()
	pubAny, pem := buildSelfGeneratedMachinePEM(t, SchemeEd25519Sign, spec.json())
	file, err := ParseMachineFile(pem)
	if err != nil {
		t.Fatalf("ParseMachineFile() error = %v", err)
	}
	file.Now = func() int64 { return verifyNow }
	return file, pubAny.(ed25519.PublicKey)
}

func TestMachineVerify_ExposesIDsAndRawPayload(t *testing.T) {
	spec := machSpec{}
	file, pub := plainMachine(t, spec)
	got, err := file.Verify(SchemeEd25519Sign, pub, "", testFP)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	a := got.Data.Attributes
	if a.LicenseID != testLicenseID || a.PolicyID != testPolicyID || a.OwnerID != nil {
		t.Fatalf("ids = %q/%q/%v", a.LicenseID, a.PolicyID, a.OwnerID)
	}
	if string(got.Raw) != spec.json() {
		t.Fatalf("Raw payload does not round-trip:\n got %s\nwant %s", got.Raw, spec.json())
	}
}

func TestMachineVerify_PlainFileWithAnotherFingerprintIsMismatch(t *testing.T) {
	file, pub := plainMachine(t, machSpec{})
	if _, err := file.Verify(SchemeEd25519Sign, pub, "", "some-other-machine"); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("Verify() error = %v, want ErrFingerprintMismatch", err)
	}
	if _, err := file.Verify(SchemeEd25519Sign, pub, "", testFP); err != nil {
		t.Fatalf("matching fingerprint: %v", err)
	}
	if _, err := file.Verify(SchemeEd25519Sign, pub, "", ""); err != nil {
		t.Fatalf("no fingerprint supplied means nothing to compare: %v", err)
	}
}

func TestMachineVerify_IssuedInTheFutureIsNotYetValid(t *testing.T) {
	file, pub := plainMachine(t, machSpec{iat: verifyNow + 3600})
	if _, err := file.Verify(SchemeEd25519Sign, pub, "", testFP); !errors.Is(err, ErrFileNotYetValid) {
		t.Fatalf("Verify() error = %v, want ErrFileNotYetValid", err)
	}
}

func TestMachineVerify_Options(t *testing.T) {
	file, pub := plainMachine(t, machSpec{})
	verify := func(opts ...VerifyOption) error {
		_, err := file.VerifyWithOptions(SchemeEd25519Sign, pub, "", testFP, opts...)
		return err
	}
	if err := verify(WithRequireEncrypted()); !errors.Is(err, ErrEncryptionRequired) {
		t.Errorf("require encrypted on a plain file: %v", err)
	}
	if err := verify(WithRequireExpiry()); !errors.Is(err, ErrExpiryRequired) {
		t.Errorf("require expiry on a file with no exp: %v", err)
	}
	if err := verify(WithExpectedLicenseID("other")); !errors.Is(err, ErrLicenseMismatch) {
		t.Errorf("expected licence id: %v", err)
	}
	if err := verify(WithExpectedLicenseID(testLicenseID), WithExpectedPolicyIDs(testPolicyID)); err != nil {
		t.Errorf("matching expectations: %v", err)
	}
	if err := verify(WithExpectedPolicyIDs("other")); !errors.Is(err, ErrPolicyMismatch) {
		t.Errorf("expected policy ids: %v", err)
	}
}

// ----- the pair helper -----

func pairKeySet(t *testing.T, pub ed25519.PublicKey) *SigningKeySet {
	t.Helper()
	set, err := NewSigningKeySetFromPublicKeys(base64.StdEncoding.EncodeToString(pub))
	if err != nil {
		t.Fatalf("key set: %v", err)
	}
	return set
}

func signedPair(t *testing.T, lic licSpec, mach machSpec) (licPEM, machPEM string, keys *SigningKeySet) {
	t.Helper()
	pub, priv := testEd25519Keypair(t)
	licPEM = buildLicensePEM(t, lic.json(), priv, nil, false)
	enc := base64.StdEncoding.EncodeToString([]byte(mach.json()))
	cert := certPayload{Enc: enc, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(enc))), Alg: "base64+ed25519+v2"}
	certJSON, _ := json.Marshal(cert)
	machPEM = machineFilePEMHeader + "\n" + base64.StdEncoding.EncodeToString(certJSON) + "\n" + machineFilePEMFooter
	return licPEM, machPEM, pairKeySet(t, pub)
}

func TestVerifyLicenseAndMachine_HappyPath(t *testing.T) {
	licPEM, machPEM, keys := signedPair(t, licSpec{key: strp(testLicenseKS)}, machSpec{})
	got, err := VerifyLicenseAndMachine(licPEM, machPEM, testLicenseKS, testFP, keys,
		WithExpectedProductID(testProductID), WithClock(func() int64 { return verifyNow }))
	if err != nil {
		t.Fatalf("VerifyLicenseAndMachine() error = %v", err)
	}
	if got.License.Payload.Data.ID != testLicenseID || got.Machine.Payload.Data.ID != testMachineID {
		t.Fatalf("result = %+v", got)
	}
}

func TestVerifyLicenseAndMachine_Mismatches(t *testing.T) {
	clock := WithClock(func() int64 { return verifyNow })
	tests := []struct {
		want error
		name string
		fp   string
		mach machSpec
	}{
		{ErrLicenseMismatch, "machine of another licence", testFP, machSpec{licenseID: "other-license"}},
		{ErrPolicyMismatch, "machine of another policy", testFP, machSpec{policyID: "other-policy"}},
		{ErrFingerprintMismatch, "machine of another fingerprint", "elsewhere", machSpec{}},
		{ErrFingerprintRequired, "no fingerprint supplied", "", machSpec{}},
		{ErrInvalidPayload, "machine file without ids", testFP, machSpec{omitIDs: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			licPEM, machPEM, keys := signedPair(t, licSpec{key: strp(testLicenseKS)}, tt.mach)
			_, err := VerifyLicenseAndMachine(licPEM, machPEM, testLicenseKS, tt.fp, keys, clock)
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestVerifyLicenseAndMachine_AppliesTheLicenceOptions(t *testing.T) {
	licPEM, machPEM, keys := signedPair(t, licSpec{key: strp(testLicenseKS)}, machSpec{})
	_, err := VerifyLicenseAndMachine(licPEM, machPEM, testLicenseKS, testFP, keys,
		WithExpectedProductID("other"), WithClock(func() int64 { return verifyNow }))
	if !errors.Is(err, ErrProductMismatch) {
		t.Fatalf("error = %v, want ErrProductMismatch", err)
	}
	_, err = VerifyLicenseAndMachine(licPEM, machPEM, testLicenseKS, testFP, keys,
		WithRequireEncrypted(), WithClock(func() int64 { return verifyNow }))
	if !errors.Is(err, ErrEncryptionRequired) {
		t.Fatalf("error = %v, want ErrEncryptionRequired for both plain files", err)
	}
}

func TestLicenseVerify_ProductAndPolicyAreCheckedBeforeExpiryAndState(t *testing.T) {
	past := time.Unix(verifyNow-3600, 0).UTC().Format(time.RFC3339)
	tests := []struct {
		opt  VerifyOption
		want error
		name string
		spec licSpec
	}{
		{name: "expired file, other product", spec: licSpec{exp: verifyNow - 3600}, opt: WithExpectedProductID("other"), want: ErrProductMismatch},
		{name: "expired licence, other product", spec: licSpec{expiry: &past}, opt: WithExpectedProductID("other"), want: ErrProductMismatch},
		{name: "suspended licence, other product", spec: licSpec{suspended: true}, opt: WithExpectedProductID("other"), want: ErrProductMismatch},
		{name: "suspended licence, other policy", spec: licSpec{suspended: true}, opt: WithExpectedPolicyIDs("other"), want: ErrPolicyMismatch},
		{name: "file from the future, other product", spec: licSpec{iat: verifyNow + 3600}, opt: WithExpectedProductID("other"), want: ErrProductMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, pub := plainLicense(t, tt.spec)
			_, err := file.VerifyWithOptions(pub, "", tt.opt)
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
			var expired *ExpiredError
			var sus *LicenseSuspendedError
			var lexp *LicenseExpiredError
			if errors.As(err, &expired) || errors.As(err, &sus) || errors.As(err, &lexp) {
				t.Fatalf("error %v exposes the verified license; steps 1-6 must not", err)
			}
		})
	}
}
