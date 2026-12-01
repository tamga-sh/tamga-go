package tamga

import (
	"crypto/subtle"
	"fmt"
	"strings"
)

// VerifyOption tightens or adjusts offline verification of a .lic or
// .machine file. Pass any number to VerifyWithOptions,
// VerifyWithKeySetOptions or VerifyLicenseAndMachine.
//
// Options that name a license-file property (WithExpectedProductID,
// WithRequiredEntitlements, WithEnforceLicenseState) are ignored when
// verifying a machine file on its own; the machine-file ones
// (WithExpectedLicenseID) are ignored for a license file.
type VerifyOption func(*verifyConfig)

type verifyConfig struct {
	clock                func() int64
	expectedProductID    string
	expectedLicenseID    string
	expectedPolicyIDs    []string
	requiredEntitlements []string
	requireEncrypted     bool
	requireExpiry        bool
	skipStateCheck       bool
	// legacyNoMachineIDs lets a machine file without license_id/policy_id
	// verify. It is set only by a seam defined in a _test.go file, for the
	// server-minted fixtures that predate the ids; nothing in the exported API
	// sets it.
	legacyNoMachineIDs bool
}

func newVerifyConfig(opts []VerifyOption) verifyConfig {
	var cfg verifyConfig
	for _, opt := range opts {
		opt(&cfg)
	}
	return cfg
}

// WithExpectedProductID requires the license file's product_id to equal id,
// else ErrProductMismatch. An account holds one signing key set for all its
// products, so without this a file of product A verifies in product B.
func WithExpectedProductID(id string) VerifyOption {
	return func(c *verifyConfig) { c.expectedProductID = id }
}

// WithExpectedPolicyIDs requires the file's policy_id to be one of ids, else
// ErrPolicyMismatch. Applies to license and machine files.
func WithExpectedPolicyIDs(ids ...string) VerifyOption {
	return func(c *verifyConfig) { c.expectedPolicyIDs = append([]string(nil), ids...) }
}

// WithExpectedLicenseID requires a machine file's license_id to equal id,
// else ErrLicenseMismatch.
func WithExpectedLicenseID(id string) VerifyOption {
	return func(c *verifyConfig) { c.expectedLicenseID = id }
}

// WithRequireEncrypted rejects a plain (non-AES-GCM) file with
// ErrEncryptionRequired. Set it: a plain file is readable and copyable by
// anyone, and an encrypted one can only be opened with the license key.
func WithRequireEncrypted() VerifyOption {
	return func(c *verifyConfig) { c.requireEncrypted = true }
}

// WithRequireExpiry rejects a file whose signed meta carries no exp with
// ErrExpiryRequired. A file without exp never expires.
func WithRequireExpiry() VerifyOption {
	return func(c *verifyConfig) { c.requireExpiry = true }
}

// WithEnforceLicenseState switches the license-state check on (the default)
// or off. On, a suspended license yields *LicenseSuspendedError and one
// whose expiry passed more than 60 s ago yields *LicenseExpiredError; both
// carry the verified payload.
func WithEnforceLicenseState(enforce bool) VerifyOption {
	return func(c *verifyConfig) { c.skipStateCheck = !enforce }
}

// WithRequiredEntitlements requires the signed entitlements to contain every
// code, compared by exact, case-sensitive byte equality (the online server's
// scope matching is case-insensitive; do not rely on that offline): a missing one is ErrEntitlementsMissing, and a
// payload that carries no entitlements field at all is
// ErrEntitlementsUnavailable. Only the signed attributes count, never a
// JSON:API `included` block.
func WithRequiredEntitlements(codes ...string) VerifyOption {
	return func(c *verifyConfig) { c.requiredEntitlements = append([]string(nil), codes...) }
}

// WithClock overrides the clock used for every time check in this call,
// taking precedence over LicenseFile.Now / MachineFile.Now. Pass a
// server-supplied timestamp: the local clock is attacker-controlled.
func WithClock(now func() int64) VerifyOption {
	return func(c *verifyConfig) { c.clock = now }
}

func (c verifyConfig) now(fallback func() int64) int64 {
	if c.clock != nil {
		return c.clock()
	}
	return fallback()
}

func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// containsExact reports whether code is held, by byte equality: no case
// folding, no trimming, no Unicode normalisation. The online server matches
// scope.entitlements case-insensitively; a code that only matches that way is
// missing here.
func containsExact(set []string, code string) bool {
	for _, have := range set {
		if have == code {
			return true
		}
	}
	return false
}

func policyAllowed(allowed []string, policyID string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, id := range allowed {
		if constantTimeEqual(id, policyID) {
			return true
		}
	}
	return false
}

func missingEntitlementsError(required, held []string) error {
	if held == nil {
		return ErrEntitlementsUnavailable
	}
	var missing []string
	for _, code := range required {
		if !containsExact(held, code) {
			missing = append(missing, code)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: %s", ErrEntitlementsMissing, strings.Join(missing, ", "))
	}
	return nil
}
