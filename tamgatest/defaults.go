package tamgatest

import (
	"sort"
	"time"
)

// Default identifiers of the artefact builders. A [LicenseSpec], [MachineSpec]
// and [ProofSpec] built from zero values agree with each other, so a licence
// file, its machine file and a proof for that machine verify together
// ([tamga.VerifyLicenseAndMachine]) without any field being set.
const (
	// DefaultAccountID is the account every artefact belongs to by default.
	DefaultAccountID = "01936f3e-0000-7000-8000-00000000a001"
	// DefaultLicenseID is the default licence resource id.
	DefaultLicenseID = "01936f3e-0000-7000-8000-00000000b001"
	// DefaultPolicyID is the default policy id.
	DefaultPolicyID = "01936f3e-0000-7000-8000-00000000c001"
	// DefaultProductID is the default product id.
	DefaultProductID = "01936f3e-0000-7000-8000-00000000d001"
	// DefaultMachineID is the default machine resource id.
	DefaultMachineID = "01936f3e-0000-7000-8000-00000000e001"
	// DefaultLicenseKey is the default licence key. Encrypted files derive
	// their AES key from it.
	DefaultLicenseKey = "TAMGA-TEST-LICENSE-KEY"
	// DefaultFingerprint is the default machine fingerprint (64 hex digits).
	DefaultFingerprint = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
)

// DefaultFileTTL is how long a built file or proof is valid when its spec
// names no expiry.
const DefaultFileTTL = time.Hour

var (
	defaultKeyCreated = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	defaultKeyRetired = time.Date(2026, time.June, 1, 0, 0, 0, 0, time.UTC)
)

// Claims are the signed meta claims of a licence or machine file.
type Claims struct {
	// IssuedAt is the iat claim. The zero time means now.
	IssuedAt time.Time
	// ExpiresAt is the exp claim. The zero time means IssuedAt plus
	// [DefaultFileTTL]. Set it in the past to build an expired file.
	ExpiresAt time.Time
	// ID is the jti claim. Empty means "test-jti".
	ID string
	// KeyID is the kid claim. Empty means the kid of the key that signs.
	KeyID string
	// NoExpiry leaves the exp claim out, as the server does for a perpetual
	// licence checked out without a TTL. It wins over ExpiresAt.
	NoExpiry bool
}

func (c Claims) issuedAt() time.Time {
	if c.IssuedAt.IsZero() {
		return time.Now()
	}
	return c.IssuedAt
}

// meta renders the claims, defaulting kid to signerKID.
func (c Claims) meta(signerKID string) map[string]any {
	issued := c.issuedAt()
	meta := map[string]any{
		"iat": issued.Unix(),
		"jti": orDefault(c.ID, "test-jti"),
		"kid": orDefault(c.KeyID, signerKID),
	}
	switch {
	case c.NoExpiry:
	case !c.ExpiresAt.IsZero():
		meta["exp"] = c.ExpiresAt.Unix()
	default:
		meta["exp"] = issued.Add(DefaultFileTTL).Unix()
	}
	return meta
}

// timestampLayout is the millisecond UTC form the server serialises.
const timestampLayout = "2006-01-02T15:04:05.000Z"

func formatTime(t time.Time) string { return t.UTC().Format(timestampLayout) }

func orDefault(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

// sortedCopy returns a non-nil, ascending copy: the server signs entitlement
// codes sorted.
func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

// overlay applies caller overrides on top of the generated attributes.
func overlay(base, overrides map[string]any) map[string]any {
	for k, v := range overrides {
		base[k] = v
	}
	return base
}
