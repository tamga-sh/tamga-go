package tamgatest

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	tamga "github.com/tamga-sh/tamga-go"
)

// ProofSpec describes a v3 offline proof payload. The zero value is a proof
// for the default machine of the default licence, issued now, with an empty
// dataset.
type ProofSpec struct {
	// Expiry is the licence's expiry carried in the proof. Nil means none.
	Expiry *time.Time
	// Dataset is the caller-supplied dataset the proof binds, typically a
	// verifier nonce. Nil means {}.
	Dataset map[string]any
	// IssuedAt is the iat claim. The zero time means now.
	IssuedAt time.Time
	// AccountID is empty for [DefaultAccountID].
	AccountID string
	// MachineID is empty for [DefaultMachineID].
	MachineID string
	// Fingerprint is empty for [DefaultFingerprint].
	Fingerprint string
	// LicenseID is empty for [DefaultLicenseID].
	LicenseID string
	// PolicyID is empty for [DefaultPolicyID].
	PolicyID string
	// ProductID is empty for [DefaultProductID].
	ProductID string
	// Status is empty for "ACTIVE".
	Status string
	// KeyID is the kid member. Empty means the kid of the key that signs.
	KeyID string
	// Version is the "v" member. Zero means 3; set another value to build a
	// proof the verifier must refuse.
	Version int
	// Suspended sets the licence's suspended flag.
	Suspended bool
}

// Payload renders the proof payload JSON with signerKID as the kid unless
// KeyID sets one.
func (s ProofSpec) Payload(signerKID string) ([]byte, error) {
	var expiry any
	if s.Expiry != nil {
		expiry = formatTime(*s.Expiry)
	}
	version := s.Version
	if version == 0 {
		version = 3
	}
	dataset := s.Dataset
	if dataset == nil {
		dataset = map[string]any{}
	}
	return json.Marshal(map[string]any{
		"v":       version,
		"iat":     Claims{IssuedAt: s.IssuedAt}.issuedAt().Unix(),
		"kid":     orDefault(s.KeyID, signerKID),
		"account": map[string]any{"id": orDefault(s.AccountID, DefaultAccountID)},
		"license": map[string]any{
			"id":         orDefault(s.LicenseID, DefaultLicenseID),
			"policy_id":  orDefault(s.PolicyID, DefaultPolicyID),
			"product_id": orDefault(s.ProductID, DefaultProductID),
			"status":     orDefault(s.Status, "ACTIVE"),
			"expiry":     expiry,
			"suspended":  s.Suspended,
		},
		"machine": map[string]any{
			"id":          orDefault(s.MachineID, DefaultMachineID),
			"fingerprint": orDefault(s.Fingerprint, DefaultFingerprint),
		},
		"dataset": dataset,
	})
}

// Expectation returns the [tamga.ProofV3Expectation] that this spec's proof
// satisfies, for [tamga.VerifyOfflineProofV3]. The dataset is included only
// when the spec carries one.
func (s ProofSpec) Expectation() tamga.ProofV3Expectation {
	return tamga.ProofV3Expectation{
		Dataset:     s.Dataset,
		AccountID:   orDefault(s.AccountID, DefaultAccountID),
		MachineID:   orDefault(s.MachineID, DefaultMachineID),
		Fingerprint: orDefault(s.Fingerprint, DefaultFingerprint),
		LicenseID:   orDefault(s.LicenseID, DefaultLicenseID),
		ProductID:   orDefault(s.ProductID, DefaultProductID),
	}
}

// OfflineProof builds a v3 offline proof for spec, signed by k:
// "v3.<payload>.<signature>", both parts unpadded base64url, the signature
// over the payload string.
func (k *Key) OfflineProof(spec ProofSpec) (string, error) {
	payload, err := spec.Payload(k.kid)
	if err != nil {
		return "", fmt.Errorf("tamgatest: encode proof payload: %w", err)
	}
	return k.SignOfflineProof(payload)
}

// SignOfflineProof wraps payload, taken as is, in a v3 proof signed by k.
func (k *Key) SignOfflineProof(payload []byte) (string, error) {
	payloadB64 := base64.RawURLEncoding.EncodeToString(payload)
	sig, err := k.Sign([]byte(payloadB64), ContextOfflineProof)
	if err != nil {
		return "", err
	}
	return tamga.ProofV3Prefix + payloadB64 + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
