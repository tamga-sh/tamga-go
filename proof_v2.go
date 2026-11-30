package tamga

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"
)

// ProofV2Prefix prefixes an offline proof v2: "v2.<payload>.<signature>".
const ProofV2Prefix = "v2."

// ProofMaxAgeUnlimited is the explicit "accept a proof of any age" value for
// VerifyOfflineProofV2's maxAge. It exists so that skipping the age check is
// a visible decision at the call site rather than a forgotten zero.
const ProofMaxAgeUnlimited time.Duration = -1

var base64URLNoPad = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// OfflineProofResult is what GenerateOfflineProofResult returns.
type OfflineProofResult struct {
	Machine *Machine
	// ProofV2 is the Ed25519 proof ("v2.<payload>.<sig>"); nil when the server
	// predates it. Prefer it: it is time- and licence-bound, and verifies
	// against the same key set as license files.
	ProofV2 *string
	// Proof is the legacy "v1x0." RSA proof. Deprecated in favour of ProofV2.
	Proof string
}

// GenerateOfflineProofResult is GenerateOfflineProof returning both proofs.
// The requirements and caveats on GenerateOfflineProof apply unchanged.
func (c *Client) GenerateOfflineProofResult(ctx context.Context, machineID string, dataset map[string]any) (*OfflineProofResult, error) {
	if dataset == nil {
		dataset = map[string]any{}
	}
	body := map[string]any{"meta": map[string]any{"dataset": dataset}}
	path := fmt.Sprintf("/machines/%s/actions/generate-offline-proof", escapePathSegment(machineID))
	type proofMeta struct {
		ProofV2 *string `json:"proof_v2"`
		Proof   string  `json:"proof"`
	}
	machine, meta, err := decodeJSONAPIWithMeta[Machine, proofMeta](ctx, c, "POST", path, body)
	if err != nil {
		return nil, err
	}
	return &OfflineProofResult{Machine: &machine, Proof: meta.Proof, ProofV2: meta.ProofV2}, nil
}

// ProofV2Expectation is what the caller knows the proof must be about. The
// account, machine and fingerprint are required; the rest are optional.
type ProofV2Expectation struct {
	// Dataset, when non-nil, must deep-equal the proof's dataset. Put a fresh
	// verifier nonce in it when generating the proof, and compare it here:
	// that is what stops a proof being replayed.
	Dataset     map[string]any
	AccountID   string
	MachineID   string
	Fingerprint string
	// LicenseID and ProductID are checked only when set.
	LicenseID string
	ProductID string
}

// ProofV2Payload is the verified payload of an offline proof v2.
type ProofV2Payload struct {
	Dataset map[string]any
	Account struct {
		ID string `json:"id"`
	}
	Machine struct {
		ID          string `json:"id"`
		Fingerprint string `json:"fingerprint"`
	}
	License struct {
		Expiry    *string `json:"expiry"`
		ID        string  `json:"id"`
		PolicyID  string  `json:"policy_id"`
		ProductID string  `json:"product_id"`
		Status    string  `json:"status"`
		Suspended bool    `json:"suspended"`
	}
	KeyID string
	Raw   json.RawMessage
	IAt   int64
	V     int
}

// VerifyOfflineProofV2 verifies an offline proof v2 against a key set,
// entirely offline. Steps, in order: format; signature over the ASCII bytes of
// the payload segment, BEFORE anything is decoded; parse; v == 2; account,
// machine and fingerprint equal the expectation; optional license and
// product; a suspended license (wrapping ErrLicenseSuspended); an iat more
// than 60 s in the future (ErrProofNotYetValid); an age beyond maxAge
// (ErrProofTooOld); optional dataset deep-equality.
//
// maxAge is required: pass a positive duration, or ProofMaxAgeUnlimited to
// accept any age on purpose. Use WithClock for a trusted time source.
//
// keys must be the Ed25519 keys compiled into your build — see
// GetSigningKeySet for why a set fetched at runtime is not a trust anchor.
func VerifyOfflineProofV2(proof string, keys *SigningKeySet, expect ProofV2Expectation, maxAge time.Duration, opts ...VerifyOption) (*ProofV2Payload, error) {
	cfg := newVerifyConfig(opts)
	if maxAge == 0 {
		return nil, fmt.Errorf("tamga: VerifyOfflineProofV2: maxAge is required; pass a duration or ProofMaxAgeUnlimited")
	}
	if expect.AccountID == "" || expect.MachineID == "" || expect.Fingerprint == "" {
		return nil, fmt.Errorf("tamga: VerifyOfflineProofV2: the expectation must name the account, machine and fingerprint")
	}
	if keys.Len() == 0 {
		return nil, fmt.Errorf("%w: no Ed25519 signing keys were supplied", ErrNoUsableSigningKey)
	}

	payloadB64, sigB64, err := splitProofV2(proof)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != 64 {
		return nil, fmt.Errorf("tamga: malformed proof: the signature is not 64 base64url bytes")
	}
	// The kid inside the payload is unverified until the signature passes, so
	// it is never used to pick a key here: every key in the set is tried.
	if !keys.verifyEd25519("", []byte(payloadB64), sig) {
		return nil, ErrInvalidSignature
	}

	raw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, fmt.Errorf("tamga: malformed proof: the payload is not base64url: %w", err)
	}
	return checkProofV2Payload(raw, expect, maxAge, cfg.now(func() int64 { return time.Now().Unix() }))
}

func splitProofV2(proof string) (payloadB64, sigB64 string, err error) {
	rest, ok := strings.CutPrefix(proof, ProofV2Prefix)
	if !ok {
		return "", "", fmt.Errorf("tamga: malformed proof: missing %q prefix", ProofV2Prefix)
	}
	parts := strings.Split(rest, ".")
	if len(parts) != 2 || !base64URLNoPad.MatchString(parts[0]) || !base64URLNoPad.MatchString(parts[1]) {
		return "", "", fmt.Errorf("tamga: malformed proof: want v2.<payload>.<signature> in unpadded base64url")
	}
	return parts[0], parts[1], nil
}

// checkProofV2Payload runs steps 3-10 on a payload whose signature passed.
func checkProofV2Payload(raw []byte, expect ProofV2Expectation, maxAge time.Duration, now int64) (*ProofV2Payload, error) {
	var wire struct {
		Dataset map[string]any `json:"dataset"`
		Machine struct {
			ID          string `json:"id"`
			Fingerprint string `json:"fingerprint"`
		} `json:"machine"`
		Account struct {
			ID string `json:"id"`
		} `json:"account"`
		KeyID   string `json:"kid"`
		License struct {
			Expiry    *string `json:"expiry"`
			ID        string  `json:"id"`
			PolicyID  string  `json:"policy_id"`
			ProductID string  `json:"product_id"`
			Status    string  `json:"status"`
			Suspended bool    `json:"suspended"`
		} `json:"license"`
		IAt int64 `json:"iat"`
		V   int   `json:"v"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, fmt.Errorf("%w: the proof payload is not valid JSON: %v", ErrInvalidPayload, err)
	}
	out := &ProofV2Payload{Raw: append(json.RawMessage(nil), raw...), Dataset: wire.Dataset, KeyID: wire.KeyID, IAt: wire.IAt, V: wire.V}
	out.Account.ID = wire.Account.ID
	out.Machine.ID, out.Machine.Fingerprint = wire.Machine.ID, wire.Machine.Fingerprint
	out.License.Expiry, out.License.ID, out.License.PolicyID = wire.License.Expiry, wire.License.ID, wire.License.PolicyID
	out.License.ProductID, out.License.Status, out.License.Suspended = wire.License.ProductID, wire.License.Status, wire.License.Suspended

	if out.V != 2 {
		return nil, fmt.Errorf("%w: proof version %d, want 2", ErrInvalidPayload, out.V)
	}
	if !constantTimeEqual(out.Account.ID, expect.AccountID) {
		return nil, fmt.Errorf("%w: another account", ErrProofMismatch)
	}
	if !constantTimeEqual(out.Machine.ID, expect.MachineID) {
		return nil, fmt.Errorf("%w: another machine", ErrProofMismatch)
	}
	if !constantTimeEqual(out.Machine.Fingerprint, expect.Fingerprint) {
		return nil, ErrFingerprintMismatch
	}
	if expect.LicenseID != "" && !constantTimeEqual(out.License.ID, expect.LicenseID) {
		return nil, ErrLicenseMismatch
	}
	if expect.ProductID != "" && !constantTimeEqual(out.License.ProductID, expect.ProductID) {
		return nil, ErrProductMismatch
	}
	if out.License.Suspended {
		return nil, fmt.Errorf("tamga: the proof's license is suspended: %w", ErrLicenseSuspended)
	}
	if out.IAt > now+clockSkewToleranceSeconds {
		return nil, ErrProofNotYetValid
	}
	if maxAge > 0 && time.Duration(now-out.IAt)*time.Second > maxAge {
		return nil, ErrProofTooOld
	}
	if expect.Dataset != nil && !datasetsEqual(expect.Dataset, out.Dataset) {
		return nil, fmt.Errorf("%w: the dataset differs from the expected one", ErrProofMismatch)
	}
	return out, nil
}

// datasetsEqual compares two datasets as JSON values, so an int the caller
// built and the float64 the proof decoded to still compare equal.
func datasetsEqual(want, got map[string]any) bool {
	return reflect.DeepEqual(normalizeJSON(want), normalizeJSON(got))
}

func normalizeJSON(v any) any {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}
