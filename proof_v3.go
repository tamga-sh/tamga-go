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

	internalcrypto "github.com/tamga-sh/tamga-go/internal/crypto"
)

// ProofV3Prefix prefixes an offline proof v3: "v3.<payload>.<signature>". Proofs
// with any other prefix (the retired "v1x0." and "v2." proofs) are refused; they do not verify against the ML-DSA-87 key set.
const ProofV3Prefix = "v3."

// proofSignatureSize is the exact length of the decoded signature segment: an
// ML-DSA-87 signature.
const proofSignatureSize = internalcrypto.MLDSA87SignatureSize

// ProofMaxAgeUnlimited is the explicit "accept a proof of any age" value for
// VerifyOfflineProofV3's maxAge. It exists so that skipping the age check is
// a visible decision at the call site rather than a forgotten zero.
const ProofMaxAgeUnlimited time.Duration = -1

var base64URLNoPad = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// OfflineProofResult is what GenerateOfflineProofResult returns.
type OfflineProofResult struct {
	Machine *Machine
	// Proof is the offline proof ("v3.<payload>.<signature>"): time- and
	// licence-bound, and verified with VerifyOfflineProofV3 against the same
	// key set as license files.
	Proof string
}

// GenerateOfflineProofResult is GenerateOfflineProof returning the proof
// together with the machine as one result. The requirements and caveats on
// GenerateOfflineProof apply unchanged.
func (c *Client) GenerateOfflineProofResult(ctx context.Context, machineID string, dataset map[string]any) (*OfflineProofResult, error) {
	machine, proof, err := c.GenerateOfflineProof(ctx, machineID, dataset)
	if err != nil {
		return nil, err
	}
	return &OfflineProofResult{Machine: machine, Proof: proof}, nil
}

// ProofV3Expectation is what the caller knows the proof must be about. The
// account, machine and fingerprint are required; the rest are optional.
type ProofV3Expectation struct {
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

// ProofV3Payload is the verified payload of an offline proof v3.
type ProofV3Payload struct {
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

// VerifyOfflineProofV3 verifies an offline proof v3 against a key set,
// entirely offline. Steps, in order: format; signature over the ASCII bytes of
// the payload segment, BEFORE anything is decoded; parse; v == 3; account,
// machine and fingerprint equal the expectation; optional license and
// product; a suspended license (wrapping ErrLicenseSuspended); an iat more
// than 60 s in the future (ErrProofNotYetValid); an age beyond maxAge
// (ErrProofTooOld); optional dataset deep-equality.
//
// maxAge is required: pass a positive duration, or ProofMaxAgeUnlimited to
// accept any age on purpose; any other negative duration is an error. Use WithClock for a trusted time source.
//
// keys must be the ML-DSA-87 keys compiled into your build — see
// GetSigningKeySet for why a set fetched at runtime is not a trust anchor.
func VerifyOfflineProofV3(proof string, keys *SigningKeySet, expect ProofV3Expectation, maxAge time.Duration, opts ...VerifyOption) (*ProofV3Payload, error) {
	cfg := newVerifyConfig(opts)
	if maxAge == 0 {
		return nil, fmt.Errorf("tamga: VerifyOfflineProofV3: maxAge is required; pass a duration or ProofMaxAgeUnlimited")
	}
	if maxAge < 0 && maxAge != ProofMaxAgeUnlimited {
		return nil, fmt.Errorf("tamga: VerifyOfflineProofV3: maxAge %v is negative; only ProofMaxAgeUnlimited disables the age check", maxAge)
	}
	if expect.AccountID == "" || expect.MachineID == "" || expect.Fingerprint == "" {
		return nil, fmt.Errorf("tamga: VerifyOfflineProofV3: the expectation must name the account, machine and fingerprint")
	}
	if keys.Len() == 0 {
		return nil, fmt.Errorf("%w: no ML-DSA-87 signing keys were supplied", ErrNoUsableSigningKey)
	}

	payloadB64, sigB64, err := splitProofV3(proof)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != proofSignatureSize {
		return nil, fmt.Errorf("tamga: malformed proof: the signature is not %d base64url bytes", proofSignatureSize)
	}
	// The kid inside the payload is unverified until the signature passes, so
	// it is never used to pick a key here: every key in the set is tried.
	if !keys.verifyAny(internalcrypto.ContextOfflineProof, "", []byte(payloadB64), sig) {
		return nil, noKeyVerified(keys)
	}

	raw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, fmt.Errorf("tamga: malformed proof: the payload is not base64url: %w", err)
	}
	return checkProofV3Payload(raw, expect, maxAge, cfg.now(func() int64 { return time.Now().Unix() }))
}

func splitProofV3(proof string) (payloadB64, sigB64 string, err error) {
	rest, ok := strings.CutPrefix(proof, ProofV3Prefix)
	if !ok {
		return "", "", fmt.Errorf("tamga: malformed proof: missing %q prefix", ProofV3Prefix)
	}
	parts := strings.Split(rest, ".")
	if len(parts) != 2 || !base64URLNoPad.MatchString(parts[0]) || !base64URLNoPad.MatchString(parts[1]) {
		return "", "", fmt.Errorf("tamga: malformed proof: want v3.<payload>.<signature> in unpadded base64url")
	}
	return parts[0], parts[1], nil
}

// checkProofV3Payload runs steps 3-10 on a payload whose signature passed.
func checkProofV3Payload(raw []byte, expect ProofV3Expectation, maxAge time.Duration, now int64) (*ProofV3Payload, error) {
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
	out := &ProofV3Payload{Raw: append(json.RawMessage(nil), raw...), Dataset: wire.Dataset, KeyID: wire.KeyID, IAt: wire.IAt, V: wire.V}
	out.Account.ID = wire.Account.ID
	out.Machine.ID, out.Machine.Fingerprint = wire.Machine.ID, wire.Machine.Fingerprint
	out.License.Expiry, out.License.ID, out.License.PolicyID = wire.License.Expiry, wire.License.ID, wire.License.PolicyID
	out.License.ProductID, out.License.Status, out.License.Suspended = wire.License.ProductID, wire.License.Status, wire.License.Suspended

	if out.V != 3 {
		return nil, fmt.Errorf("%w: proof version %d, want 3", ErrInvalidPayload, out.V)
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
// built and the float64 the proof decoded to still compare equal. A side that
// cannot be normalized never compares equal.
func datasetsEqual(want, got map[string]any) bool {
	w, ok := normalizeJSON(want)
	if !ok {
		return false
	}
	g, ok := normalizeJSON(got)
	if !ok {
		return false
	}
	return reflect.DeepEqual(w, g)
}

func normalizeJSON(v any) (any, bool) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, false
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, false
	}
	return out, true
}
