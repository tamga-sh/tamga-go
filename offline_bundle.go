package tamga

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	internalcrypto "github.com/tamga-sh/tamga-go/internal/crypto"
)

const (
	offlineBundlePEMHeader = "-----BEGIN TAMGA OFFLINE BUNDLE-----"
	offlineBundlePEMFooter = "-----END TAMGA OFFLINE BUNDLE-----"
	// maxOfflineBundleBytes bounds what is decoded. A real bundle is 25-30 KB;
	// the cap only stops a hostile file from being buffered whole.
	maxOfflineBundleBytes = 1 << 20
	bundleTypeName        = "offline-bundles"
)

// offlineEnvelope is the {enc, sig, alg} JSON inside the PEM markers.
type offlineEnvelope struct {
	Enc string `json:"enc"`
	Sig string `json:"sig"`
	Alg string `json:"alg"`
}

type offlineBundleAttributes struct {
	Kind          string `json:"kind"`
	AccountID     string `json:"account_id"`
	ProductID     string `json:"product_id"`
	LicenseID     string `json:"license_id"`
	MachineID     string `json:"machine_id"`
	Fingerprint   string `json:"fingerprint"`
	RequestNonce  string `json:"request_nonce"`
	RequestDigest string `json:"request_digest"`
	LicenseFile   string `json:"license_file"`
	MachineFile   string `json:"machine_file"`
}

type offlineBundleMeta struct {
	EXP *int64 `json:"exp"`
	JTI string `json:"jti"`
	KID string `json:"kid"`
	IAT int64  `json:"iat"`
}

type offlineBundlePayload struct {
	Meta *offlineBundleMeta `json:"meta"`
	Data struct {
		Type       string                  `json:"type"`
		ID         string                  `json:"id"`
		Attributes offlineBundleAttributes `json:"attributes"`
	} `json:"data"`
}

func bundleInvalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrOfflineBundleInvalid, fmt.Sprintf(format, args...))
}

// parseOfflineEnvelope strips the PEM markers and decodes the envelope. It
// reads structure only: nothing in it is trusted until its signature verifies.
func parseOfflineEnvelope(text string) (offlineEnvelope, error) {
	var env offlineEnvelope
	if len(text) > maxOfflineBundleBytes {
		return env, bundleInvalid("the bundle is larger than %d bytes", maxOfflineBundleBytes)
	}
	body, err := stripPEM(text, offlineBundlePEMHeader, offlineBundlePEMFooter)
	if err != nil {
		return env, bundleInvalid("missing the BEGIN/END TAMGA OFFLINE BUNDLE markers")
	}
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return env, bundleInvalid("the body is not base64")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return env, bundleInvalid("the envelope is not the expected JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return env, bundleInvalid("trailing data after the envelope")
	}
	if env.Alg != AlgBase64MLDSA87 {
		return env, bundleInvalid("alg is not %q", AlgBase64MLDSA87)
	}
	return env, nil
}

// verifyOfflineEnvelope checks the signature over the enc string (never its
// decoded bytes) under the compiled-in key set and returns the decoded payload.
// A bad signature, an unknown key and a wrong context are one error. Because
// the kid sits inside the signed bytes it cannot pick the key before the
// signature is known, so every key in the set is tried.
func verifyOfflineEnvelope(env offlineEnvelope, keys *SigningKeySet) (*offlineBundlePayload, error) {
	if keys.Len() == 0 {
		return nil, fmt.Errorf("%w: no ML-DSA-87 signing keys were supplied", ErrNoUsableSigningKey)
	}
	sig, err := base64.StdEncoding.DecodeString(env.Sig)
	if err != nil || len(sig) != internalcrypto.MLDSA87SignatureSize {
		return nil, bundleInvalid("the signature is malformed")
	}
	if !keys.verifyAny(internalcrypto.ContextOfflineBundle, "", []byte(env.Enc), sig) {
		return nil, bundleInvalid("the signature does not verify")
	}
	raw, err := base64.StdEncoding.DecodeString(env.Enc)
	if err != nil {
		return nil, bundleInvalid("the signed payload is not base64")
	}
	var payload offlineBundlePayload
	// Signed by the account, so a member added by a newer server is tolerated.
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, bundleInvalid("the signed payload is not the expected JSON")
	}
	return &payload, nil
}

// checkShape enforces what a bundle must carry, independent of the device.
func (p *offlineBundlePayload) checkShape() error {
	a := p.Data.Attributes
	switch {
	case p.Meta == nil:
		return fmt.Errorf("%w: the bundle carries no meta claims", ErrMissingClaims)
	case p.Data.Type != bundleTypeName:
		return fmt.Errorf("%w: the signed resource is not an offline bundle", ErrInvalidPayload)
	case a.Kind != string(OfflineActivate) && a.Kind != string(OfflineRenew):
		return fmt.Errorf("%w: a bundle answers activate or renew, not %q", ErrInvalidPayload, a.Kind)
	case p.Data.ID == "" || !constantTimeEqual(p.Data.ID, p.Meta.JTI):
		return fmt.Errorf("%w: the bundle id is not its jti", ErrInvalidPayload)
	case a.LicenseID == "" || a.MachineID == "" || a.RequestNonce == "" || a.RequestDigest == "" ||
		a.LicenseFile == "" || a.MachineFile == "":
		return fmt.Errorf("%w: the bundle lacks a required attribute", ErrInvalidPayload)
	}
	return nil
}

func trimBundle(text string) string { return strings.TrimSpace(text) }
