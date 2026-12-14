package tamga

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	internalcrypto "github.com/tamga-sh/tamga-go/internal/crypto"
)

const (
	offlineBundlePEMHeader = "-----BEGIN TAMGA OFFLINE BUNDLE-----"
	offlineBundlePEMFooter = "-----END TAMGA OFFLINE BUNDLE-----"
	// maxOfflineBundleBytes bounds what is decoded. A real bundle is about 46 KB;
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

// bundleInvalid is a post-signature structural failure: the bundle is authentic
// but not what it must be, so the message may say what.
func bundleInvalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrOfflineBundleInvalid, fmt.Sprintf(format, args...))
}

// parseOfflineEnvelope strips the PEM markers and decodes the envelope. It
// reads structure only: nothing in it is trusted until its signature verifies.
// Every failure here, and in the signature check after it, is the bare
// ErrOfflineBundleInvalid with one fixed message, so nothing about an
// unauthenticated file (its size, markers, alg, encoding or key) can be probed.
// Members the envelope does not know are ignored: the signature covers enc, and
// a newer server adding one must not break deployed apps.
func parseOfflineEnvelope(text string) (offlineEnvelope, error) {
	var env offlineEnvelope
	if len(text) > maxOfflineBundleBytes {
		return env, ErrOfflineBundleInvalid
	}
	body, err := stripPEM(text, offlineBundlePEMHeader, offlineBundlePEMFooter)
	if err != nil {
		return env, ErrOfflineBundleInvalid
	}
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return env, ErrOfflineBundleInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&env); err != nil {
		return env, ErrOfflineBundleInvalid
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return env, ErrOfflineBundleInvalid
	}
	if env.Alg != AlgBase64MLDSA87 {
		return env, ErrOfflineBundleInvalid
	}
	return env, nil
}

// verifyOfflineEnvelope checks the signature over the enc string (never its
// decoded bytes) under the compiled-in key set and returns the decoded payload.
// A bad signature, an unknown key and a wrong context are one error. Because
// the kid sits inside the signed bytes it cannot pick the key before the
// signature is known, so every key in the set is tried.
//
// liveOnly restricts the signer to live (active, non-retired) keys. A bundle
// being imported is fresh, so only a live key may have signed it; one already
// installed may predate a rotation, so verifying it accepts any key in the set.
func verifyOfflineEnvelope(env offlineEnvelope, keys *SigningKeySet, liveOnly bool) (*offlineBundlePayload, error) {
	if keys.Len() == 0 {
		return nil, fmt.Errorf("%w: no ML-DSA-87 signing keys were supplied", ErrNoUsableSigningKey)
	}
	sig, err := base64.StdEncoding.DecodeString(env.Sig)
	// Go's decoder skips line breaks and accepts stray trailing bits: only the
	// canonical text is accepted, so nothing can ride along inside the field.
	if err != nil || len(sig) != internalcrypto.MLDSA87SignatureSize ||
		base64.StdEncoding.EncodeToString(sig) != env.Sig {
		return nil, ErrOfflineBundleInvalid
	}
	if !keys.verifyBundle([]byte(env.Enc), sig, liveOnly) {
		return nil, ErrOfflineBundleInvalid
	}
	raw, err := base64.StdEncoding.DecodeString(env.Enc)
	if err != nil {
		return nil, bundleInvalid("the signed payload is not base64")
	}
	if base64.StdEncoding.EncodeToString(raw) != env.Enc {
		return nil, bundleInvalid("the signed payload is not canonical base64")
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
		return bundleInvalid("the bundle carries no meta claims")
	case p.Data.Type != bundleTypeName:
		return bundleInvalid("the signed resource is not an offline bundle")
	case a.Kind != string(OfflineActivate) && a.Kind != string(OfflineRenew):
		return bundleInvalid("a bundle answers activate or renew, not %q", a.Kind)
	case p.Data.ID == "" || !constantTimeEqual(p.Data.ID, p.Meta.JTI):
		return bundleInvalid("the bundle id is not its jti")
	case a.LicenseID == "" || a.MachineID == "" || a.RequestNonce == "" || a.RequestDigest == "" ||
		a.LicenseFile == "" || a.MachineFile == "":
		return bundleInvalid("the bundle lacks a required attribute")
	case !isCanonicalNonce(a.RequestNonce):
		return bundleInvalid("the bundle echoes a request nonce that is not canonical base64url")
	case !isLowerHexDigest(a.RequestDigest):
		return bundleInvalid("the bundle echoes a request digest that is not lower-case hex SHA-256")
	case p.Meta.IAT < 0:
		return bundleInvalid("the bundle was issued before the epoch")
	case p.Meta.EXP != nil && *p.Meta.EXP <= p.Meta.IAT:
		return bundleInvalid("the bundle does not expire after it was issued")
	}
	return nil
}

// isCanonicalNonce reports whether s is base64url without padding of exactly
// offlineNonceBytes bytes, with no stray trailing bits: the form the request
// carries and the bundle echoes verbatim.
func isCanonicalNonce(s string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(raw) == offlineNonceBytes && base64.RawURLEncoding.EncodeToString(raw) == s
}

// isLowerHexDigest reports whether s is 64 lower-case hex characters.
func isLowerHexDigest(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// canonicalBundle re-armours the signed enc and sig (and alg) of env: what is
// stored for an installed bundle, so padding the signature does not cover
// (unknown envelope members, blank lines, long lines) never reaches the sealed
// record.
func canonicalBundle(env offlineEnvelope) string {
	raw, _ := json.Marshal(offlineEnvelope{Enc: env.Enc, Sig: env.Sig, Alg: env.Alg}) // three strings: cannot fail
	body := base64.StdEncoding.EncodeToString(raw)
	var b strings.Builder
	b.WriteString(offlineBundlePEMHeader + "\n")
	for len(body) > 64 {
		b.WriteString(body[:64] + "\n")
		body = body[64:]
	}
	b.WriteString(body + "\n" + offlineBundlePEMFooter + "\n")
	return b.String()
}

// verifyBundle reports whether sig is a valid bundle signature of enc under a
// key of the set (a live one only, when liveOnly).
func (s *SigningKeySet) verifyBundle(enc, sig []byte, liveOnly bool) bool {
	if s == nil {
		return false
	}
	for _, e := range s.entries {
		if liveOnly && !e.key.isLive() {
			continue
		}
		if internalcrypto.VerifyMLDSA87(e.publicKey, internalcrypto.ContextOfflineBundle, enc, sig) {
			return true
		}
	}
	return false
}
