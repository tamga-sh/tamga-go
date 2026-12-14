package tamgatest

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	tamga "github.com/tamga-sh/tamga-go"
)

const (
	offlineBundlePEMHeader = "-----BEGIN TAMGA OFFLINE BUNDLE-----"
	offlineBundlePEMFooter = "-----END TAMGA OFFLINE BUNDLE-----"
	offlineRequestPrefix   = "tor1."
	pemLineWidth           = 64
)

// OfflineBundleSpec describes a .tamga offline activation bundle, the file the
// server mints in answer to a tor1 request. Hand it the request text and
// [Key.BuildOfflineBundle] answers it: ids, fingerprint, nonce and digest are
// read from the request, so the bundle imports into the activator that built
// that request. Every field is an override for a test that wants a bundle that
// is wrong in one way.
//
// The zero value of everything else is a valid activation: an encrypted
// licence file and machine file under [DefaultLicenseKey], valid for
// [DefaultFileTTL] from now.
type OfflineBundleSpec struct {
	// Request is the tor1 text being answered. When empty, set RequestNonce and
	// RequestDigest by hand.
	Request string
	// Kind is "activate" (the default) or "renew".
	Kind string
	// AccountID, ProductID, LicenseID, MachineID and Fingerprint override what
	// the request says (and, failing that, the [Default*] identifiers).
	AccountID   string
	ProductID   string
	LicenseID   string
	MachineID   string
	Fingerprint string
	// RequestNonce and RequestDigest override what is derived from Request.
	RequestNonce  string
	RequestDigest string
	// LicenseKey encrypts the two files. Empty means License.Key, then
	// [DefaultLicenseKey].
	LicenseKey string
	// Alg overrides the envelope alg ("base64+ml-dsa-87").
	Alg string
	// Machine and License tune the two inner files. Their ids, product and
	// fingerprint are filled in from the fields above unless set; setting one
	// to a different value builds a bundle whose files disagree with its
	// envelope.
	Machine MachineSpec
	// Claims are the bundle's own iat, jti and kid, and the lifetime of both
	// inner files unless License.Claims or Machine.Claims are set. The jti is
	// random when empty.
	Claims  Claims
	License LicenseSpec
	// PlainFiles builds the inner files unencrypted, to test that a verifier
	// refuses them.
	PlainFiles bool
}

// testRequest is the part of a tor1 payload a bundle builder needs.
type testRequest struct {
	AccountID   string  `json:"account_id"`
	ProductID   string  `json:"product_id"`
	LicenseID   *string `json:"license_id"`
	MachineID   *string `json:"machine_id"`
	Fingerprint string  `json:"fingerprint"`
	Nonce       string  `json:"nonce"`
}

func parseTestRequest(text string) (testRequest, string, error) {
	var req testRequest
	body, ok := strings.CutPrefix(strings.TrimSpace(text), offlineRequestPrefix)
	if !ok {
		return req, "", errors.New("tamgatest: the offline request is not a tor1 request")
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return req, "", fmt.Errorf("tamgatest: offline request base64: %w", err)
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return req, "", fmt.Errorf("tamgatest: offline request JSON: %w", err)
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(text)))
	return req, hex.EncodeToString(sum[:]), nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func derefOrEmpty(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// resolved is a spec with every default and request-derived value applied.
type resolvedBundle struct {
	machineExp                                                    *int64
	kind, accountID, productID, licenseID, machineID, fingerprint string
	nonce, digest, licenseKey                                     string
	claims                                                        Claims
	machine                                                       MachineSpec
	license                                                       LicenseSpec
}

func (s OfflineBundleSpec) resolve(signerKID string) (resolvedBundle, error) {
	var r resolvedBundle
	var req testRequest
	var digest string
	if s.Request != "" {
		var err error
		if req, digest, err = parseTestRequest(s.Request); err != nil {
			return r, err
		}
	}
	r.kind = firstNonEmpty(s.Kind, "activate")
	r.accountID = firstNonEmpty(s.AccountID, req.AccountID, DefaultAccountID)
	r.productID = firstNonEmpty(s.ProductID, req.ProductID, s.License.ProductID, DefaultProductID)
	r.licenseID = firstNonEmpty(s.LicenseID, derefOrEmpty(req.LicenseID), s.License.ID, DefaultLicenseID)
	r.machineID = firstNonEmpty(s.MachineID, derefOrEmpty(req.MachineID), s.Machine.ID, DefaultMachineID)
	r.fingerprint = firstNonEmpty(s.Fingerprint, req.Fingerprint, s.Machine.Fingerprint, DefaultFingerprint)
	r.nonce = firstNonEmpty(s.RequestNonce, req.Nonce)
	r.digest = firstNonEmpty(s.RequestDigest, digest)
	if r.nonce == "" || r.digest == "" {
		return r, errors.New("tamgatest: an offline bundle needs a Request, or both RequestNonce and RequestDigest")
	}
	r.licenseKey = firstNonEmpty(s.LicenseKey, s.License.Key, DefaultLicenseKey)

	r.claims = s.Claims
	if r.claims.ID == "" {
		id, err := randomID()
		if err != nil {
			return r, err
		}
		r.claims.ID = id
	}
	inherit := func(own Claims) (Claims, error) {
		if own != (Claims{}) {
			return own, nil
		}
		id, err := randomID()
		return Claims{IssuedAt: r.claims.IssuedAt, ExpiresAt: r.claims.ExpiresAt, NoExpiry: r.claims.NoExpiry, ID: id}, err
	}
	// Freeze iat so the bundle and its files agree even when it defaults to now.
	r.claims.IssuedAt = r.claims.issuedAt()
	var err error
	r.license = s.License
	r.license.ID, r.license.ProductID, r.license.Key = firstNonEmpty(s.License.ID, r.licenseID), r.productID, r.licenseKey
	if r.license.Claims, err = inherit(s.License.Claims); err != nil {
		return r, err
	}
	r.machine = s.Machine
	r.machine.ID = firstNonEmpty(s.Machine.ID, r.machineID)
	r.machine.LicenseID = firstNonEmpty(s.Machine.LicenseID, r.license.ID)
	r.machine.Fingerprint = firstNonEmpty(s.Machine.Fingerprint, r.fingerprint)
	if r.machine.Claims, err = inherit(s.Machine.Claims); err != nil {
		return r, err
	}
	if exp, ok := r.machine.Claims.meta(signerKID)["exp"].(int64); ok {
		r.machineExp = &exp
	}
	return r, nil
}

func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("tamgatest: random id: %w", err)
	}
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

type bundleAttributes struct {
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

type bundleMeta struct {
	EXP *int64 `json:"exp,omitempty"`
	JTI string `json:"jti"`
	KID string `json:"kid"`
	IAT int64  `json:"iat"`
}

type bundlePayload struct {
	Data struct {
		Type       string           `json:"type"`
		ID         string           `json:"id"`
		Attributes bundleAttributes `json:"attributes"`
	} `json:"data"`
	Meta bundleMeta `json:"meta"`
}

// offlinePayload renders {"data":{...},"meta":{...}} with both inner files
// built and signed by k.
func (k *Key) offlinePayload(s OfflineBundleSpec) ([]byte, error) {
	r, err := s.resolve(k.kid)
	if err != nil {
		return nil, err
	}
	buildLic, buildMach := k.EncryptedLicenseFile, func(m MachineSpec) (string, error) { return k.EncryptedMachineFile(m, r.licenseKey) }
	if s.PlainFiles {
		buildLic, buildMach = k.LicenseFile, k.MachineFile
	}
	licFile, err := buildLic(r.license)
	if err != nil {
		return nil, err
	}
	machFile, err := buildMach(r.machine)
	if err != nil {
		return nil, err
	}
	var p bundlePayload
	p.Data.Type, p.Data.ID = "offline-bundles", r.claims.ID
	p.Data.Attributes = bundleAttributes{
		Kind: r.kind, AccountID: r.accountID, ProductID: r.productID, LicenseID: r.licenseID, MachineID: r.machineID,
		Fingerprint: r.fingerprint, RequestNonce: r.nonce, RequestDigest: r.digest,
		LicenseFile: licFile, MachineFile: machFile,
	}
	p.Meta = bundleMeta{IAT: r.claims.IssuedAt.Unix(), EXP: r.machineExp, JTI: r.claims.ID, KID: firstNonEmpty(r.claims.KeyID, k.kid)}
	return json.Marshal(p)
}

// BuildOfflineBundle builds the .tamga bundle the server would mint for spec,
// signed by k: an envelope {enc, sig, alg} signed over enc with the context
// "tamga/offline-bundle/v1", around two encrypted files that pass
// [tamga.VerifyLicenseAndMachine]. The signature is randomised, like the real
// one.
func (k *Key) BuildOfflineBundle(spec OfflineBundleSpec) (string, error) {
	payload, err := k.offlinePayload(spec)
	if err != nil {
		return "", err
	}
	return k.signOfflineBundle(payload, spec.Alg)
}

// SignOfflineBundle wraps payload, taken as is, in a .tamga envelope signed by
// k. The payload is not validated, so a test can build a malformed one.
func (k *Key) SignOfflineBundle(payload []byte) (string, error) {
	return k.signOfflineBundle(payload, "")
}

func (k *Key) signOfflineBundle(payload []byte, alg string) (string, error) {
	enc := base64.StdEncoding.EncodeToString(payload)
	sig, err := k.Sign([]byte(enc), ContextOfflineBundle)
	if err != nil {
		return "", err
	}
	return WrapOfflineBundle(enc, base64.StdEncoding.EncodeToString(sig), firstNonEmpty(alg, tamga.AlgBase64MLDSA87))
}

// WrapOfflineBundle writes an envelope with the given fields, wrapped in the
// .tamga PEM markers at 64 columns. It signs nothing: use it to build a bundle
// with a wrong signature, a signature over other bytes, or a wrong alg.
func WrapOfflineBundle(enc, sig, alg string) (string, error) {
	envelope, err := json.Marshal(struct {
		Enc string `json:"enc"`
		Sig string `json:"sig"`
		Alg string `json:"alg"`
	}{enc, sig, alg})
	if err != nil {
		return "", fmt.Errorf("tamgatest: encode bundle envelope: %w", err)
	}
	body := base64.StdEncoding.EncodeToString(envelope)
	var b strings.Builder
	b.WriteString(offlineBundlePEMHeader + "\n")
	for len(body) > pemLineWidth {
		b.WriteString(body[:pemLineWidth] + "\n")
		body = body[pemLineWidth:]
	}
	b.WriteString(body + "\n" + offlineBundlePEMFooter + "\n")
	return b.String(), nil
}
