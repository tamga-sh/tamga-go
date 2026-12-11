package tamgatest

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	tamga "github.com/tamga-sh/tamga-go"
	internalcrypto "github.com/tamga-sh/tamga-go/internal/crypto"
)

const (
	licenseFilePEMHeader = "-----BEGIN LICENSE FILE-----"
	licenseFilePEMFooter = "-----END LICENSE FILE-----"
	machineFilePEMHeader = "-----BEGIN MACHINE FILE-----"
	machineFilePEMFooter = "-----END MACHINE FILE-----"
	gcmNonceSize         = 12
)

// LicenseSpec describes a licence file's payload. The zero value is a valid
// active, unexpired licence with the [Default*] identifiers, no entitlements
// and a file valid for [DefaultFileTTL].
type LicenseSpec struct {
	// Expiry is the licence's own expiry (attribute "expiry"). Nil means the
	// licence never expires.
	Expiry *time.Time
	// MaxMachines is the "max_machines" attribute. Nil means unlimited.
	MaxMachines *int32
	// Metadata is the licence's "metadata" object. Nil means {}.
	Metadata map[string]any
	// Attributes overrides or adds any licence attribute by its wire name,
	// after every other field is applied. A nil value writes JSON null.
	Attributes map[string]any
	// ID is the resource id. Empty means [DefaultLicenseID].
	ID string
	// PolicyID is empty for [DefaultPolicyID].
	PolicyID string
	// ProductID is empty for [DefaultProductID].
	ProductID string
	// Key is the licence key carried in the payload. Empty means
	// [DefaultLicenseKey]. An encrypted file derives its AES key from it.
	Key string
	// Name is the licence name. Empty means "test-license".
	Name string
	// Status is empty for "ACTIVE" ("SUSPENDED" when Suspended is set).
	Status string
	// Entitlements are the entitlement codes; they are signed sorted.
	Entitlements []string
	// Claims are the signed iat/exp/jti/kid claims.
	Claims Claims
	// Suspended sets the "suspended" attribute.
	Suspended bool
}

func (s LicenseSpec) licenseKey() string { return orDefault(s.Key, DefaultLicenseKey) }

// Payload renders the licence payload, {"data":{...},"meta":{...}}, with
// signerKID as the kid claim unless Claims.KeyID sets one. It is what the
// licence-file builders sign; use it to inspect a payload or to start from it
// and edit it before [Key.SignLicenseFile].
func (s LicenseSpec) Payload(signerKID string) ([]byte, error) {
	status := s.Status
	if status == "" {
		status = "ACTIVE"
		if s.Suspended {
			status = "SUSPENDED"
		}
	}
	now := formatTime(s.Claims.issuedAt())
	var expiry any
	if s.Expiry != nil {
		expiry = formatTime(*s.Expiry)
	}
	var metadata any = map[string]any{}
	if s.Metadata != nil {
		metadata = s.Metadata
	}
	var maxMachines any
	if s.MaxMachines != nil {
		maxMachines = *s.MaxMachines
	}
	attrs := overlay(map[string]any{
		"policy_id":         orDefault(s.PolicyID, DefaultPolicyID),
		"product_id":        orDefault(s.ProductID, DefaultProductID),
		"owner_id":          nil,
		"group_id":          nil,
		"environment_id":    nil,
		"name":              orDefault(s.Name, "test-license"),
		"key":               s.licenseKey(),
		"status":            status,
		"expiry":            expiry,
		"suspended":         s.Suspended,
		"protected":         false,
		"scheme":            nil,
		"encrypted":         false,
		"strict":            false,
		"floating":          false,
		"max_machines":      maxMachines,
		"max_users":         nil,
		"max_cores":         nil,
		"max_memory":        nil,
		"max_disk":          nil,
		"max_processes":     nil,
		"entitlements":      sortedCopy(s.Entitlements),
		"last_validated_at": nil,
		"last_check_in_at":  nil,
		"last_check_out_at": now,
		"machines_count":    0,
		"metadata":          metadata,
		"created":           now,
		"updated":           now,
	}, s.Attributes)
	return json.Marshal(map[string]any{
		"data": map[string]any{
			"type":       "licenses",
			"id":         orDefault(s.ID, DefaultLicenseID),
			"attributes": attrs,
		},
		"meta": s.Claims.meta(signerKID),
	})
}

// LicenseFile builds a plain (base64) .lic file for spec, signed by k.
func (k *Key) LicenseFile(spec LicenseSpec) (string, error) {
	payload, err := spec.Payload(k.kid)
	if err != nil {
		return "", err
	}
	return k.SignLicenseFile(payload)
}

// EncryptedLicenseFile builds an AES-256-GCM encrypted .lic file for spec,
// signed by k. The AES key is derived from the licence key the way the SDK's
// decryptor expects: spec.Key, or [DefaultLicenseKey].
func (k *Key) EncryptedLicenseFile(spec LicenseSpec) (string, error) {
	payload, err := spec.Payload(k.kid)
	if err != nil {
		return "", err
	}
	return k.SignEncryptedLicenseFile(payload, spec.licenseKey())
}

// SignLicenseFile wraps payload, taken as is, in a plain .lic file signed by
// k. The payload is not validated, so a test can build a malformed one.
func (k *Key) SignLicenseFile(payload []byte) (string, error) {
	enc := base64.StdEncoding.EncodeToString(payload)
	return k.certificate(licenseFilePEMHeader, licenseFilePEMFooter, ContextLicenseFile, enc, tamga.AlgBase64MLDSA87)
}

// SignEncryptedLicenseFile encrypts payload, taken as is, under the key
// derived from licenseKey and wraps it in a .lic file signed by k.
func (k *Key) SignEncryptedLicenseFile(payload []byte, licenseKey string) (string, error) {
	if licenseKey == "" {
		return "", errors.New("tamgatest: an encrypted licence file needs a licence key")
	}
	aesKey, err := internalcrypto.DeriveLicenseFileKey(licenseKey)
	if err != nil {
		return "", err
	}
	nonce, sealed, err := seal(aesKey, payload)
	if err != nil {
		return "", err
	}
	// The licence-file enc is one base64 string over nonce || ciphertext || tag.
	enc := base64.StdEncoding.EncodeToString(append(nonce, sealed...))
	return k.certificate(licenseFilePEMHeader, licenseFilePEMFooter, ContextLicenseFile, enc, tamga.AlgAES256GCMMLDSA87)
}

// certificate signs the enc string (never its decoded bytes) and wraps
// {enc, sig, alg} in PEM.
func (k *Key) certificate(header, footer string, ctx Context, enc, alg string) (string, error) {
	sig, err := k.Sign([]byte(enc), ctx)
	if err != nil {
		return "", err
	}
	certJSON, err := json.Marshal(struct {
		Enc string `json:"enc"`
		Sig string `json:"sig"`
		Alg string `json:"alg"`
	}{enc, base64.StdEncoding.EncodeToString(sig), alg})
	if err != nil {
		return "", fmt.Errorf("tamgatest: encode certificate: %w", err)
	}
	return header + "\n" + base64.StdEncoding.EncodeToString(certJSON) + "\n" + footer, nil
}

// seal encrypts plaintext with a fresh random nonce.
func seal(key [32]byte, plaintext []byte) (nonce, sealed []byte, err error) {
	nonce = make([]byte, gcmNonceSize)
	if _, readErr := rand.Read(nonce); readErr != nil {
		return nil, nil, fmt.Errorf("tamgatest: nonce: %w", readErr)
	}
	sealed, err = internalcrypto.SealAESGCM(key, nonce, plaintext)
	if err != nil {
		return nil, nil, err
	}
	return nonce, sealed, nil
}
