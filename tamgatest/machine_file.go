package tamgatest

import (
	"encoding/base64"
	"encoding/json"
	"errors"

	tamga "github.com/tamga-sh/tamga-go"
	internalcrypto "github.com/tamga-sh/tamga-go/internal/crypto"
)

// MachineSpec describes a machine file's payload. The zero value is a machine
// of the default licence, with the default fingerprint, that was never
// heartbeated, in a file valid for [DefaultFileTTL].
type MachineSpec struct {
	// Attributes overrides or adds any machine attribute by its wire name,
	// after every other field is applied. A nil value writes JSON null.
	Attributes map[string]any
	// Metadata is the machine's "metadata" object. Nil means {}.
	Metadata map[string]any
	// ID is the resource id. Empty means [DefaultMachineID].
	ID string
	// LicenseID is empty for [DefaultLicenseID].
	LicenseID string
	// PolicyID is empty for [DefaultPolicyID].
	PolicyID string
	// Fingerprint is empty for [DefaultFingerprint]. An encrypted file
	// derives its AES key from it and the licence key.
	Fingerprint string
	// Hostname is empty for "test-host".
	Hostname string
	// Platform is empty for "linux".
	Platform string
	// Name is empty for "test-machine".
	Name string
	// Claims are the signed iat/exp/jti/kid claims.
	Claims Claims
}

func (s MachineSpec) fingerprint() string { return orDefault(s.Fingerprint, DefaultFingerprint) }

// Payload renders the machine payload, {"data":{...},"meta":{...}}, with
// signerKID as the kid claim unless Claims.KeyID sets one.
func (s MachineSpec) Payload(signerKID string) ([]byte, error) {
	now := formatTime(s.Claims.issuedAt())
	var metadata any = map[string]any{}
	if s.Metadata != nil {
		metadata = s.Metadata
	}
	attrs := overlay(map[string]any{
		"license_id":                orDefault(s.LicenseID, DefaultLicenseID),
		"policy_id":                 orDefault(s.PolicyID, DefaultPolicyID),
		"owner_id":                  nil,
		"group_id":                  nil,
		"environment_id":            nil,
		"fingerprint":               s.fingerprint(),
		"cores":                     8,
		"memory":                    16384,
		"disk":                      nil,
		"ip":                        nil,
		"hostname":                  orDefault(s.Hostname, "test-host"),
		"platform":                  orDefault(s.Platform, "linux"),
		"name":                      orDefault(s.Name, "test-machine"),
		"heartbeat_status":          "NOT_STARTED",
		"last_heartbeat_at":         nil,
		"next_heartbeat_at":         nil,
		"last_check_out_at":         now,
		"fingerprint_scheme":        "tamga-hw-v1",
		"fingerprint_source":        "smbios-system-uuid",
		"fingerprint_strength":      "HARDWARE",
		"fingerprint_below_minimum": false,
		"metadata":                  metadata,
		"created":                   now,
		"updated":                   now,
	}, s.Attributes)
	return json.Marshal(map[string]any{
		"data": map[string]any{
			"type":       "machines",
			"id":         orDefault(s.ID, DefaultMachineID),
			"attributes": attrs,
		},
		"meta": s.Claims.meta(signerKID),
	})
}

// MachineFile builds a plain (base64) .machine file for spec, signed by k.
func (k *Key) MachineFile(spec MachineSpec) (string, error) {
	payload, err := spec.Payload(k.kid)
	if err != nil {
		return "", err
	}
	return k.SignMachineFile(payload)
}

// EncryptedMachineFile builds an AES-256-GCM encrypted .machine file for
// spec, signed by k. The AES key is derived from licenseKey and the spec's
// fingerprint, the way the SDK's decryptor expects; licenseKey is the
// licence's key (usually [DefaultLicenseKey] or LicenseSpec.Key), because a
// machine payload does not carry it.
func (k *Key) EncryptedMachineFile(spec MachineSpec, licenseKey string) (string, error) {
	payload, err := spec.Payload(k.kid)
	if err != nil {
		return "", err
	}
	return k.SignEncryptedMachineFile(payload, licenseKey, spec.fingerprint())
}

// SignMachineFile wraps payload, taken as is, in a plain .machine file signed
// by k. The payload is not validated, so a test can build a malformed one.
func (k *Key) SignMachineFile(payload []byte) (string, error) {
	enc := base64.StdEncoding.EncodeToString(payload)
	return k.certificate(machineFilePEMHeader, machineFilePEMFooter, ContextMachineFile, enc, tamga.AlgBase64MLDSA87)
}

// SignEncryptedMachineFile encrypts payload, taken as is, under the key
// derived from licenseKey and fingerprint and wraps it in a .machine file
// signed by k.
func (k *Key) SignEncryptedMachineFile(payload []byte, licenseKey, fingerprint string) (string, error) {
	if licenseKey == "" || fingerprint == "" {
		return "", errors.New("tamgatest: an encrypted machine file needs a licence key and a fingerprint")
	}
	aesKey, err := internalcrypto.DeriveMachineFileKey(licenseKey, fingerprint)
	if err != nil {
		return "", err
	}
	nonce, sealed, err := seal(aesKey, payload)
	if err != nil {
		return "", err
	}
	// The machine-file enc is "<base64 nonce>.<base64 ciphertext || tag>".
	enc := base64.StdEncoding.EncodeToString(nonce) + "." + base64.StdEncoding.EncodeToString(sealed)
	return k.certificate(machineFilePEMHeader, machineFilePEMFooter, ContextMachineFile, enc, tamga.AlgAES256GCMMLDSA87)
}
