package tamga

// server_machine_fixtures_test.go runs the machine files the tamga-api server
// itself produced (`cargo run --example gen_machine_file_fixtures`, copied
// into testdata/server-machine-file-fixtures with its manifest). Unlike the
// shared vectors, their payloads are full machine resources, so they pass
// through every step of Verify, including the encrypted file's
// "<nonce>.<ciphertext>" form and its fingerprint-bound HKDF key.

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
)

const serverMachineFixtureDir = "testdata/server-machine-file-fixtures"

type serverMachineFixture struct {
	LicenseKey   *string `json:"license_key"`
	Alg          string  `json:"alg"`
	File         string  `json:"file"`
	Fingerprint  string  `json:"fingerprint"`
	KID          string  `json:"kid"`
	LicenseID    string  `json:"license_id"`
	MachineID    string  `json:"machine_id"`
	PolicyID     string  `json:"policy_id"`
	PublicKeyB64 string  `json:"public_key_b64"`
	Encrypted    bool    `json:"encrypted"`
	Expired      bool    `json:"expired"`
}

func loadServerMachineFixtures(t *testing.T) map[string]serverMachineFixture {
	t.Helper()
	raw, err := os.ReadFile(serverMachineFixtureDir + "/manifest.json")
	if err != nil {
		t.Fatalf("ReadFile(manifest) error = %v", err)
	}
	var m map[string]serverMachineFixture
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if len(m) != 3 {
		t.Fatalf("manifest has %d fixtures, want 3", len(m))
	}
	return m
}

func TestMachineFileVerify_ServerFixtures(t *testing.T) {
	for name, fx := range loadServerMachineFixtures(t) {
		t.Run(name, func(t *testing.T) {
			pem, err := os.ReadFile(serverMachineFixtureDir + "/" + fx.File)
			if err != nil {
				t.Fatalf("ReadFile() error = %v", err)
			}
			file, err := ParseMachineFile(string(pem))
			if err != nil {
				t.Fatalf("ParseMachineFile() error = %v", err)
			}
			if file.Alg != fx.Alg {
				t.Fatalf("Alg = %q, manifest says %q", file.Alg, fx.Alg)
			}
			if KeyID(fx.PublicKeyB64) != fx.KID {
				t.Fatalf("KeyID(manifest key) = %q, manifest kid %q", KeyID(fx.PublicKeyB64), fx.KID)
			}
			keys, err := NewSigningKeySetFromPublicKeys(fx.PublicKeyB64)
			if err != nil {
				t.Fatalf("key set: %v", err)
			}
			licenseKey := ""
			if fx.LicenseKey != nil {
				licenseKey = *fx.LicenseKey
			}
			file.Now = atIssue()

			verified, err := file.VerifyWithKeySet(keys, licenseKey, fx.Fingerprint)
			if fx.Expired {
				var expired *ExpiredError
				if !errors.As(err, &expired) {
					t.Fatalf("VerifyWithKeySet() error = %v, want *ExpiredError", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("VerifyWithKeySet() error = %v", err)
			}
			attrs := verified.Payload.Data.Attributes
			if verified.Payload.Data.ID != fx.MachineID || attrs.Fingerprint != fx.Fingerprint ||
				attrs.LicenseID != fx.LicenseID || attrs.PolicyID != fx.PolicyID {
				t.Fatalf("payload = %+v, want the manifest's machine", verified.Payload.Data)
			}
			if verified.Payload.Claims.KeyID != fx.KID || verified.Key.ID != fx.KID {
				t.Fatalf("kid = %q / key %q, want %q", verified.Payload.Claims.KeyID, verified.Key.ID, fx.KID)
			}

			if fx.Encrypted {
				if _, err := file.VerifyWithKeySet(keys, licenseKey, "another-fingerprint"); !errors.Is(err, ErrDecryptionFailed) {
					t.Fatalf("other fingerprint: error = %v, want ErrDecryptionFailed", err)
				}
			}
		})
	}
}
