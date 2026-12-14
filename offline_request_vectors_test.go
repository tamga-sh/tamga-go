package tamga

// A13: the request builder must produce the byte layout of the shared
// offline-request-v1 vectors (null vs omitted ids, member order, escaping).
// The vectors are copies of the API's, see testdata/offline-vectors/PROVENANCE.md.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

type requestVectorFile struct {
	Cases []requestVectorCase `json:"cases"`
}

type requestVectorCase struct {
	Inputs     *requestVectorInputs `json:"inputs"`
	BuildExact *bool                `json:"build_exact"`
	Name       string               `json:"name"`
	Text       string               `json:"text"`
	Digest     string               `json:"digest"`
	Expect     string               `json:"expect"`
}

type requestVectorInputs struct {
	LicenseID       *string `json:"license_id"`
	MachineID       *string `json:"machine_id"`
	Kind            string  `json:"kind"`
	AccountID       string  `json:"account_id"`
	ProductID       string  `json:"product_id"`
	Fingerprint     string  `json:"fingerprint"`
	Nonce           string  `json:"nonce"`
	SDK             string  `json:"sdk"`
	FingerprintMeta struct {
		Source *string `json:"source"`
		Scheme string  `json:"scheme"`
	} `json:"fingerprint_meta"`
	Machine struct {
		Name     string `json:"name"`
		Hostname string `json:"hostname"`
		Platform string `json:"platform"`
		Cores    int    `json:"cores"`
		Memory   int64  `json:"memory"`
		Disk     int64  `json:"disk"`
	} `json:"machine"`
	IAT int64 `json:"iat"`
}

func (in requestVectorInputs) fields() offlineRequestFields {
	f := offlineRequestFields{
		kind:        OfflineRequestKind(in.Kind),
		accountID:   in.AccountID,
		productID:   in.ProductID,
		fingerprint: in.Fingerprint,
		scheme:      in.FingerprintMeta.Scheme,
		nonce:       in.Nonce,
		sdk:         in.SDK,
		iat:         in.IAT,
		machine: OfflineMachineInfo{
			Name: in.Machine.Name, Hostname: in.Machine.Hostname, Platform: in.Machine.Platform,
			Cores: in.Machine.Cores, Memory: in.Machine.Memory, Disk: in.Machine.Disk,
		},
	}
	if in.FingerprintMeta.Source != nil {
		f.source = *in.FingerprintMeta.Source
	}
	if in.LicenseID != nil {
		f.licenseID = *in.LicenseID
	}
	if in.MachineID != nil {
		f.machineID = *in.MachineID
	}
	return f
}

func loadRequestVectors(t *testing.T) []requestVectorCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/offline-vectors/offline-request-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var file requestVectorFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) == 0 {
		t.Fatal("no request vectors")
	}
	return file.Cases
}

// decodeRequestPayload returns the JSON payload of a tor1 text as a generic value.
func decodeRequestPayload(t *testing.T, text string) any {
	t.Helper()
	body, ok := strings.CutPrefix(text, offlineRequestPrefix)
	if !ok {
		t.Fatalf("no tor1 prefix: %.20s", text)
	}
	payload, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(payload, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestOfflineRequestVectors_BuilderIsByteEqual(t *testing.T) {
	built, exact := 0, 0
	for _, c := range loadRequestVectors(t) {
		if c.Inputs == nil {
			continue
		}
		t.Run(c.Name, func(t *testing.T) {
			req, digest, err := finishOfflineRequest(c.Inputs.fields(), "")
			if c.BuildExact != nil && *c.BuildExact {
				if err != nil {
					t.Fatalf("build: %v", err)
				}
				if req.Text != c.Text {
					t.Fatalf("text differs from the vector\n got %s\nwant %s", req.Text, c.Text)
				}
				if digest != c.Digest {
					t.Fatalf("digest = %s, want %s", digest, c.Digest)
				}
				sum := sha256.Sum256([]byte(req.Text))
				if hex.EncodeToString(sum[:]) != c.Digest {
					t.Fatal("vector digest is not the SHA-256 of its text")
				}
				exact++
				return
			}
			// build_exact false: the escaping or id case may differ, the meaning may not.
			if err != nil {
				if errors.Is(err, ErrOfflineConfig) && strings.Contains(c.Name, "upper_case") {
					return // this SDK accepts lower-case canonical ids only
				}
				t.Fatalf("build: %v", err)
			}
			if !reflect.DeepEqual(decodeRequestPayload(t, req.Text), decodeRequestPayload(t, c.Text)) {
				t.Fatalf("payload differs in meaning\n got %s\nwant %s", req.Text, c.Text)
			}
			built++
		})
	}
	if exact < 9 {
		t.Fatalf("only %d byte-exact vectors ran, want at least 9", exact)
	}
	if built == 0 {
		t.Fatal("no build_exact=false vector ran")
	}
}
