package tamgatest_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tamga-sh/tamga-go/tamgatest"
)

func decodeBundle(t *testing.T, bundle string) (env struct{ Enc, Sig, Alg string }, payload map[string]any) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(bundle), "\n")
	if lines[0] != "-----BEGIN TAMGA OFFLINE BUNDLE-----" || lines[len(lines)-1] != "-----END TAMGA OFFLINE BUNDLE-----" {
		t.Fatalf("markers: %q ... %q", lines[0], lines[len(lines)-1])
	}
	for _, l := range lines[1 : len(lines)-1] {
		if len(l) > 64 {
			t.Fatalf("line of %d columns", len(l))
		}
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(lines[1:len(lines)-1], ""))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	inner, _ := base64.StdEncoding.DecodeString(env.Enc)
	if err := json.Unmarshal(inner, &payload); err != nil {
		t.Fatal(err)
	}
	return env, payload
}

func TestBuildOfflineBundle_ShapeAndDefaults(t *testing.T) {
	k, err := tamgatest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := k.BuildOfflineBundle(tamgatest.OfflineBundleSpec{
		RequestNonce: "n", RequestDigest: "d",
		Claims: tamgatest.Claims{IssuedAt: time.Unix(100, 0), ExpiresAt: time.Unix(200, 0), ID: "j"},
	})
	if err != nil {
		t.Fatal(err)
	}
	env, p := decodeBundle(t, b)
	if env.Alg != "base64+ml-dsa-87" {
		t.Fatalf("alg = %s", env.Alg)
	}
	sig, _ := base64.StdEncoding.DecodeString(env.Sig)
	if len(sig) != 4627 {
		t.Fatalf("signature is %d bytes", len(sig))
	}
	data := p["data"].(map[string]any)
	attrs := data["attributes"].(map[string]any)
	meta := p["meta"].(map[string]any)
	if data["type"] != "offline-bundles" || data["id"] != "j" || meta["jti"] != "j" || meta["kid"] != k.KeyID() ||
		meta["iat"] != float64(100) || meta["exp"] != float64(200) || attrs["kind"] != "activate" ||
		attrs["request_nonce"] != "n" || attrs["license_id"] != tamgatest.DefaultLicenseID {
		t.Fatalf("payload = %v", p)
	}
	for _, f := range []string{"license_file", "machine_file"} {
		if !strings.Contains(attrs[f].(string), "BEGIN") {
			t.Errorf("%s is not a PEM file", f)
		}
	}
}

func TestBuildOfflineBundle_NoExpiryAndErrors(t *testing.T) {
	k, _ := tamgatest.GenerateKey()
	b, err := k.BuildOfflineBundle(tamgatest.OfflineBundleSpec{
		RequestNonce: "n", RequestDigest: "d", PlainFiles: true, Alg: "x",
		Claims: tamgatest.Claims{NoExpiry: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	env, p := decodeBundle(t, b)
	if _, has := p["meta"].(map[string]any)["exp"]; has || env.Alg != "x" {
		t.Fatalf("alg %s payload %v", env.Alg, p)
	}
	for name, spec := range map[string]tamgatest.OfflineBundleSpec{
		"nothing to answer": {},
		"bad prefix":        {Request: "nope"},
		"bad base64":        {Request: "tor1.!!"},
		"bad json":          {Request: "tor1." + base64.RawURLEncoding.EncodeToString([]byte("x"))},
	} {
		if _, err := k.BuildOfflineBundle(spec); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
