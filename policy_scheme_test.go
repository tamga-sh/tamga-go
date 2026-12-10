package tamga

import (
	"encoding/json"
	"testing"
)

func TestResolveScheme(t *testing.T) {
	empty := ""
	mldsa := "ML_DSA_87_SIGN"
	for name, tc := range map[string]struct {
		raw       *string
		want      LicenseScheme
		supported bool
	}{
		"null means ML-DSA-87":  {nil, SchemeMLDSA87Sign, true},
		"empty means ML-DSA-87": {&empty, SchemeMLDSA87Sign, true},
		"explicit ML-DSA-87":    {&mldsa, SchemeMLDSA87Sign, true},
		"retired Ed25519":       {strp("ED25519_SIGN"), "ED25519_SIGN", false},
		"retired RSA":           {strp("RSA_2048_PKCS1_SIGN"), "RSA_2048_PKCS1_SIGN", false},
		"retired P-256":         {strp("ECDSA_P256_SIGN"), "ECDSA_P256_SIGN", false},
		"unknown future scheme": {strp("SOMETHING_NEW"), "SOMETHING_NEW", false},
	} {
		t.Run(name, func(t *testing.T) {
			got := ResolveScheme(tc.raw)
			if got != tc.want || got.Supported() != tc.supported {
				t.Fatalf("ResolveScheme() = %q (supported %v), want %q (supported %v)", got, got.Supported(), tc.want, tc.supported)
			}
		})
	}
}

// A policy or licence written under an older server still decodes: the scheme
// is an open string, and an unknown value must never fail a read.
func TestSchemeFieldsDecodeUnknownValues(t *testing.T) {
	for _, scheme := range []string{`"ED25519_SIGN"`, `"RSA_2048_JWT_RS256"`, `"SOMETHING_NEW"`, `null`} {
		var attrs PolicyAttributes
		if err := json.Unmarshal([]byte(`{"scheme":`+scheme+`}`), &attrs); err != nil {
			t.Errorf("PolicyAttributes scheme %s: %v", scheme, err)
		}
		var lic License
		if err := json.Unmarshal([]byte(`{"id":"x","type":"licenses","attributes":{"scheme":`+scheme+`}}`), &lic); err != nil {
			t.Errorf("License scheme %s: %v", scheme, err)
		}
	}
}
