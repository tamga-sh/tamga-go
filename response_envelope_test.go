package tamga

import (
	"strings"
	"testing"
)

// TestReadObjectMembers_MalformedJSONIsAnError covers the decoder's failure
// paths: none of these is an object the envelope parser may read.
func TestReadObjectMembers_MalformedJSONIsAnError(t *testing.T) {
	for name, raw := range map[string]string{
		"empty":                ``,
		"not an object":        `[]`,
		"cut after the brace":  `{`,
		"key without a value":  `{"a":`,
		"invalid value":        `{"a":tru}`,
		"no closing brace":     `{"a":1`,
		"member after a comma": `{"a":1,}`,
	} {
		t.Run(name, func(t *testing.T) {
			if members, err := objectMembers([]byte(raw)); err == nil {
				t.Fatalf("objectMembers(%q) = %v, want an error", raw, members)
			}
		})
	}
}

func TestLooksSigned_ClassifiesTheBody(t *testing.T) {
	for _, tt := range []struct {
		raw  string
		want bool
	}{
		{`{"meta":{"signed":{}}}`, true},
		{`{"meta":{"signed":{}}}{"trailing":true}`, true},
		{`{"meta":"text","meta":{"signed":1}}`, true},
		{`{"meta":"text"}`, false},
		{`{"meta":{"valid":true}}`, false},
		{`{"data":{"signed":{}}}`, false},
		{`not json`, false},
		{`{"meta":{"signed":`, false},
	} {
		if got := looksSigned([]byte(tt.raw)); got != tt.want {
			t.Errorf("looksSigned(%q) = %v, want %v", tt.raw, got, tt.want)
		}
	}
}

// TestParseSignedEnvelope_RejectsEachMalformedShape reaches every rejection in
// the parser directly, including the ones the full verifier only ever sees
// after an earlier check has already failed.
func TestParseSignedEnvelope_RejectsEachMalformedShape(t *testing.T) {
	four := func(members ...string) string {
		return `{"meta":{"signed":{` + strings.Join(members, ",") + `}}}`
	}
	body, digest, input, sig := `"body":"e30="`, `"content_digest":"d"`, `"signature_input":"i"`, `"signature":"s"`
	if _, err := parseSignedEnvelope([]byte(four(body, digest, input, sig))); err != nil {
		t.Fatalf("well-formed envelope rejected: %v", err)
	}
	for name, raw := range map[string]string{
		"top level is not an object":        `"meta"`,
		"meta is not an object":             `{"meta":[]}`,
		"signed is not an object":           `{"meta":{"signed":"x"}}`,
		"four members, one repeated":        four(body, digest, input, input),
		"four members, one unknown":         four(body, digest, input, `"sig":"s"`),
		"string member that is a number":    four(body, digest, input, `"signature":7`),
		"string member that is an object":   four(body, digest, input, `"signature":{}`),
		"signed has a member after a comma": `{"meta":{"signed":{` + body + `,}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if env, err := parseSignedEnvelope([]byte(raw)); err == nil {
				t.Fatalf("parseSignedEnvelope(%s) = %+v, want an error", raw, env)
			}
		})
	}
}
