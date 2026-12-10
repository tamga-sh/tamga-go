package tamga

import (
	"compress/gzip"
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// The golden vectors in testdata/ml-dsa-vectors are byte-identical copies of
// the cross-SDK set (see testdata/ml-dsa-vectors/PROVENANCE.md). They were
// generated outside this SDK. Version 4 carries the signature in the body
// envelope: 11 cases.

type signatureVectorFile struct {
	PublicKeyB64       string            `json:"public_key_b64"`
	OtherPublicKeyB64  string            `json:"other_public_key_b64"`
	PrivateKeyPKCS8B64 string            `json:"private_key_pkcs8_b64"`
	KID                string            `json:"kid"`
	ExpectedProductID  string            `json:"expected_product_id"`
	Algorithm          string            `json:"algorithm"`
	Cases              []signatureVector `json:"cases"`
	Version            int               `json:"version"`
}

type signatureVector struct {
	Request struct {
		Body    *string           `json:"body"`
		Headers map[string]string `json:"headers"`
		Method  string            `json:"method"`
		Path    string            `json:"path"`
	} `json:"request"`
	Outcome struct {
		FailedStep           *string `json:"failed_step"`
		ClientScopeAssertion *string `json:"client_scope_assertion"`
		Verification         string  `json:"verification"`
	} `json:"outcome"`
	Name          string `json:"name"`
	SignatureBase string `json:"signature_base"`
	Response      struct {
		Body     string `json:"body"`
		Envelope string `json:"envelope"`
		Status   int    `json:"status"`
	} `json:"response"`
}

func loadSignatureVectors(t *testing.T) signatureVectorFile {
	t.Helper()
	raw, err := os.ReadFile(mlDSAVectorDir + "/response-signature.json")
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	var f signatureVectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if f.Version != 4 || len(f.Cases) != 11 || f.Algorithm != responseSigningAlgorithm {
		t.Fatalf("vector file is version %d (%s) with %d cases, want version 4 (ml-dsa-87) with 11", f.Version, f.Algorithm, len(f.Cases))
	}
	return f
}

func (f signatureVectorFile) privateKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(f.PrivateKeyPKCS8B64)
	if err != nil || len(der) != 54 {
		t.Fatalf("vector private key: %d bytes, err %v", len(der), err)
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), der[len(der)-mldsa.PrivateKeySize:])
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	return priv
}

func (v signatureVector) accept() string { return v.Request.Headers["Tamga-Accept-Signature"] }

func (v signatureVector) sentBody() []byte {
	if v.Request.Body == nil {
		return nil
	}
	return []byte(*v.Request.Body)
}

func (v signatureVector) newRequest(t *testing.T) *http.Request {
	t.Helper()
	var reader io.Reader
	if v.Request.Body != nil {
		reader = strings.NewReader(*v.Request.Body)
	}
	req, err := http.NewRequest(v.Request.Method, "https://api.example.test"+v.Request.Path, reader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	return req
}

func nonceFromAccept(t *testing.T, accept string) string {
	t.Helper()
	const marker = `nonce="`
	i := strings.Index(accept, marker)
	if i < 0 {
		t.Fatalf("no nonce in %q", accept)
	}
	rest := accept[i+len(marker):]
	return rest[:strings.Index(rest, `"`)]
}

func mustEnvelope(t *testing.T, raw string) signedEnvelope {
	t.Helper()
	env, err := parseSignedEnvelope([]byte(raw))
	if err != nil {
		t.Fatalf("parseSignedEnvelope(vector) error = %v", err)
	}
	return env
}

func (e signedEnvelope) wire() string {
	inner, err := json.Marshal(map[string]string{
		"body": e.Body, "content_digest": e.ContentDigest,
		"signature_input": e.SignatureInput, "signature": e.Signature,
	})
	if err != nil {
		panic(err)
	}
	return `{"meta":{"signed":` + string(inner) + `}}`
}

// envelopeSpec mints a signed reply the way the server does, for the cases no
// vector contains (another key, another context, a multi-key set).
type envelopeSpec struct {
	priv    *mldsa.PrivateKey
	kid     string
	context string
	body    string
	created int64
}

func (s envelopeSpec) sign(t *testing.T, v signatureVector) string {
	t.Helper()
	components := `("@status" "content-digest" "@method";req "@path";req)`
	if v.Request.Body != nil {
		components = `("@status" "content-digest" "@method";req "@path";req "content-digest";req)`
	}
	params := fmt.Sprintf(`%s;created=%d;keyid="%s";alg="ml-dsa-87";nonce="%s"`, components, s.created, s.kid, nonceFromAccept(t, v.accept()))
	digest := digestHeader([]byte(s.body))
	lines := []string{
		fmt.Sprintf(`"@status": %d`, v.Response.Status),
		`"content-digest": ` + digest,
		`"@method";req: ` + v.Request.Method,
		`"@path";req: ` + v.Request.Path,
	}
	if v.Request.Body != nil {
		lines = append(lines, `"content-digest";req: `+digestHeader([]byte(*v.Request.Body)))
	}
	lines = append(lines, `"@signature-params": `+params)
	sig := signMLDSA(s.priv, s.context, []byte(strings.Join(lines, "\n")))
	return signedEnvelope{
		Body:           base64.StdEncoding.EncodeToString([]byte(s.body)),
		ContentDigest:  digest,
		SignatureInput: "sig1=" + params,
		Signature:      "sig1=:" + base64.StdEncoding.EncodeToString(sig) + ":",
	}.wire()
}

// vectorCreated is the created value every vector case is signed with.
const vectorCreated = 1764460800

func verifyVector(t *testing.T, keys *SigningKeySet, v signatureVector, envelope string) ([]byte, error) {
	t.Helper()
	signing := &responseSigning{keys: keys, require: true}
	return signing.verify(v.newRequest(t), v.Response.Status, []byte(envelope), nonceFromAccept(t, v.accept()), v.sentBody())
}

func wantStep(t *testing.T, err error, step string) {
	t.Helper()
	var sigErr *responseSignatureError
	if !errors.Is(err, ErrResponseSignatureInvalid) || !errors.As(err, &sigErr) {
		t.Fatalf("verify() error = %v, want ErrResponseSignatureInvalid", err)
	}
	if sigErr.Step != step {
		t.Fatalf("failed at step %q (%s), want %q", sigErr.Step, sigErr.Reason, step)
	}
}

// TestResponseSignature_GoldenVectors_Verifier feeds each recorded case
// straight to the verifier, with the case's own request fields as "what this
// client sent", and checks both the verdict and WHICH step rejected it.
func TestResponseSignature_GoldenVectors_Verifier(t *testing.T) {
	f := loadSignatureVectors(t)
	keys, err := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	if err != nil {
		t.Fatalf("key set: %v", err)
	}
	if got := keys.KeyIDs(); len(got) != 1 || got[0] != f.KID {
		t.Fatalf("key set ids = %v, want [%s]", got, f.KID)
	}
	for _, v := range f.Cases {
		t.Run(v.Name, func(t *testing.T) {
			body, err := verifyVector(t, keys, v, v.Response.Envelope)
			if v.Outcome.Verification == "OK" {
				if err != nil {
					t.Fatalf("verify() error = %v, want OK", err)
				}
				if string(body) != v.Response.Body {
					t.Fatalf("verify() returned\n%s\nwant the decoded inner body\n%s", body, v.Response.Body)
				}
				return
			}
			if body != nil {
				t.Fatal("a rejected reply returned a body")
			}
			if v.Outcome.FailedStep == nil {
				t.Fatalf("vector %s has no failed_step", v.Name)
			}
			wantStep(t, err, *v.Outcome.FailedStep)
		})
	}
}

// runVector plays one recorded reply through a real client against a test
// server, using the SDK method the vector's request names. The nonce source is
// injected so the client sends the case's nonce.
func runVector(t *testing.T, f signatureVectorFile, v signatureVector, opts ...Option) (meta *ValidationMeta, sentBody, sentAccept string, err error) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		sentBody, sentAccept = string(raw), r.Header.Get("Tamga-Accept-Signature")
		w.Header().Set("Content-Type", contentTypeJSONAPI)
		w.WriteHeader(v.Response.Status)
		_, _ = w.Write([]byte(v.Response.Envelope))
	}))
	defer server.Close()

	keys, kerr := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	if kerr != nil {
		t.Fatalf("key set: %v", kerr)
	}
	all := append([]Option{
		WithLicenseKey("lic-key"), WithBaseURL(server.URL), WithMaxRetries(0),
		WithResponseSigning(keys, true),
		withNonceSource(func() string { return nonceFromAccept(t, v.accept()) }),
	}, opts...)
	c, nerr := New("01936f3e-0000-7000-8000-00000000a001", all...)
	if nerr != nil {
		t.Fatalf("New() error = %v", nerr)
	}

	ctx := context.Background()
	fingerprint := strings.Repeat("f", 64)
	scope := &Scope{Product: &f.ExpectedProductID, Fingerprint: &fingerprint}
	switch {
	case v.Request.Method == "GET":
		meta, err = c.QuickValidate(ctx, "01936f3e-0000-7000-8000-00000000b001")
	case strings.HasSuffix(v.Request.Path, "/validate-key"):
		_, meta, err = c.ValidateByKeyWithScope(ctx, "TAMGA-VECTOR-KEY-0001", scope)
	default:
		_, meta, err = c.ValidateByID(ctx, "01936f3e-0000-7000-8000-00000000b001", &ValidateByIDOptions{Scope: scope})
	}
	return meta, sentBody, sentAccept, err
}

// TestResponseSignature_GoldenVectors_EndToEnd runs all 11 cases through the
// real client. For the cases whose request the SDK builds itself it also
// proves the bytes it sends are the vector's request body, which is what makes
// the recorded signature verifiable at all.
func TestResponseSignature_GoldenVectors_EndToEnd(t *testing.T) {
	f := loadSignatureVectors(t)
	for _, v := range f.Cases {
		t.Run(v.Name, func(t *testing.T) {
			meta, sentBody, sentAccept, err := runVector(t, f, v, WithProductID(f.ExpectedProductID))
			if sentAccept != v.accept() {
				t.Errorf("Tamga-Accept-Signature = %q, want %q", sentAccept, v.accept())
			}
			if v.Request.Body == nil && sentBody != "" {
				t.Errorf("sent a body %q for a request the vector says has none", sentBody)
			}
			if v.Outcome.Verification != "OK" {
				if !errors.Is(err, ErrResponseSignatureInvalid) {
					t.Fatalf("error = %v, want ErrResponseSignatureInvalid", err)
				}
				if meta != nil {
					t.Fatalf("meta = %+v: a reply that fails verification must never be returned", meta)
				}
				return
			}
			if v.Request.Body != nil && sentBody != *v.Request.Body {
				t.Fatalf("the SDK sent\n%s\nbut the vector signs\n%s", sentBody, *v.Request.Body)
			}
			if err != nil {
				t.Fatalf("error = %v, want a verified reply", err)
			}
			if v.Outcome.ClientScopeAssertion != nil {
				if meta.Valid || string(meta.Code) != *v.Outcome.ClientScopeAssertion {
					t.Fatalf("meta = %+v, want %s", meta, *v.Outcome.ClientScopeAssertion)
				}
			} else if !meta.IsValid() {
				t.Fatalf("meta = %+v, want an unflipped VALID verdict", meta)
			}
		})
	}
}

// TestResponseSignature_SignatureBaseMatchesTheVectors pins the signature
// base this client builds against the one the generator recorded.
func TestResponseSignature_SignatureBaseMatchesTheVectors(t *testing.T) {
	f := loadSignatureVectors(t)
	priv := f.privateKey(t)
	keys, err := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range f.Cases[:3] {
		t.Run(v.Name, func(t *testing.T) {
			// A reply re-signed over the recorded base must verify: the base
			// this SDK builds is byte-identical to the generator's.
			env := mustEnvelope(t, v.Response.Envelope)
			sig := signMLDSA(priv, ctxResponse, []byte(v.SignatureBase))
			env.Signature = "sig1=:" + base64.StdEncoding.EncodeToString(sig) + ":"
			if _, err := verifyVector(t, keys, v, env.wire()); err != nil {
				t.Fatalf("verify() error = %v", err)
			}
		})
	}
}

func TestResponseSignature_UnsignedReply(t *testing.T) {
	f := loadSignatureVectors(t)
	v := f.Cases[0]
	v.Response.Envelope = v.Response.Body

	if _, _, _, err := runVector(t, f, v); !errors.Is(err, ErrResponseSignatureMissing) {
		t.Fatalf("require=true: error = %v, want ErrResponseSignatureMissing", err)
	}

	// Without require, an unsigned reply passes through unverified.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, v.Response.Body)
	}))
	defer server.Close()
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	c, err := New("acct", WithLicenseKey("k"), WithBaseURL(server.URL), WithResponseSigning(keys, false))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	_, gotMeta, err := c.ValidateByKey(context.Background(), "KEY")
	if err != nil || !gotMeta.IsValid() {
		t.Fatalf("require=false: meta = %+v, err = %v, want pass-through", gotMeta, err)
	}
}

// TestResponseSignature_InvalidEnvelopeIsNeverPassedThrough: even without
// require, a body that attempts the envelope and fails is an error, never the
// unverified body.
func TestResponseSignature_InvalidEnvelopeIsNeverPassedThrough(t *testing.T) {
	f := loadSignatureVectors(t)
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	v := f.Cases[3] // tampered_body_valid_flipped
	signing := &responseSigning{keys: keys, require: false}
	body, err := signing.verify(v.newRequest(t), v.Response.Status, []byte(v.Response.Envelope), nonceFromAccept(t, v.accept()), v.sentBody())
	if body != nil {
		t.Fatal("a failed envelope returned a body")
	}
	wantStep(t, err, stepContentDigest)
}

func TestResponseSignature_SignedByAnotherKeyIsRejected(t *testing.T) {
	f := loadSignatureVectors(t)
	f.PublicKeyB64 = f.OtherPublicKeyB64
	if _, _, _, err := runVector(t, f, f.Cases[0]); !errors.Is(err, ErrResponseSignatureInvalid) {
		t.Fatalf("error = %v, want ErrResponseSignatureInvalid for a key set that does not hold the signer", err)
	}
}

// TestResponseSignature_KeyIDSelectsTheOnlyKeyTried covers §2a step 6: the key
// named by keyid verifies, and no other key in the set is ever tried.
func TestResponseSignature_KeyIDSelectsTheOnlyKeyTried(t *testing.T) {
	f := loadSignatureVectors(t)
	v := f.Cases[0]
	vectorPriv := f.privateKey(t)
	otherPub, otherPriv := testMLDSAKeypair(t)
	otherB64 := spkiB64(t, otherPub)
	otherKID := KeyID(otherB64)
	keys, err := NewSigningKeySetFromPublicKeys(f.PublicKeyB64, otherB64)
	if err != nil {
		t.Fatal(err)
	}
	strangerPub, strangerPriv := testMLDSAKeypair(t)
	strangerKID := KeyID(spkiB64(t, strangerPub))

	tests := []struct {
		name string
		step string
		spec envelopeSpec
	}{
		{name: "second key names itself", spec: envelopeSpec{priv: otherPriv, kid: otherKID}},
		{name: "vector key names itself", spec: envelopeSpec{priv: vectorPriv, kid: f.KID}},
		{name: "held key under another held kid", spec: envelopeSpec{priv: otherPriv, kid: f.KID}, step: stepSignature},
		{name: "held key under an unknown kid", spec: envelopeSpec{priv: otherPriv, kid: strangerKID}, step: stepSignature},
		{name: "unknown key under its own kid", spec: envelopeSpec{priv: strangerPriv, kid: strangerKID}, step: stepSignature},
		{name: "licence-file context", spec: envelopeSpec{priv: vectorPriv, kid: f.KID, context: ctxLicenseFile}, step: stepSignature},
		{name: "offline-proof context", spec: envelopeSpec{priv: vectorPriv, kid: f.KID, context: ctxProof}, step: stepSignature},
		{name: "empty context", spec: envelopeSpec{priv: vectorPriv, kid: f.KID, context: "-"}, step: stepSignature},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := tt.spec
			switch spec.context {
			case "":
				spec.context = ctxResponse
			case "-":
				spec.context = ""
			}
			spec.body, spec.created = v.Response.Body, vectorCreated
			body, err := verifyVector(t, keys, v, spec.sign(t, v))
			if tt.step == "" {
				if err != nil || string(body) != v.Response.Body {
					t.Fatalf("verify() = %q, %v; want the inner body", body, err)
				}
				return
			}
			wantStep(t, err, tt.step)
		})
	}
}

// TestResponseSignature_EnvelopeIsParsedStrictly covers §2a step 1: exactly
// four strings under meta.signed, nothing else at any level, no repeated key.
func TestResponseSignature_EnvelopeIsParsedStrictly(t *testing.T) {
	f := loadSignatureVectors(t)
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	v := f.Cases[0]
	good := v.Response.Envelope
	if _, err := verifyVector(t, keys, v, good); err != nil {
		t.Fatalf("unmodified envelope rejected: %v", err)
	}
	env := mustEnvelope(t, good)
	inner := strings.TrimSuffix(strings.TrimPrefix(good, `{"meta":{"signed":`), `}}`)
	member := func(k, val string) string { b, _ := json.Marshal(val); return fmt.Sprintf(`"%s":%s`, k, b) }
	bodyM, digestM := member("body", env.Body), member("content_digest", env.ContentDigest)
	inputM, sigM := member("signature_input", env.SignatureInput), member("signature", env.Signature)
	signedOf := func(members ...string) string {
		return `{"meta":{"signed":{` + strings.Join(members, ",") + `}}}`
	}

	cases := map[string]string{
		"unsigned data beside meta":  `{"data":{"id":"x"},"meta":{"signed":` + inner + `}}`,
		"verdict beside signed":      `{"meta":{"valid":true,"signed":` + inner + `}}`,
		"extra member in signed":     signedOf(bodyM, digestM, inputM, sigM, `"valid":"true"`),
		"member missing":             signedOf(bodyM, digestM, inputM),
		"repeated member":            signedOf(bodyM, digestM, inputM, sigM, sigM),
		"repeated meta":              `{"meta":{"signed":` + inner + `},"meta":{"signed":` + inner + `}}`,
		"repeated signed":            `{"meta":{"signed":` + inner + `,"signed":` + inner + `}}`,
		"non-string member":          signedOf(`"body":1`, digestM, inputM, sigM),
		"null member":                signedOf(`"body":null`, digestM, inputM, sigM),
		"signed is an array":         `{"meta":{"signed":[` + bodyM[len(`"body":`):] + `]}}`,
		"trailing data":              good + `{}`,
		"body is unpadded":           signedOf(member("body", strings.TrimRight(env.Body, "=")+"A"), digestM, inputM, sigM),
		"body has a line break":      signedOf(member("body", env.Body[:10]+"\n"+env.Body[10:]), digestM, inputM, sigM),
		"body is base64url":          signedOf(member("body", strings.NewReplacer("+", "-", "/", "_").Replace(env.Body)+"-"), digestM, inputM, sigM),
		"upper-case member name":     signedOf(member("Body", env.Body), digestM, inputM, sigM),
		"meta.signed with no meta":   `{"signed":` + inner + `,"meta":{"signed":{}}}`,
		"envelope wrapped in errors": `{"meta":{"signed":` + inner + `},"errors":[]}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := verifyVector(t, keys, v, body)
			if out != nil {
				t.Fatal("a malformed envelope returned a body")
			}
			wantStep(t, err, stepEnvelope)
		})
	}
}

// TestResponseSignature_StatusIsTheSignedOne signs a valid case for a 2xx
// status other than 200, so a verifier that hard-codes 200 into the signature
// base fails here, and checks that the status is bound in both directions.
func TestResponseSignature_StatusIsTheSignedOne(t *testing.T) {
	f := loadSignatureVectors(t)
	keys, err := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	base := f.Cases[0]
	if base.Outcome.Verification != "OK" || base.Response.Status != http.StatusOK {
		t.Fatalf("vector %s is not a valid 200 case", base.Name)
	}
	spec := envelopeSpec{priv: f.privateKey(t), kid: f.KID, context: ctxResponse, body: base.Response.Body, created: vectorCreated}

	for _, status := range []int{http.StatusCreated, http.StatusNonAuthoritativeInfo} {
		t.Run(fmt.Sprintf("signed %d", status), func(t *testing.T) {
			v := base
			v.Response.Status = status
			envelope := spec.sign(t, v)

			body, err := verifyVector(t, keys, v, envelope)
			if err != nil || string(body) != base.Response.Body {
				t.Fatalf("verify() = %q, %v; want the inner body", body, err)
			}
			v.Response.Envelope = envelope
			if _, _, _, runErr := runVector(t, f, v); runErr != nil {
				t.Fatalf("end to end: error = %v", runErr)
			}

			delivered := base
			_, err = verifyVector(t, keys, delivered, envelope)
			wantStep(t, err, stepSignature)
		})
	}
	t.Run("signed 200, delivered as 201", func(t *testing.T) {
		v := base
		v.Response.Status = http.StatusCreated
		_, err := verifyVector(t, keys, v, base.Response.Envelope)
		wantStep(t, err, stepSignature)
	})
}

// TestResponseSignature_RetiredKeyNeverVouchesForAVerdict: a reply is live
// and signed by the active key, so a key the set holds only as retired (kept
// there for pre-rotation files) is not tried, even when the reply names it
// and its signature is genuine. A licence file signed by the same retired key
// still verifies through the same set.
func TestResponseSignature_RetiredKeyNeverVouchesForAVerdict(t *testing.T) {
	f := loadSignatureVectors(t)
	v := f.Cases[0]
	retiredAt := "2026-01-01T00:00:00Z"
	set := NewSigningKeySet([]SigningKey{
		signingKeyResource(f.KID, mlDSA87Algorithm, f.PublicKeyB64, &retiredAt),
	})
	if set.Len() != 1 || !set.Keys()[0].IsRetired() {
		t.Fatalf("set = %v, want the vector key, retired", set.KeyIDs())
	}

	_, err := verifyVector(t, set, v, v.Response.Envelope)
	wantStep(t, err, stepSignature)

	active := NewSigningKeySet([]SigningKey{signingKeyResource(f.KID, mlDSA87Algorithm, f.PublicKeyB64, nil)})
	if _, activeErr := verifyVector(t, active, v, v.Response.Envelope); activeErr != nil {
		t.Fatalf("the same key, active: %v", activeErr)
	}

	lic, err := ParseLicenseFile(loadSharedVectors(t).LicenceFile.Plain.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	lic.Now = at(vectorIssuedAt + 3600)
	verified, err := lic.VerifyWithKeySet(set, "")
	if err != nil {
		t.Fatalf("a licence file signed by the retired key: %v", err)
	}
	if !verified.Key.IsRetired() {
		t.Fatal("the licence file did not verify under the retired key")
	}
}

// TestResponseSignature_RejectsRetiredAndMalformedSignatureForms mutates the
// first (valid) vector so that only one property differs at a time.
func TestResponseSignature_RejectsRetiredAndMalformedSignatureForms(t *testing.T) {
	f := loadSignatureVectors(t)
	keys, err := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	if err != nil {
		t.Fatalf("key set: %v", err)
	}
	base := f.Cases[0]
	env := mustEnvelope(t, base.Response.Envelope)
	rawSig, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(env.Signature, "sig1=:"), ":"))
	if err != nil || len(rawSig) != mldsa.MLDSA87SignatureSize {
		t.Fatalf("vector signature: %d bytes, err %v", len(rawSig), err)
	}
	wrap := func(b []byte) string { return "sig1=:" + base64.StdEncoding.EncodeToString(b) + ":" }
	flipped := append([]byte(nil), rawSig...)
	flipped[30] ^= 0x01
	withAlg := func(alg string) string {
		return strings.Replace(env.SignatureInput, `alg="ml-dsa-87"`, alg, 1)
	}

	for name, tc := range map[string]struct {
		mutate func(e *signedEnvelope)
		step   string
	}{
		"old Ed25519 alg": {func(e *signedEnvelope) { e.SignatureInput = withAlg(`alg="ed25519"`) }, stepForm},
		"old P-384 alg":   {func(e *signedEnvelope) { e.SignatureInput = withAlg(`alg="ecdsa-p384-sha384"`) }, stepForm},
		"old RSA alg":     {func(e *signedEnvelope) { e.SignatureInput = withAlg(`alg="rsa-v1_5-sha256"`) }, stepForm},
		"alg missing": {func(e *signedEnvelope) {
			e.SignatureInput = strings.Replace(env.SignatureInput, `;alg="ml-dsa-87"`, ``, 1)
		}, stepForm},
		"trailing newline": {func(e *signedEnvelope) { e.SignatureInput += "\n" }, stepForm},
		"non-ASCII digit in created": {func(e *signedEnvelope) {
			e.SignatureInput = strings.Replace(env.SignatureInput, "created=1", "created=١", 1)
		}, stepForm},
		"upper-case keyid": {func(e *signedEnvelope) {
			e.SignatureInput = strings.Replace(env.SignatureInput, f.KID, strings.ToUpper(f.KID), 1)
		}, stepForm},
		"sha-256 content digest": {func(e *signedEnvelope) {
			e.ContentDigest = strings.Replace(env.ContentDigest, "sha-512=:", "sha-256=:", 1)
		}, stepContentDigest},
		"tampered signature":      {func(e *signedEnvelope) { e.Signature = wrap(flipped) }, stepSignature},
		"4626-byte signature":     {func(e *signedEnvelope) { e.Signature = wrap(rawSig[:4626]) }, stepSignature},
		"4628-byte signature":     {func(e *signedEnvelope) { e.Signature = wrap(append(append([]byte(nil), rawSig...), 0)) }, stepSignature},
		"96-byte signature":       {func(e *signedEnvelope) { e.Signature = wrap(rawSig[:96]) }, stepSignature},
		"signature without label": {func(e *signedEnvelope) { e.Signature = strings.TrimPrefix(env.Signature, "sig1=") }, stepSignature},
		"empty signature":         {func(e *signedEnvelope) { e.Signature = "" }, stepSignature},
	} {
		t.Run(name, func(t *testing.T) {
			e := env
			tc.mutate(&e)
			_, err := verifyVector(t, keys, base, e.wire())
			wantStep(t, err, tc.step)
		})
	}
}

// TestResponseSignature_CompressedReplyVerifies: the signature is in the body,
// so transport compression is allowed and net/http's transparent gzip
// decoding hands the verifier the envelope unchanged.
func TestResponseSignature_CompressedReplyVerifies(t *testing.T) {
	f := loadSignatureVectors(t)
	v := f.Cases[0]
	var gzipped bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentTypeJSONAPI)
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			_, _ = w.Write([]byte(v.Response.Envelope))
			return
		}
		gzipped = true
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		_, _ = gz.Write([]byte(v.Response.Envelope))
		_ = gz.Close()
	}))
	defer server.Close()
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	c, err := New("01936f3e-0000-7000-8000-00000000a001", WithLicenseKey("k"), WithBaseURL(server.URL),
		WithResponseSigning(keys, true), withNonceSource(func() string { return nonceFromAccept(t, v.accept()) }))
	if err != nil {
		t.Fatal(err)
	}
	fp := strings.Repeat("f", 64)
	_, meta, err := c.ValidateByKeyWithScope(context.Background(), "TAMGA-VECTOR-KEY-0001", &Scope{Product: &f.ExpectedProductID, Fingerprint: &fp})
	if err != nil || !meta.IsValid() {
		t.Fatalf("meta = %+v, err = %v, want a verified VALID verdict", meta, err)
	}
	if !gzipped {
		t.Fatal("the client did not offer gzip, so compression was not exercised")
	}
}

func TestResponseSignature_NoRequestHeaderWithoutConfiguration(t *testing.T) {
	var accept string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accept = r.Header.Get("Tamga-Accept-Signature")
		writeJSON(w, 200, validationBody(onlineProduct, onlinePolicy, true, "VALID"))
	}))
	defer server.Close()
	c, _ := New("acct", WithLicenseKey("k"), WithBaseURL(server.URL))
	if _, _, err := c.ValidateByKey(context.Background(), "KEY"); err != nil || accept != "" {
		t.Fatalf("err = %v, accept header = %q, want none", err, accept)
	}
}

func TestNew_RejectsAnEmptyResponseSigningKeySet(t *testing.T) {
	if _, err := New("acct", WithLicenseKey("k"), WithResponseSigning(nil, true)); err == nil {
		t.Fatal("New() accepted WithResponseSigning with no keys")
	}
}

func TestRandomNonce_ShapeAndUniqueness(t *testing.T) {
	a, b := randomNonce(), randomNonce()
	if len(a) != 32 || a == b || !signatureInputNoBody.MatchString(`sig1=("@status" "content-digest" "@method";req "@path";req);created=1;keyid="0123456789abcdef";alg="ml-dsa-87";nonce="`+a+`"`) {
		t.Fatalf("nonces %q / %q are not 32-char base64url values", a, b)
	}
}

// TestResponseSignature_NonSuccessReplies: the server signs only 2xx replies,
// so require applies to 2xx only and an error reply is just the typed error.
func TestResponseSignature_NonSuccessReplies(t *testing.T) {
	f := loadSignatureVectors(t)
	good := f.Cases[0]
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 404, `{"errors":[{"title":"t","detail":"nope","code":"NOT_FOUND"}]}`)
	}))
	defer server.Close()
	c, err := New("01936f3e-0000-7000-8000-00000000a001", WithLicenseKey("k"), WithBaseURL(server.URL), WithMaxRetries(0),
		WithResponseSigning(keys, true), withNonceSource(func() string { return nonceFromAccept(t, good.accept()) }))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if _, _, err = c.ValidateByKey(context.Background(), "KEY"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unsigned 404 under require: error = %v, want ErrNotFound", err)
	}
}

func TestResponseSignature_RequestHeaderNamesMLDSA87(t *testing.T) {
	var accept string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accept = r.Header.Get("Tamga-Accept-Signature")
		writeJSON(w, 200, validationBody(onlineProduct, onlinePolicy, true, "VALID"))
	}))
	defer server.Close()
	f := loadSignatureVectors(t)
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	c, _ := New("acct", WithLicenseKey("k"), WithBaseURL(server.URL), WithResponseSigning(keys, false),
		withNonceSource(func() string { return "q3JpX0dLm9wT2fV8aZcE1uYbN4sRhK7d" }))
	if _, _, err := c.ValidateByKey(context.Background(), "KEY"); err != nil {
		t.Fatal(err)
	}
	if want := `algorithm="ml-dsa-87"; nonce="q3JpX0dLm9wT2fV8aZcE1uYbN4sRhK7d"`; accept != want {
		t.Fatalf("Tamga-Accept-Signature = %q, want %q", accept, want)
	}
}

// TestResponseSignature_OnlyAnActiveStatusIsLive: a fetched key vouches for a
// reply only when its status is exactly "active" and it has no retired value.
// A key the set holds under any other status still verifies files.
func TestResponseSignature_OnlyAnActiveStatusIsLive(t *testing.T) {
	f := loadSignatureVectors(t)
	v := f.Cases[0]
	lic, err := ParseLicenseFile(loadSharedVectors(t).LicenceFile.Plain.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	lic.Now = at(vectorIssuedAt + 3600)
	retiredAt := "2026-01-01T00:00:00Z"

	for _, tt := range []struct {
		retired *string
		status  string
		live    bool
	}{
		{status: "active", live: true},
		{status: "active", retired: &retiredAt},
		{status: "retired"},
		{status: ""},
		{status: "Active"},
		{status: "ACTIVE"},
		{status: " active"},
		{status: "pending"},
		{status: "revoked"},
	} {
		t.Run(fmt.Sprintf("status %q retired %v", tt.status, tt.retired != nil), func(t *testing.T) {
			key := signingKeyResource(f.KID, mlDSA87Algorithm, f.PublicKeyB64, tt.retired)
			key.Attributes.Status = tt.status
			set := NewSigningKeySet([]SigningKey{key})
			if set.Len() != 1 {
				t.Fatalf("the key was dropped from the set: %v", set.KeyIDs())
			}

			_, err := verifyVector(t, set, v, v.Response.Envelope)
			if tt.live && err != nil {
				t.Fatalf("live key refused a genuine reply: %v", err)
			}
			if !tt.live {
				wantStep(t, err, stepSignature)
			}
			if _, err := lic.VerifyWithKeySet(set, ""); err != nil {
				t.Fatalf("a licence file must verify under any key in the set: %v", err)
			}
		})
	}

	t.Run("pinned key is live", func(t *testing.T) {
		pinned, err := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := verifyVector(t, pinned, v, v.Response.Envelope); err != nil {
			t.Fatalf("pinned key refused a genuine reply: %v", err)
		}
	})
}

// TestResponseSignature_ReplyWithoutAUsableTimestampFailsTheSkewStep: a reply
// whose signature verifies is still refused when its body has no readable ts.
func TestResponseSignature_ReplyWithoutAUsableTimestampFailsTheSkewStep(t *testing.T) {
	f := loadSignatureVectors(t)
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	v := f.Cases[0]
	for name, body := range map[string]string{
		"not JSON":       `not json`,
		"no ts":          `{"meta":{"valid":true}}`,
		"ts not RFC3339": `{"meta":{"valid":true,"ts":"yesterday"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			spec := envelopeSpec{priv: f.privateKey(t), kid: f.KID, context: ctxResponse, body: body, created: vectorCreated}
			out, err := verifyVector(t, keys, v, spec.sign(t, v))
			if out != nil {
				t.Fatal("a reply with no usable ts returned a body")
			}
			wantStep(t, err, stepSkew)
		})
	}
}

// TestResponseSignature_RequestPathWithoutV1IsRejected: the signature base
// covers the path from /v1/ on, so a request that has none cannot match.
func TestResponseSignature_RequestPathWithoutV1IsRejected(t *testing.T) {
	f := loadSignatureVectors(t)
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	v := f.Cases[0]
	req := v.newRequest(t)
	req.URL.Path = "/healthz"
	req.URL.RawPath = ""
	signing := &responseSigning{keys: keys, require: true}
	out, err := signing.verify(req, v.Response.Status, []byte(v.Response.Envelope), nonceFromAccept(t, v.accept()), v.sentBody())
	if out != nil {
		t.Fatal("a request without /v1/ returned a body")
	}
	wantStep(t, err, stepSignature)
}
