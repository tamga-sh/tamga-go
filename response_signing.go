package tamga

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	internalcrypto "github.com/tamga-sh/tamga-go/internal/crypto"
)

// Signed validation responses: an RFC 9421 subset, ML-DSA-87 only. The three
// validation endpoints sign their reply when the request carries
// Tamga-Accept-Signature; this file builds that header and verifies the reply
// once, for all three, in the response layer. The signature travels in the
// body (response_envelope.go), not in headers: a 4627-byte signature is too
// large for a reverse proxy's default response-header buffer.

const (
	nonceBytes = 24
	// signatureCreatedTolerance bounds |created - ts|: both values are
	// signed, so the check ties the signature to the verdict's own timestamp
	// without trusting the local clock.
	signatureCreatedTolerance = 60
	// responseSigningAlgorithm is the request header's algorithm and the
	// alg parameter the reply's signature_input must carry.
	responseSigningAlgorithm = "ml-dsa-87"
)

// The patterns must match the WHOLE string (\A … \z) and use [0-9], not \d,
// exactly as sdk.md §2a writes them.
var (
	// signatureInputNoBody is the 4-component form, expected iff the request
	// carried no body (GET quick-validate).
	signatureInputNoBody = regexp.MustCompile(
		`\Asig1=\("@status" "content-digest" "@method";req "@path";req\);created=([0-9]{1,12});keyid="([0-9a-f]{16})";alg="ml-dsa-87";nonce="([A-Za-z0-9_-]{16,64})"\z`)
	// signatureInputWithBody is the 5-component form, expected iff the request
	// carried a body (POST validate, POST validate-key): it also covers the
	// request body's digest.
	signatureInputWithBody = regexp.MustCompile(
		`\Asig1=\("@status" "content-digest" "@method";req "@path";req "content-digest";req\);created=([0-9]{1,12});keyid="([0-9a-f]{16})";alg="ml-dsa-87";nonce="([A-Za-z0-9_-]{16,64})"\z`)
	signaturePattern = regexp.MustCompile(`\Asig1=:([A-Za-z0-9+/]+={0,2}):\z`)
)

// Verification steps, in the order the contract fixes. They label a failure so
// a test (and a log line) can say which check rejected the reply.
const (
	stepEnvelope      = "envelope"
	stepForm          = "form"
	stepNonce         = "nonce"
	stepContentDigest = "content_digest"
	stepSignature     = "signature"
	stepSkew          = "skew"
)

// responseSignatureError is ErrResponseSignatureInvalid with the failing step.
type responseSignatureError struct {
	Step   string
	Reason string
}

func (e *responseSignatureError) Error() string {
	return fmt.Sprintf("%s (%s: %s)", ErrResponseSignatureInvalid, e.Step, e.Reason)
}

// Is makes errors.Is(err, ErrResponseSignatureInvalid) match.
func (e *responseSignatureError) Is(target error) bool { return target == ErrResponseSignatureInvalid }

// responseSigning is the client's response-signature configuration.
type responseSigning struct {
	keys    *SigningKeySet
	require bool
}

// WithResponseSigning makes every validation call (ValidateByKey,
// ValidateByID, QuickValidate) request a signed reply
// (`Tamga-Accept-Signature: algorithm="ml-dsa-87"; nonce="…"`) and verify it
// against keys before anything is decoded. A signed 2xx reply is the envelope
// {"meta":{"signed":{"body","content_digest","signature_input","signature"}}};
// the call returns what `body` decodes to, the reply the endpoint would have
// sent unsigned, and only after it verified.
//
// An invalid signature, or an envelope with any extra or repeated member, is
// always ErrResponseSignatureInvalid; the unverified body is never used. A
// 2xx reply that is not an envelope passes through unverified unless require
// is true, in which case it is ErrResponseSignatureMissing — set require once
// your server is 0.6.0 or newer, or an attacker who strips the signature
// silences the check.
//
// keys must be the ML-DSA-87 keys COMPILED INTO your build (see
// NewSigningKeySetFromPublicKeys); New refuses an empty set. Only the key
// whose kid equals the reply's keyid is tried: a reply naming a kid the set
// does not hold fails, so remove a revoked key from the set to stop trusting
// it.
func WithResponseSigning(keys *SigningKeySet, require bool) Option {
	return func(c *Client) { c.signing = &responseSigning{keys: keys, require: require} }
}

// withNonceSource replaces the CSPRNG nonce generator. Test-only: the shared
// golden vectors fix the nonce.
func withNonceSource(source func() string) Option {
	return func(c *Client) { c.nonceSource = source }
}

func randomNonce() string {
	buf := make([]byte, nonceBytes)
	if _, err := rand.Read(buf); err != nil {
		panic(fmt.Sprintf("tamga: crypto/rand failed: %v", err)) // never recoverable: a predictable nonce defeats replay protection
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

func (c *Client) newNonce() string {
	if c.nonceSource != nil {
		return c.nonceSource()
	}
	return randomNonce()
}

// sendValidation sends a validation request, adding the signature request
// header when configured, and returns the (verified, when signing is
// configured) raw body of a 2xx reply.
//
// The request body is serialised once by newRequest; the bytes read back here
// are the ones hashed AND the ones on the wire (the transport never
// re-encodes or compresses a request body). Response compression is fine: the
// signature is inside the body, and net/http hands over the decompressed
// envelope. The server signs only 2xx replies, so a non-2xx reply is mapped
// to an *APIError as usual.
func (c *Client) sendValidation(ctx context.Context, method, path string, body any) ([]byte, error) {
	req, err := c.newRequest(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	var nonce string
	var sentBody []byte
	if c.signing != nil {
		nonce = c.newNonce()
		req.Header.Set("Tamga-Accept-Signature", fmt.Sprintf(`algorithm="%s"; nonce="%s"`, responseSigningAlgorithm, nonce))
		if sentBody, err = requestBodyBytes(req); err != nil {
			return nil, err
		}
	}
	resp, err := c.do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, mapError(resp)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := readAllLimited(resp.Body, maxResponseBodyBytes)
	if err != nil {
		return nil, fmt.Errorf("tamga: read response body: %w", err)
	}
	if c.signing == nil {
		return raw, nil
	}
	return c.signing.verify(req, resp.StatusCode, raw, nonce, sentBody)
}

// requestBodyBytes returns the exact bytes req will send, nil for no body.
func requestBodyBytes(req *http.Request) ([]byte, error) {
	if req.GetBody == nil {
		return nil, nil
	}
	rc, err := req.GetBody()
	if err != nil {
		return nil, fmt.Errorf("tamga: read request body: %w", err)
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(rc)
}

// decodeValidation is decodeJSONAPIWithMeta for the validation endpoints.
func decodeValidation[T any, M any](ctx context.Context, c *Client, method, path string, body any) (T, M, error) {
	var zeroT T
	var zeroM M
	raw, err := c.sendValidation(ctx, method, path, body)
	if err != nil {
		return zeroT, zeroM, err
	}
	var env envelopeWithMeta[T, M]
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&env); err != nil {
		return zeroT, zeroM, fmt.Errorf("tamga: decode response body: %w", err)
	}
	return env.Data, env.Meta, nil
}

// decodeValidationFlat is decodeFlat for quick-validate's flat reply.
func decodeValidationFlat[T any](ctx context.Context, c *Client, method, path string) (T, error) {
	var zero T
	raw, err := c.sendValidation(ctx, method, path, nil)
	if err != nil {
		return zero, err
	}
	var out T
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&out); err != nil {
		return zero, fmt.Errorf("tamga: decode response body: %w", err)
	}
	return out, nil
}

func signatureInvalid(step, reason string) error {
	return &responseSignatureError{Step: step, Reason: reason}
}

func digestHeader(data []byte) string {
	sum := sha512.Sum512(data)
	return "sha-512=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// strictStdBase64 decodes padded standard base64 and, unlike
// base64.StdEncoding, refuses embedded line breaks.
func strictStdBase64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, fmt.Errorf("line break in base64")
	}
	return base64.StdEncoding.Strict().DecodeString(s)
}

// verify checks a 2xx validation reply in the order sdk.md §2a fixes and
// returns the decoded inner body:
//
//  1. the envelope: exactly {"meta":{"signed":{four strings}}}, no other or
//     repeated member at any level, and body decodes as padded standard
//     base64 (a reply that is not an envelope at all is "missing", allowed
//     only when signatures are not required);
//  2. the signature_input form, chosen by what THIS client sent: the
//     5-component form iff it sent a request body, the 4-component form iff it
//     did not (so a downgrade, or a body-less request answered with the
//     body-bound form, is rejected);
//  3. the nonce;
//  4. content_digest over the decoded body;
//  5. the signature base, built from this client's own request data — the
//     method, the path cut at /v1/, and the digest recomputed from the exact
//     bytes it sent, never anything the response says about the request;
//  6. the signature: 4627 bytes, ML-DSA-87 with the context string
//     "tamga/validation-response/v1", under the key whose kid is keyid only;
//  7. |created - ts| <= 60 s, ts being meta.ts (or the flat reply's own ts).
//
// The local clock is never consulted. Any failure is
// ErrResponseSignatureInvalid and the caller discards the reply.
func (s *responseSigning) verify(req *http.Request, status int, raw []byte, nonce string, sentBody []byte) ([]byte, error) {
	if !looksSigned(raw) {
		if s.require {
			return nil, ErrResponseSignatureMissing
		}
		return raw, nil
	}
	env, err := parseSignedEnvelope(raw)
	if err != nil {
		return nil, signatureInvalid(stepEnvelope, err.Error())
	}
	body, err := strictStdBase64(env.Body)
	if err != nil {
		return nil, signatureInvalid(stepEnvelope, "body is not padded standard base64")
	}

	bodyBound := len(sentBody) > 0
	pattern := signatureInputNoBody
	if bodyBound {
		pattern = signatureInputWithBody
	}
	m := pattern.FindStringSubmatch(env.SignatureInput)
	if m == nil {
		return nil, signatureInvalid(stepForm, "signature_input is not the form this request calls for")
	}
	created, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return nil, signatureInvalid(stepForm, "created is not an integer")
	}
	kid, signedNonce := m[2], m[3]

	if signedNonce != nonce {
		return nil, signatureInvalid(stepNonce, "nonce does not match this request")
	}
	if env.ContentDigest != digestHeader(body) {
		return nil, signatureInvalid(stepContentDigest, "content_digest does not match the body")
	}

	path := req.URL.EscapedPath()
	idx := strings.Index(path, "/v1/")
	if idx < 0 {
		return nil, signatureInvalid(stepSignature, "the request path has no /v1/ segment")
	}
	path = path[idx:]

	sm := signaturePattern.FindStringSubmatch(env.Signature)
	if sm == nil {
		return nil, signatureInvalid(stepSignature, "signature is not the expected form")
	}
	sig, err := strictStdBase64(sm[1])
	if err != nil || len(sig) != internalcrypto.MLDSA87SignatureSize {
		return nil, signatureInvalid(stepSignature, "signature is not a 4627-byte ML-DSA-87 signature")
	}

	lines := []string{
		fmt.Sprintf(`"@status": %d`, status),
		`"content-digest": ` + env.ContentDigest,
		`"@method";req: ` + strings.ToUpper(req.Method),
		`"@path";req: ` + path,
	}
	if bodyBound {
		lines = append(lines, `"content-digest";req: `+digestHeader(sentBody))
	}
	lines = append(lines, `"@signature-params": `+strings.TrimPrefix(env.SignatureInput, "sig1="))
	base := []byte(strings.Join(lines, "\n"))
	if _, ok := s.keys.Find(kid); !ok {
		return nil, signatureInvalid(stepSignature, "keyid "+kid+" is not in the configured key set")
	}
	if !s.keys.verifyKeyID(internalcrypto.ContextValidationResponse, kid, base, sig) {
		return nil, signatureInvalid(stepSignature, "signature does not verify under the key named by keyid")
	}

	ts, err := replyTimestamp(body)
	if err != nil {
		return nil, signatureInvalid(stepSkew, err.Error())
	}
	if delta := created - ts.Unix(); delta > signatureCreatedTolerance || delta < -signatureCreatedTolerance {
		return nil, signatureInvalid(stepSkew, "created is not within 60 s of the reply's own timestamp")
	}
	return body, nil
}

// replyTimestamp reads the signed verdict timestamp: meta.ts of a JSON:API
// reply, or the top-level ts of quick-validate's flat reply.
func replyTimestamp(body []byte) (time.Time, error) {
	var probe struct {
		Meta *struct {
			TS string `json:"ts"`
		} `json:"meta"`
		TS string `json:"ts"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		return time.Time{}, fmt.Errorf("the reply is not JSON: %v", err)
	}
	raw := probe.TS
	if probe.Meta != nil && probe.Meta.TS != "" {
		raw = probe.Meta.TS
	}
	if raw == "" {
		return time.Time{}, fmt.Errorf("the reply carries no ts")
	}
	ts, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("the reply's ts is not RFC 3339")
	}
	return ts, nil
}
