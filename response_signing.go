package tamga

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Signed validation responses: an RFC 9421 subset, Ed25519 only. The three
// validation endpoints sign their reply when the request carries
// Tamga-Accept-Signature; this file builds that header and verifies the reply
// once, for all three, in the response layer.

const (
	nonceBytes = 24
	// signatureCreatedTolerance bounds |created - meta.ts|: both values are
	// signed, so the check ties the signature to the verdict's own timestamp
	// without trusting the local clock.
	signatureCreatedTolerance = 60
)

var (
	// signatureInputNoBody is the 4-component form, expected iff the request
	// carried no body (GET quick-validate).
	signatureInputNoBody = regexp.MustCompile(
		`^sig1=\("@status" "content-digest" "@method";req "@path";req\);created=(\d{1,12});keyid="([0-9a-f]{16})";alg="ed25519";nonce="([A-Za-z0-9_-]{16,64})"$`)
	// signatureInputWithBody is the 5-component form, expected iff the request
	// carried a body (POST validate, POST validate-key): it also covers the
	// request body's digest.
	signatureInputWithBody = regexp.MustCompile(
		`^sig1=\("@status" "content-digest" "@method";req "@path";req "content-digest";req\);created=(\d{1,12});keyid="([0-9a-f]{16})";alg="ed25519";nonce="([A-Za-z0-9_-]{16,64})"$`)
	signaturePattern = regexp.MustCompile(`^sig1=:([A-Za-z0-9+/]+={0,2}):$`)
)

// Verification steps, in the order the contract fixes. They label a failure so
// a test (and a log line) can say which check rejected the reply.
const (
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
// ValidateByID, QuickValidate) request a signed reply and verify it against
// keys. An invalid signature is always ErrResponseSignatureInvalid. A reply
// with no signature headers passes through unverified unless require is true,
// in which case it is ErrResponseSignatureMissing — set require, or an
// attacker who strips the headers silences the check.
//
// keys must be the Ed25519 keys COMPILED INTO your build (see
// NewSigningKeySetFromPublicKeys); New refuses an empty set.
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
// header when configured, and returns the verified raw body of a 2xx reply.
//
// The request body is serialised once by newRequest; the bytes read back here
// are the ones hashed AND the ones on the wire (the transport never
// re-encodes or compresses a request body). A non-2xx reply is mapped to an
// *APIError; if it nevertheless carries signature headers they are verified
// too, and a forged one is ErrResponseSignatureInvalid.
func (c *Client) sendValidation(ctx context.Context, method, path string, body any) ([]byte, error) {
	req, err := c.newRequest(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	var nonce string
	var sentBody []byte
	if c.signing != nil {
		nonce = c.newNonce()
		req.Header.Set("Tamga-Accept-Signature", fmt.Sprintf(`algorithm="ed25519"; nonce="%s"`, nonce))
		// A signed reply carries no content-coding and its digest is over the
		// bytes as received. Setting Accept-Encoding ourselves stops net/http
		// from adding gzip and transparently decompressing before we hash.
		req.Header.Set("Accept-Encoding", "identity")
		if sentBody, err = requestBodyBytes(req); err != nil {
			return nil, err
		}
	}
	resp, err := c.do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if c.signing != nil && hasSignatureHeaders(resp) {
			raw, readErr := readAllLimited(resp.Body, maxErrorBodyBytes)
			_ = resp.Body.Close()
			if readErr != nil {
				return nil, fmt.Errorf("tamga: read response body: %w", readErr)
			}
			if verr := c.signing.verify(req, resp, raw, nonce, sentBody); verr != nil {
				return nil, verr
			}
			resp.Body = io.NopCloser(bytes.NewReader(raw))
		}
		return nil, mapError(resp)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := readAllLimited(resp.Body, maxResponseBodyBytes)
	if err != nil {
		return nil, fmt.Errorf("tamga: read response body: %w", err)
	}
	if c.signing != nil {
		if err := c.signing.verify(req, resp, raw, nonce, sentBody); err != nil {
			return nil, err
		}
	}
	return raw, nil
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

func hasSignatureHeaders(resp *http.Response) bool {
	return resp.Header.Get("Signature-Input") != "" || resp.Header.Get("Signature") != "" || resp.Header.Get("Content-Digest") != ""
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
	sum := sha256.Sum256(data)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// verify checks a validation reply in the order the contract fixes:
//
//  1. the Signature-Input form, chosen by what THIS client sent: the
//     5-component form iff it sent a request body, the 4-component form iff it
//     did not (so a downgrade, or a body-less request answered with the
//     body-bound form, is rejected);
//  2. the nonce;
//  3. the response Content-Digest;
//  4. the signature base, built from this client's own request data — the
//     method, the path cut at /v1/, and the digest recomputed from the exact
//     bytes it sent, never anything the response says about the request;
//  5. the signature;
//  6. |created - ts| <= 60 s, ts being meta.ts (or the flat reply's own ts).
//
// The local clock is never consulted. Any failure is
// ErrResponseSignatureInvalid and the caller discards the reply.
func (s *responseSigning) verify(req *http.Request, resp *http.Response, body []byte, nonce string, sentBody []byte) error {
	input := resp.Header.Get("Signature-Input")
	signature := resp.Header.Get("Signature")
	digest := resp.Header.Get("Content-Digest")
	if input == "" && signature == "" && digest == "" {
		if s.require && resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return ErrResponseSignatureMissing
		}
		return nil
	}

	if coding := resp.Header.Get("Content-Encoding"); coding != "" && !strings.EqualFold(coding, "identity") {
		return signatureInvalid(stepContentDigest, "a signed reply must carry no content-coding")
	}

	bodyBound := len(sentBody) > 0
	pattern := signatureInputNoBody
	if bodyBound {
		pattern = signatureInputWithBody
	}
	m := pattern.FindStringSubmatch(input)
	if m == nil {
		return signatureInvalid(stepForm, "Signature-Input is not the form this request calls for")
	}
	created, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return signatureInvalid(stepForm, "created is not an integer")
	}
	kid, signedNonce := m[2], m[3]

	if signedNonce != nonce {
		return signatureInvalid(stepNonce, "nonce does not match this request")
	}
	if digest != digestHeader(body) {
		return signatureInvalid(stepContentDigest, "Content-Digest does not match the body")
	}

	path := req.URL.EscapedPath()
	idx := strings.Index(path, "/v1/")
	if idx < 0 {
		return signatureInvalid(stepSignature, "the request path has no /v1/ segment")
	}
	path = path[idx:]

	sm := signaturePattern.FindStringSubmatch(signature)
	if sm == nil {
		return signatureInvalid(stepSignature, "Signature is not the expected form")
	}
	sig, err := base64.StdEncoding.DecodeString(sm[1])
	if err != nil || len(sig) != 64 {
		return signatureInvalid(stepSignature, "Signature is not a 64-byte Ed25519 signature")
	}

	lines := []string{
		fmt.Sprintf(`"@status": %d`, resp.StatusCode),
		`"content-digest": ` + digest,
		`"@method";req: ` + strings.ToUpper(req.Method),
		`"@path";req: ` + path,
	}
	if bodyBound {
		lines = append(lines, `"content-digest";req: `+digestHeader(sentBody))
	}
	lines = append(lines, `"@signature-params": `+strings.TrimPrefix(input, "sig1="))
	if !s.keys.verifyEd25519(kid, []byte(strings.Join(lines, "\n")), sig) {
		return signatureInvalid(stepSignature, "signature does not verify under any configured key")
	}

	ts, err := replyTimestamp(body)
	if err != nil {
		return signatureInvalid(stepSkew, err.Error())
	}
	if delta := created - ts.Unix(); delta > signatureCreatedTolerance || delta < -signatureCreatedTolerance {
		return signatureInvalid(stepSkew, "created is not within 60 s of the reply's own timestamp")
	}
	return nil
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
