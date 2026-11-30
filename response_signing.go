package tamga

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
	signatureInputPattern = regexp.MustCompile(
		`^sig1=\("@status" "content-digest" "@method";req "@path";req\);created=(\d{1,12});keyid="([0-9a-f]{16})";alg="ed25519";nonce="([A-Za-z0-9_-]{16,64})"$`)
	signaturePattern = regexp.MustCompile(`^sig1=:([A-Za-z0-9+/]+={0,2}):$`)
)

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
// A non-2xx reply is mapped to an *APIError and never signature-checked.
func (c *Client) sendValidation(ctx context.Context, method, path string, body any) ([]byte, error) {
	req, err := c.newRequest(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	var nonce string
	if c.signing != nil {
		nonce = c.newNonce()
		req.Header.Set("Tamga-Accept-Signature", fmt.Sprintf(`algorithm="ed25519"; nonce="%s"`, nonce))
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
	if c.signing != nil {
		if err := c.signing.verify(req, resp, raw, nonce); err != nil {
			return nil, err
		}
	}
	return raw, nil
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

func signatureInvalid(reason string) error {
	return fmt.Errorf("%w (%s)", ErrResponseSignatureInvalid, reason)
}

// verify checks a validation reply in the order the contract fixes: strict
// Signature-Input shape, nonce, content digest, signed path, signature, and
// last the created/ts coupling. The local clock is never consulted. Any
// failure is ErrResponseSignatureInvalid and the caller discards the reply.
func (s *responseSigning) verify(req *http.Request, resp *http.Response, body []byte, nonce string) error {
	input := resp.Header.Get("Signature-Input")
	signature := resp.Header.Get("Signature")
	digest := resp.Header.Get("Content-Digest")
	if input == "" && signature == "" && digest == "" {
		if s.require {
			return ErrResponseSignatureMissing
		}
		return nil
	}

	m := signatureInputPattern.FindStringSubmatch(input)
	if m == nil {
		return signatureInvalid("Signature-Input is not the expected form")
	}
	created, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return signatureInvalid("created is not an integer")
	}
	kid, signedNonce := m[2], m[3]
	if signedNonce != nonce {
		return signatureInvalid("nonce does not match this request")
	}

	sum := sha256.Sum256(body)
	if digest != "sha-256=:"+base64.StdEncoding.EncodeToString(sum[:])+":" {
		return signatureInvalid("Content-Digest does not match the body")
	}

	path := req.URL.EscapedPath()
	idx := strings.Index(path, "/v1/")
	if idx < 0 {
		return signatureInvalid("the request path has no /v1/ segment")
	}
	path = path[idx:]

	sm := signaturePattern.FindStringSubmatch(signature)
	if sm == nil {
		return signatureInvalid("Signature is not the expected form")
	}
	sig, err := base64.StdEncoding.DecodeString(sm[1])
	if err != nil || len(sig) != 64 {
		return signatureInvalid("Signature is not a 64-byte Ed25519 signature")
	}

	params := strings.TrimPrefix(input, "sig1=")
	base := strings.Join([]string{
		fmt.Sprintf(`"@status": %d`, resp.StatusCode),
		`"content-digest": ` + digest,
		`"@method";req: ` + strings.ToUpper(req.Method),
		`"@path";req: ` + path,
		`"@signature-params": ` + params,
	}, "\n")
	if !s.keys.verifyEd25519(kid, []byte(base), sig) {
		return signatureInvalid("signature does not verify under any configured key")
	}

	ts, err := replyTimestamp(body)
	if err != nil {
		return signatureInvalid(err.Error())
	}
	if delta := created - ts.Unix(); delta > signatureCreatedTolerance || delta < -signatureCreatedTolerance {
		return signatureInvalid("created is not within 60 s of the reply's own timestamp")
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
