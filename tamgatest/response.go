package tamgatest

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// acceptSignatureHeader is the request header that asks for a signed reply.
const acceptSignatureHeader = "Tamga-Accept-Signature"

var (
	nonceInHeader = regexp.MustCompile(`(?:^|[;\s])nonce="([A-Za-z0-9_-]{16,64})"`)
	nonceForm     = regexp.MustCompile(`\A[A-Za-z0-9_-]{16,64}\z`)
)

// NonceFromAcceptSignature extracts the nonce from a Tamga-Accept-Signature
// request header value such as `algorithm="ml-dsa-87"; nonce="…"`.
func NonceFromAcceptSignature(header string) (string, error) {
	m := nonceInHeader.FindStringSubmatch(header)
	if m == nil {
		return "", fmt.Errorf("tamgatest: no valid nonce in %s header %q", acceptSignatureHeader, header)
	}
	return m[1], nil
}

// ResponseSpec describes one signed validation reply: the inner body the SDK
// will decode, and the request it answers, which the signature binds.
type ResponseSpec struct {
	// Created is the signature's created parameter. The zero time means now.
	// The SDK refuses a reply whose created differs from the body's own ts by
	// more than 60 seconds.
	Created time.Time
	// Method is the request method. Empty means POST.
	Method string
	// Path is the request path, which must contain "/v1/"; everything before
	// that segment is ignored, as the SDK does. Use the escaped form.
	Path string
	// Nonce is the request's nonce (see [NonceFromAcceptSignature]).
	Nonce string
	// Body is the inner reply body: the JSON the SDK decodes once the
	// signature verified. It must carry a "ts" (RFC 3339), either at the top
	// level or under "meta"; [ValidationReplyBody] builds one.
	Body []byte
	// RequestBody is the exact body the client sent, if any. A request with a
	// body has its digest signed too.
	RequestBody []byte
	// Status is the reply's HTTP status. Zero means 200.
	Status int
}

// SignedValidationResponse builds the signed envelope
// {"meta":{"signed":{"body","content_digest","signature_input","signature"}}}
// that a server returns when the request carried Tamga-Accept-Signature. k
// signs with the validation-response context, and its kid is the keyid, so k
// must be an active (not retired) key in the key set the client trusts.
func (k *Key) SignedValidationResponse(spec ResponseSpec) (string, error) {
	if len(spec.Body) == 0 {
		return "", errors.New("tamgatest: a signed response needs a body")
	}
	if !nonceForm.MatchString(spec.Nonce) {
		return "", errors.New("tamgatest: the nonce must be 16 to 64 base64url characters")
	}
	idx := strings.Index(spec.Path, "/v1/")
	if idx < 0 {
		return "", errors.New(`tamgatest: the request path must contain "/v1/"`)
	}
	path := spec.Path[idx:]
	status := spec.Status
	if status == 0 {
		status = http.StatusOK
	}
	created := spec.Created
	if created.IsZero() {
		created = time.Now()
	}

	components := `("@status" "content-digest" "@method";req "@path";req)`
	if len(spec.RequestBody) > 0 {
		components = `("@status" "content-digest" "@method";req "@path";req "content-digest";req)`
	}
	params := fmt.Sprintf(`%s;created=%d;keyid="%s";alg="ml-dsa-87";nonce="%s"`, components, created.Unix(), k.kid, spec.Nonce)
	digest := contentDigest(spec.Body)
	lines := []string{
		fmt.Sprintf(`"@status": %d`, status),
		`"content-digest": ` + digest,
		`"@method";req: ` + strings.ToUpper(orDefault(spec.Method, http.MethodPost)),
		`"@path";req: ` + path,
	}
	if len(spec.RequestBody) > 0 {
		lines = append(lines, `"content-digest";req: `+contentDigest(spec.RequestBody))
	}
	lines = append(lines, `"@signature-params": `+params)

	sig, err := k.Sign([]byte(strings.Join(lines, "\n")), ContextValidationResponse)
	if err != nil {
		return "", err
	}
	inner, err := json.Marshal(map[string]string{
		"body":            base64.StdEncoding.EncodeToString(spec.Body),
		"content_digest":  digest,
		"signature_input": "sig1=" + params,
		"signature":       "sig1=:" + base64.StdEncoding.EncodeToString(sig) + ":",
	})
	if err != nil {
		return "", fmt.Errorf("tamgatest: encode signed envelope: %w", err)
	}
	return `{"meta":{"signed":` + string(inner) + `}}`, nil
}

// SignedValidationResponseFor answers req, an incoming request in a test
// server, with a signed envelope for body: the nonce comes from its
// Tamga-Accept-Signature header, and the method and path from the request
// itself. requestBody is what the handler read from req.Body (nil for none).
// It returns an error if the request did not ask for a signature.
func (k *Key) SignedValidationResponseFor(req *http.Request, requestBody []byte, status int, body []byte) (string, error) {
	nonce, err := NonceFromAcceptSignature(req.Header.Get(acceptSignatureHeader))
	if err != nil {
		return "", err
	}
	return k.SignedValidationResponse(ResponseSpec{
		Body:        body,
		RequestBody: requestBody,
		Method:      req.Method,
		Path:        req.URL.EscapedPath(),
		Nonce:       nonce,
		Status:      status,
	})
}

func contentDigest(data []byte) string {
	sum := sha512.Sum512(data)
	return "sha-512=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// ValidationReplySpec describes the inner body of a licence validation reply,
// {"data":<licence>,"meta":{"ts","valid","detail","code"}}.
type ValidationReplySpec struct {
	// Timestamp is the reply's ts. The zero time means now.
	Timestamp time.Time
	// Code is the validation code. Empty means "VALID".
	Code string
	// Detail is the human-readable detail. Empty means "is valid" for VALID
	// and the code itself otherwise.
	Detail string
	// License is the licence the reply describes, rendered without file
	// claims. The zero value is the default licence. Ignored when Flat.
	License LicenseSpec
	// Flat renders the flat body of the quick-validate route,
	// {"ts","valid","detail","code"} with no data member, instead of the
	// JSON:API document the other validate routes return.
	Flat bool
}

// ValidationReplyBody renders a validation reply body. "valid" is true
// exactly when the code is VALID. Pass the result as ResponseSpec.Body.
func ValidationReplyBody(spec ValidationReplySpec) ([]byte, error) {
	code := orDefault(spec.Code, "VALID")
	detail := spec.Detail
	if detail == "" {
		detail = code
		if code == "VALID" {
			detail = "is valid"
		}
	}
	ts := spec.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	verdict := map[string]any{"ts": formatTime(ts), "valid": code == "VALID", "detail": detail, "code": code}
	if spec.Flat {
		return json.Marshal(verdict)
	}
	payload, err := spec.License.Payload("")
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(payload, &parsed); err != nil {
		return nil, fmt.Errorf("tamgatest: decode licence payload: %w", err)
	}
	return json.Marshal(map[string]any{"data": parsed.Data, "meta": verdict})
}
