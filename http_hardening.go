package tamga

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	// maxResponseBodyBytes bounds every API response this package buffers or
	// decodes. The largest legitimate payloads are a 100-row listing and a
	// PEM checkout file, both a few hundred KiB at most; the margin exists so
	// a hostile or misconfigured endpoint (or a plaintext-HTTP man in the
	// middle) cannot make the client allocate without limit.
	//
	// DownloadArtifact is exempt: it hands the caller a stream and never
	// buffers it.
	maxResponseBodyBytes = 16 << 20

	// maxErrorBodyBytes bounds a non-2xx body, which only ever needs to hold a
	// JSON:API error document.
	maxErrorBodyBytes = 1 << 20

	// maxRedirects mirrors net/http's own default redirect cap.
	maxRedirects = 10
)

// errResponseTooLarge is returned when a response body exceeds its limit.
var errResponseTooLarge = errors.New("tamga: response body exceeds the size limit")

// readAllLimited reads r to EOF, failing with errResponseTooLarge rather than
// silently truncating when it holds more than limit bytes.
func readAllLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errResponseTooLarge
	}
	return data, nil
}

// decodeJSONLimited decodes one JSON value from r into v, failing with
// errResponseTooLarge if the body runs past limit bytes.
func decodeJSONLimited(r io.Reader, limit int64, v any) error {
	lr := &io.LimitedReader{R: r, N: limit + 1}
	err := json.NewDecoder(lr).Decode(v)
	if lr.N <= 0 {
		return errResponseTooLarge
	}
	return err
}

// guardRedirects returns a copy of hc that refuses redirects which would carry
// this package's credentials somewhere they were not sent: to a different
// hostname, or from https down to http. net/http only strips Authorization on a
// cross-domain redirect — it still forwards Tamga-OTP and every other header,
// and it keeps Authorization on a same-host https-to-http hop.
//
// The caller's own CheckRedirect (or net/http's ten-hop default) runs first, so
// a policy that suppresses redirects outright (noRedirectClient) or caps them
// still wins, and the caller's *http.Client is never mutated.
func guardRedirects(hc *http.Client) *http.Client {
	inner := hc.CheckRedirect
	guarded := *hc
	guarded.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if inner != nil {
			if err := inner(req, via); err != nil {
				return err
			}
		} else if len(via) >= maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		origin, previous := via[0].URL, via[len(via)-1].URL
		if !strings.EqualFold(req.URL.Hostname(), origin.Hostname()) {
			return fmt.Errorf("tamga: refusing redirect from %s to a different host %s", origin.Host, req.URL.Host)
		}
		if previous.Scheme == "https" && req.URL.Scheme != "https" {
			return fmt.Errorf("tamga: refusing redirect from https to %s://%s", req.URL.Scheme, req.URL.Host)
		}
		return nil
	}
	return &guarded
}

// redactURLError returns err with the query string (and any userinfo) removed
// from the URL a *url.Error carries. net/http embeds the full request URL in
// every transport failure, and QueryParamAuth puts its credential — and a
// presigned storage URL its signature — in exactly that query. The chain
// stays intact: errors.Is/As, Timeout and Unwrap behave as before.
func redactURLError(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	redactedErr := *ue
	redactedErr.URL = stripURLSecrets(ue.URL)
	return &redactedErr
}

// stripURLSecrets drops the query, fragment and userinfo from rawURL. An
// unparsable URL is replaced wholesale rather than printed.
func stripURLSecrets(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "<unparsable url>"
	}
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	u.User = nil
	return u.String()
}
