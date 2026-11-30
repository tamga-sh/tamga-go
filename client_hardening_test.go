package tamga

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// writeFiller streams n bytes of filler so a test can send a body far larger
// than the SDK is willing to buffer without holding it in memory itself.
func writeFiller(w http.ResponseWriter, n int) {
	chunk := []byte(strings.Repeat("a", 64*1024))
	for written := 0; written < n; written += len(chunk) {
		if _, err := w.Write(chunk); err != nil {
			return
		}
	}
}

func newHardeningClient(t *testing.T, baseURL string, opts ...Option) *Client {
	t.Helper()
	all := append([]Option{WithLicenseKey("lic-abc"), WithBaseURL(baseURL), WithMaxRetries(0)}, opts...)
	c, err := New("acct-123", all...)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return c
}

func TestSuccessBody_OverLimitIsRejected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentTypeJSONAPI)
		_, _ = w.Write([]byte(`{"data":{"id":"x","type":"machines","attributes":{"name":"`))
		writeFiller(w, maxResponseBodyBytes+1024)
		_, _ = w.Write([]byte(`"}}}`))
	}))
	defer server.Close()

	c := newHardeningClient(t, server.URL)
	_, err := decodeJSONAPI[Machine](context.Background(), c, "GET", "/machines/x", nil)
	if !errors.Is(err, errResponseTooLarge) {
		t.Fatalf("decodeJSONAPI() error = %v, want errResponseTooLarge", err)
	}
}

func TestRawTextBody_OverLimitIsRejected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeFiller(w, maxResponseBodyBytes+1024)
	}))
	defer server.Close()

	c := newHardeningClient(t, server.URL)
	_, err := doRawText(context.Background(), c, "GET", "/licenses/x/actions/check-out", nil)
	if !errors.Is(err, errResponseTooLarge) {
		t.Fatalf("doRawText() error = %v, want errResponseTooLarge", err)
	}
}

func TestErrorBody_OverLimitFallsBackToUnknownError(t *testing.T) {
	huge := strings.Repeat("b", maxErrorBodyBytes+1024)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentTypeJSONAPI)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprintf(w, `{"errors":[{"title":"Boom","detail":%q,"code":"BOOM"}]}`, huge)
	}))
	defer server.Close()

	c := newHardeningClient(t, server.URL)
	_, err := decodeJSONAPI[Machine](context.Background(), c, "GET", "/machines/x", nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want *APIError", err)
	}
	if apiErr.HTTPStatus != http.StatusInternalServerError {
		t.Fatalf("HTTPStatus = %d, want 500", apiErr.HTTPStatus)
	}
	if apiErr.Err.Code != "UNKNOWN" {
		t.Fatalf("Code = %q, want the synthetic UNKNOWN fallback for an oversized error body", apiErr.Err.Code)
	}
	if strings.Contains(apiErr.Err.Detail, "bbbbbbbb") {
		t.Fatal("oversized error body leaked into the APIError detail")
	}
}

func TestRedirect_SameHostIsStillFollowed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/moved") {
			http.Redirect(w, r, "/v1/accounts/acct-123/target", http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	c := newHardeningClient(t, server.URL)
	got, err := doRawText(context.Background(), c, "GET", "/moved", nil)
	if err != nil {
		t.Fatalf("doRawText() error = %v", err)
	}
	if got != "ok" {
		t.Fatalf("body = %q, want %q", got, "ok")
	}
}

func TestRedirect_ToDifferentHostIsRefusedWithoutSendingCredentials(t *testing.T) {
	var hits int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
	}))
	defer other.Close()
	// localhost and 127.0.0.1 are different hostnames reaching the same
	// loopback listener, which is what lets one test stand in for two hosts.
	otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, otherURL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer server.Close()

	c := newHardeningClient(t, server.URL, WithOTP("123456"))
	_, err := doRawText(context.Background(), c, "GET", "/licenses/x", nil)
	if err == nil || !strings.Contains(err.Error(), "refusing redirect") {
		t.Fatalf("doRawText() error = %v, want a refused-redirect error", err)
	}
	if hits != 0 {
		t.Fatalf("redirect target received %d request(s), want 0", hits)
	}
}

func TestRedirect_HTTPSToHTTPDowngradeIsRefused(t *testing.T) {
	var hits int
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
	}))
	defer plain.Close()

	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/downgraded", http.StatusTemporaryRedirect)
	}))
	defer secure.Close()

	c := newHardeningClient(t, secure.URL, WithHTTPClient(secure.Client()))
	_, err := doRawText(context.Background(), c, "GET", "/licenses/x", nil)
	if err == nil || !strings.Contains(err.Error(), "refusing redirect") {
		t.Fatalf("doRawText() error = %v, want a refused-redirect error", err)
	}
	if hits != 0 {
		t.Fatalf("plaintext target received %d request(s), want 0", hits)
	}
}

func TestRedirect_CallerCheckRedirectStillRuns(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/moved") {
			http.Redirect(w, r, "/v1/accounts/acct-123/target", http.StatusTemporaryRedirect)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	var called bool
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		called = true
		return errors.New("caller policy says no")
	}}
	c := newHardeningClient(t, server.URL, WithHTTPClient(hc))
	if _, err := doRawText(context.Background(), c, "GET", "/moved", nil); err == nil {
		t.Fatal("doRawText() succeeded, want the caller's CheckRedirect error to win")
	}
	if !called {
		t.Fatal("the caller-supplied CheckRedirect was never consulted")
	}
	if hc.CheckRedirect == nil {
		t.Fatal("the caller's http.Client was mutated")
	}
}
