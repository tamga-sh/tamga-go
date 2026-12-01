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

// Error mapping keys on the response error `code`, never on the HTTP status:
// the server answers LICENSE_SUSPENDED / LICENSE_EXPIRED with 401 to a
// license-key bearer at authentication and with 422 to a vendor token at
// checkout or proof generation, and both must map to the same typed error.

func errorServer(t *testing.T, status int, code string) *recordingServer {
	t.Helper()
	return newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, status, fmt.Sprintf(`{"errors":[{"title":"t","detail":"d","code":%q}]}`, code))
	})
}

func TestErrorMapping_LicenseStateCodesMapAtBothStatuses(t *testing.T) {
	for _, code := range []string{"LICENSE_SUSPENDED", "LICENSE_EXPIRED"} {
		for _, status := range []int{401, 422} {
			t.Run(fmt.Sprintf("%s/%d", code, status), func(t *testing.T) {
				rs := errorServer(t, status, code)
				c := onlineClient(t, rs)
				want := ErrLicenseSuspended
				if code == "LICENSE_EXPIRED" {
					want = ErrLicenseExpired
				}
				_, err := c.CheckOutLicense(context.Background(), "lic-1", CheckOutOptions{})
				var api *APIError
				if !errors.Is(err, want) || !errors.As(err, &api) || api.HTTPStatus != status {
					t.Fatalf("checkout: error = %v, want %v at status %d", err, want, status)
				}
				_, _, err = c.ValidateByID(context.Background(), "lic-1", nil)
				if !errors.Is(err, want) {
					t.Fatalf("validate: error = %v, want %v", err, want)
				}
			})
		}
	}
}

func TestErrorMapping_BodyInvalidIs422NotAnAssumed400(t *testing.T) {
	rs := errorServer(t, 422, "BODY_INVALID")
	c := onlineClient(t, rs)
	_, _, err := c.ValidateByKey(context.Background(), "KEY")
	var api *APIError
	if !errors.Is(err, ErrBodyInvalid) || !errors.As(err, &api) || api.HTTPStatus != 422 || api.Err.Code != "BODY_INVALID" {
		t.Fatalf("error = %v, want a 422 BODY_INVALID matching ErrBodyInvalid", err)
	}
	if errors.Is(err, ErrSigningKeyMissing) {
		t.Fatal("BODY_INVALID must not match an unrelated sentinel")
	}
}

func TestErrorMapping_SigningKeyMissingSurfacesEvenWhenSignaturesAreNotRequired(t *testing.T) {
	// The server never answers unsigned when a signature was requested and the
	// account has no Ed25519 key: it refuses with 422 SIGNING_KEY_MISSING. That
	// must reach the caller as a typed error — not a silent downgrade to an
	// unverified reply — whatever `require` says.
	f := loadSignatureVectors(t)
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)
	for _, require := range []bool{false, true} {
		t.Run(fmt.Sprintf("require=%v", require), func(t *testing.T) {
			rs := errorServer(t, 422, "SIGNING_KEY_MISSING")
			c := onlineClient(t, rs, WithResponseSigning(keys, require))
			license, meta, err := c.ValidateByKey(context.Background(), "KEY")
			if !errors.Is(err, ErrSigningKeyMissing) || license != nil || meta != nil {
				t.Fatalf("license=%v meta=%v error=%v, want ErrSigningKeyMissing and no verdict", license, meta, err)
			}
		})
	}
}

func TestResponseSigning_AsksForAnUncompressedBodyAndRejectsAContentCoding(t *testing.T) {
	f := loadSignatureVectors(t)
	good := f.Cases[0]
	keys, _ := NewSigningKeySetFromPublicKeys(f.PublicKeyB64)

	var acceptEncoding string
	var coding string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		acceptEncoding = r.Header.Get("Accept-Encoding")
		for k, v := range good.Response.Headers {
			w.Header().Set(k, v)
		}
		if coding != "" {
			w.Header().Set("Content-Encoding", coding)
		}
		w.Header().Set("Content-Type", contentTypeJSONAPI)
		_, _ = w.Write([]byte(good.Response.Body))
	}))
	defer server.Close()
	c, err := New("01936f3e-0000-7000-8000-00000000a001", WithLicenseKey("k"), WithBaseURL(server.URL), WithMaxRetries(0),
		WithResponseSigning(keys, true), withNonceSource(func() string { return nonceFromAccept(t, good.accept()) }),
		WithProductID(f.ExpectedProductID))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	fingerprint := strings.Repeat("f", 64)
	scope := &Scope{Fingerprint: &fingerprint}

	if _, _, err := c.ValidateByKeyWithScope(context.Background(), "TAMGA-VECTOR-KEY-0001", scope); err != nil {
		t.Fatalf("plain signed reply: error = %v", err)
	}
	if acceptEncoding != "identity" {
		t.Errorf("Accept-Encoding = %q, want identity: the digest is over the bytes received, so no transparent decompression", acceptEncoding)
	}

	// A signed reply never carries a content-coding; one that does is refused
	// rather than hashed over bytes the digest was not computed for.
	coding = "gzip"
	if _, _, err := c.ValidateByKeyWithScope(context.Background(), "TAMGA-VECTOR-KEY-0001", scope); !errors.Is(err, ErrResponseSignatureInvalid) {
		t.Errorf("content-coded signed reply: error = %v, want ErrResponseSignatureInvalid", err)
	}
}
