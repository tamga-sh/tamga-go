package tamga

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const redactionSecret = "s3cr3t-credential-value"

func formatEveryWay(v any) string {
	return strings.Join([]string{
		fmt.Sprintf("%v", v),
		fmt.Sprintf("%+v", v),
		fmt.Sprintf("%#v", v),
		fmt.Sprintf("%s", v),
	}, "\n")
}

func TestAuthTransportsNeverPrintTheirCredential(t *testing.T) {
	tests := []struct {
		auth AuthTransport
		name string
	}{
		{BearerAuth{Token: redactionSecret}, "bearer"},
		{&BearerAuth{Token: redactionSecret}, "bearer_ptr"},
		{NewBasicAuthEmailPassword("a@b.com", redactionSecret), "basic_email_password"},
		{NewBasicAuthToken(redactionSecret), "basic_token"},
		{NewBasicAuthLicenseKey(redactionSecret), "basic_license"},
		{LicenseKeyAuth{Key: redactionSecret}, "license_key"},
		{SessionCookieAuth{SessionID: redactionSecret}, "session_cookie"},
		{QueryParamAuth{Token: redactionSecret}, "query_param"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if out := formatEveryWay(tt.auth); strings.Contains(out, redactionSecret) {
				t.Fatalf("formatted output leaked the credential:\n%s", out)
			}
		})
	}
}

func TestClientNeverPrintsItsCredentials(t *testing.T) {
	c, err := New("acct-123", WithLicenseKey(redactionSecret), WithOTP(redactionSecret))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if out := formatEveryWay(c); strings.Contains(out, redactionSecret) {
		t.Fatalf("formatted Client leaked a credential:\n%s", out)
	}
}

func TestLicenseModelNeverPrintsItsKey(t *testing.T) {
	key := redactionSecret
	lic := License{ID: "lic-1", Type: "licenses", Attributes: LicenseAttributes{Key: &key, Status: "ACTIVE"}}
	for name, v := range map[string]any{"value": lic, "pointer": &lic, "attributes": lic.Attributes} {
		if out := formatEveryWay(v); strings.Contains(out, redactionSecret) {
			t.Fatalf("%s: formatted License leaked its key:\n%s", name, out)
		}
	}
	if !strings.Contains(fmt.Sprintf("%+v", lic), "ACTIVE") {
		t.Fatal("redaction removed non-secret fields from the output")
	}
}

func TestTransportErrorDoesNotLeakQueryAuthToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	baseURL := server.URL
	server.Close() // connection refused: the *url.Error carries the full request URL

	c, err := New("acct-123", WithAuth(QueryParamAuth{Token: redactionSecret}), WithBaseURL(baseURL), WithMaxRetries(0))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	_, err = c.GetLicense(context.Background(), "lic-1")
	if err == nil {
		t.Fatal("expected a transport error against a closed server")
	}
	if strings.Contains(err.Error(), redactionSecret) {
		t.Fatalf("transport error leaked the query-auth token: %v", err)
	}
	if !strings.Contains(err.Error(), "/licenses/lic-1") {
		t.Fatalf("redaction dropped the request path from the error: %v", err)
	}
}

func TestRedirectRefusalErrorDoesNotLeakQueryAuthToken(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer other.Close()
	otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, otherURL+"/x?token="+redactionSecret, http.StatusTemporaryRedirect)
	}))
	defer server.Close()

	c, err := New("acct-123", WithAuth(QueryParamAuth{Token: redactionSecret}), WithBaseURL(server.URL), WithMaxRetries(0))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	_, err = c.GetLicense(context.Background(), "lic-1")
	if err == nil || strings.Contains(err.Error(), redactionSecret) {
		t.Fatalf("error = %v, want a refusal that does not contain the token", err)
	}
}

func TestDownloadArtifactTransportErrorDoesNotLeakPresignedQuery(t *testing.T) {
	storage := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	storageURL := storage.URL
	storage.Close()

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, storageURL+"/blob?X-Signature="+redactionSecret, http.StatusSeeOther)
	}))
	defer api.Close()

	c, err := New("acct-123", WithLicenseKey("lic-abc"), WithBaseURL(api.URL), WithMaxRetries(0))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	_, err = c.DownloadArtifact(context.Background(), "art-1", DownloadArtifactOptions{})
	if err == nil {
		t.Fatal("expected a transport error from the closed storage host")
	}
	if strings.Contains(err.Error(), redactionSecret) {
		t.Fatalf("download error leaked the presigned query: %v", err)
	}
}
