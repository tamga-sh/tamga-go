package tamga

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWithEnvironment_SendsHeader(t *testing.T) {
	tests := []struct {
		name string
		env  string
		want string
	}{
		{name: "unset", env: ""},
		{name: "code", env: "sandbox", want: "sandbox"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Header.Values("Tamga-Environment")
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()
			c, err := New("acct-123", WithBaseURL(server.URL), WithLicenseKey("lic-1"), WithEnvironment(tt.env))
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			if err := c.DeleteMachine(context.Background(), "mach-1"); err != nil {
				t.Fatalf("DeleteMachine() error = %v", err)
			}
			if tt.want == "" && len(got) != 0 {
				t.Fatalf("Tamga-Environment = %v, want none", got)
			}
			if tt.want != "" && (len(got) != 1 || got[0] != tt.want) {
				t.Fatalf("Tamga-Environment = %v, want %q", got, tt.want)
			}
		})
	}
}

func TestWithEnvironment_HealthSendsNoHeader(t *testing.T) {
	var got []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Values("Tamga-Environment")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer server.Close()
	c, err := New("acct-123", WithBaseURL(server.URL), WithLicenseKey("lic-1"), WithEnvironment("sandbox"))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if _, err := c.Health(context.Background()); err != nil {
		t.Fatalf("Health() error = %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("Tamga-Environment = %v, want none", got)
	}
}

func TestResponseInfoFromHeader_Environment(t *testing.T) {
	h := http.Header{}
	h.Set("Tamga-Environment", "sandbox")
	if got := ResponseInfoFromHeader(h).TamgaEnvironment; got != "sandbox" {
		t.Fatalf("TamgaEnvironment = %q", got)
	}
}
