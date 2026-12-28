package tamga

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSessionCookieAuth_SendsPortalOrigin(t *testing.T) {
	pointerCookie := &SessionCookieAuth{SessionID: "sess-1"}
	tests := []struct {
		name string
		want string
		opts []Option
	}{
		{name: "default origin", opts: []Option{WithAuth(SessionCookieAuth{SessionID: "sess-1"})}, want: "https://console.tamga.sh"},
		{name: "pointer credential", opts: []Option{WithAuth(pointerCookie)}, want: DefaultPortalOrigin},
		{name: "configured origin", opts: []Option{WithAuth(SessionCookieAuth{SessionID: "sess-1"}), WithPortalOrigin("https://portal.example.com")}, want: "https://portal.example.com"},
		{name: "license key sends none", opts: []Option{WithLicenseKey("lic-1")}},
		{name: "license key ignores the option", opts: []Option{WithLicenseKey("lic-1"), WithPortalOrigin("https://portal.example.com")}},
		{name: "bearer sends none", opts: []Option{WithAuth(BearerAuth{Token: "tok-1"})}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Header.Values("Origin")
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()
			c, err := New("acct-123", append([]Option{WithBaseURL(server.URL)}, tt.opts...)...)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			if err := c.DeleteMachine(context.Background(), "mach-1"); err != nil {
				t.Fatalf("DeleteMachine() error = %v", err)
			}
			if tt.want == "" {
				if len(got) != 0 {
					t.Fatalf("Origin = %v, want none", got)
				}
				return
			}
			if len(got) != 1 || got[0] != tt.want {
				t.Fatalf("Origin = %v, want %q", got, tt.want)
			}
		})
	}
}
