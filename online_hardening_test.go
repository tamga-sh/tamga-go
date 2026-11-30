package tamga

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const (
	onlineProduct      = "01936f3e-0000-7000-8000-00000000d001"
	onlineOtherProduct = "01936f3e-0000-7000-8000-00000000d999"
	onlinePolicy       = "01936f3e-0000-7000-8000-00000000c001"
)

func validationBody(productID, policyID string, valid bool, code string) string {
	return fmt.Sprintf(`{"data":{"id":"lic-1","type":"licenses","attributes":{"policy_id":%q,"product_id":%q,"status":"ACTIVE"}},`+
		`"meta":{"ts":"2025-11-30T00:00:00.000Z","valid":%v,"detail":"detail text","code":%q}}`, policyID, productID, valid, code)
}

// recordingServer answers every request with the handler's reply and records
// "METHOD path" plus the decoded JSON body of each request.
type recordingServer struct {
	*httptest.Server
	calls  []string
	bodies []map[string]any
	mu     sync.Mutex
}

func newRecordingServer(t *testing.T, reply func(w http.ResponseWriter, r *http.Request)) *recordingServer {
	t.Helper()
	rs := &recordingServer{}
	rs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		rs.mu.Lock()
		rs.calls = append(rs.calls, r.Method+" "+r.URL.Path)
		rs.bodies = append(rs.bodies, body)
		rs.mu.Unlock()
		reply(w, r)
	}))
	t.Cleanup(rs.Close)
	return rs
}

func (rs *recordingServer) callsSnapshot() []string {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return append([]string(nil), rs.calls...)
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", contentTypeJSONAPI)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func onlineClient(t *testing.T, rs *recordingServer, opts ...Option) *Client {
	t.Helper()
	all := append([]Option{WithLicenseKey("lic-key"), WithBaseURL(rs.URL), WithMaxRetries(0)}, opts...)
	c, err := New("acct-123", all...)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return c
}

func TestValidateByKey_SendsNoScopeMemberWhenNoneIsGiven(t *testing.T) {
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, validationBody(onlineProduct, onlinePolicy, true, "VALID"))
	})
	c := onlineClient(t, rs)
	if _, _, err := c.ValidateByKey(context.Background(), "KEY"); err != nil {
		t.Fatalf("ValidateByKey() error = %v", err)
	}
	body := rs.bodies[0]
	if body["key"] != "KEY" {
		t.Fatalf("body = %v, want flat {key}", body)
	}
	if _, has := body["scope"]; has {
		t.Fatalf("body = %v, want no scope member", body)
	}
}

func TestValidateByKeyWithScope_SendsTheTopLevelScope(t *testing.T) {
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, validationBody(onlineProduct, onlinePolicy, true, "VALID"))
	})
	c := onlineClient(t, rs)
	scope := &Scope{Product: strp(onlineProduct), Fingerprint: strp("fp"), Version: strp("dropped")}
	if _, _, err := c.ValidateByKeyWithScope(context.Background(), "KEY", scope); err != nil {
		t.Fatalf("ValidateByKeyWithScope() error = %v", err)
	}
	got, _ := rs.bodies[0]["scope"].(map[string]any)
	if got["product"] != onlineProduct || got["fingerprint"] != "fp" {
		t.Fatalf("scope = %v", got)
	}
	if _, has := got["version"]; has {
		t.Fatalf("scope = %v, version must stay dropped", got)
	}
}

func TestProductPin_IsMergedIntoEveryValidation(t *testing.T) {
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, validationBody(onlineProduct, onlinePolicy, true, "VALID"))
	})
	c := onlineClient(t, rs, WithProductID(onlineProduct))
	ctx := context.Background()
	if _, _, err := c.ValidateByKey(ctx, "KEY"); err != nil {
		t.Fatalf("ValidateByKey() error = %v", err)
	}
	if _, _, err := c.ValidateByID(ctx, "lic-1", nil); err != nil {
		t.Fatalf("ValidateByID() error = %v", err)
	}
	if _, _, err := c.ValidateByID(ctx, "lic-1", &ValidateByIDOptions{Scope: &Scope{Fingerprint: strp("fp")}}); err != nil {
		t.Fatalf("ValidateByID(scope) error = %v", err)
	}
	byKey, _ := rs.bodies[0]["scope"].(map[string]any)
	byID, _ := rs.bodies[1]["meta"].(map[string]any)["scope"].(map[string]any)
	merged, _ := rs.bodies[2]["meta"].(map[string]any)["scope"].(map[string]any)
	for name, scope := range map[string]map[string]any{"validate-key": byKey, "validate": byID, "validate+fingerprint": merged} {
		if scope["product"] != onlineProduct {
			t.Errorf("%s: scope = %v, want the pinned product", name, scope)
		}
	}
	if merged["fingerprint"] != "fp" {
		t.Errorf("merging the pin dropped the caller's own scope: %v", merged)
	}
}

func TestProductPin_ExplicitScopeWinsOnConflict(t *testing.T) {
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, validationBody(onlineOtherProduct, onlinePolicy, true, "VALID"))
	})
	c := onlineClient(t, rs, WithProductID(onlineProduct))
	_, meta, err := c.ValidateByKeyWithScope(context.Background(), "KEY", &Scope{Product: strp(onlineOtherProduct)})
	if err != nil {
		t.Fatalf("error = %v", err)
	}
	got, _ := rs.bodies[0]["scope"].(map[string]any)
	if got["product"] != onlineOtherProduct {
		t.Fatalf("scope = %v, want the explicit product", got)
	}
	if !meta.IsValid() {
		t.Fatalf("meta = %+v: the explicit scope matches the reply, so nothing should flip", meta)
	}
}

func TestPinnedQuickValidate_StaysAFlatGETAndIsNotProductBound(t *testing.T) {
	// GET quick-validate takes no scope and its flat reply names no product, so
	// the pin cannot apply. The call is not refused or rerouted (that is the
	// owner's decision); it is documented as not product-bound.
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, `{"ts":"2025-11-30T00:00:00.000Z","valid":true,"detail":"d","code":"VALID"}`)
	})
	c := onlineClient(t, rs, WithProductID(onlineProduct))
	meta, err := c.QuickValidate(context.Background(), "lic-1")
	if err != nil || !meta.IsValid() {
		t.Fatalf("QuickValidate() = %+v, %v", meta, err)
	}
	if calls := rs.callsSnapshot(); len(calls) != 1 || !strings.HasPrefix(calls[0], "GET ") {
		t.Fatalf("calls = %v, want one GET", calls)
	}
	doc := funcDoc(t, "license.go", "QuickValidate")
	for _, want := range []string{"NOT PRODUCT-BOUND", "ValidateByID"} {
		if !strings.Contains(doc, want) {
			t.Errorf("QuickValidate doc comment lacks %q", want)
		}
	}
}

func TestUnpinnedQuickValidate_StaysAGET(t *testing.T) {
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, `{"ts":"2025-11-30T00:00:00.000Z","valid":true,"detail":"d","code":"VALID"}`)
	})
	c := onlineClient(t, rs)
	if _, err := c.QuickValidate(context.Background(), "lic-1"); err != nil {
		t.Fatalf("QuickValidate() error = %v", err)
	}
	if calls := rs.callsSnapshot(); len(calls) != 1 || !strings.HasPrefix(calls[0], "GET ") {
		t.Fatalf("calls = %v, want one GET", calls)
	}
}

func TestScopeAssertion_FlipsAReplyForAnotherProduct(t *testing.T) {
	// An older server drops the validate-key scope silently and answers VALID
	// for a license of another product; the client must not believe it.
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, validationBody(onlineOtherProduct, onlinePolicy, true, "VALID"))
	})
	c := onlineClient(t, rs)
	_, meta, err := c.ValidateByKeyWithScope(context.Background(), "KEY", &Scope{Product: strp(onlineProduct)})
	if err != nil {
		t.Fatalf("error = %v", err)
	}
	if meta.Valid || meta.Code != ValidationCodeProductScopeMismatch || meta.IsValid() {
		t.Fatalf("meta = %+v, want valid=false PRODUCT_SCOPE_MISMATCH", meta)
	}
}

func TestScopeAssertion_FlipsAReplyForAnotherPolicy(t *testing.T) {
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, validationBody(onlineProduct, "other-policy", true, "VALID"))
	})
	c := onlineClient(t, rs)
	_, meta, err := c.ValidateByID(context.Background(), "lic-1", &ValidateByIDOptions{Scope: &Scope{Policy: strp(onlinePolicy)}})
	if err != nil {
		t.Fatalf("error = %v", err)
	}
	if meta.Valid || meta.Code != ValidationCodePolicyScopeMismatch {
		t.Fatalf("meta = %+v, want valid=false POLICY_SCOPE_MISMATCH", meta)
	}
}

func TestScopeAssertion_FailsClosedWhenTheReplyCarriesNoProductOrPolicyID(t *testing.T) {
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, validationBody("", "", true, "VALID"))
	})
	c := onlineClient(t, rs)
	ctx := context.Background()
	_, meta, err := c.ValidateByKeyWithScope(ctx, "KEY", &Scope{Product: strp(onlineProduct)})
	if err != nil || meta.Valid || meta.Code != ValidationCodeProductScopeMismatch {
		t.Fatalf("product: meta = %+v, err = %v, want PRODUCT_SCOPE_MISMATCH for a reply that shows no product", meta, err)
	}
	_, meta, err = c.ValidateByID(ctx, "lic-1", &ValidateByIDOptions{Scope: &Scope{Policy: strp(onlinePolicy)}})
	if err != nil || meta.Valid || meta.Code != ValidationCodePolicyScopeMismatch {
		t.Fatalf("policy: meta = %+v, err = %v, want POLICY_SCOPE_MISMATCH for a reply that shows no policy", meta, err)
	}
}

func TestScopeAssertion_DoesNotRelabelANon2xxReply(t *testing.T) {
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 404, `{"errors":[{"title":"t","detail":"gone","code":"NOT_FOUND"}]}`)
	})
	c := onlineClient(t, rs, WithProductID(onlineProduct))
	_, meta, err := c.ValidateByID(context.Background(), "lic-1", nil)
	if !errors.Is(err, ErrNotFound) || meta != nil {
		t.Fatalf("meta = %+v, err = %v, want the usual typed error", meta, err)
	}
}

func TestScopeAssertion_NoScopeMeansNoAssertion(t *testing.T) {
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, validationBody("", "", true, "VALID"))
	})
	c := onlineClient(t, rs)
	_, meta, err := c.ValidateByID(context.Background(), "lic-1", nil)
	if err != nil || !meta.IsValid() {
		t.Fatalf("meta = %+v, err = %v: with no scope there is nothing to assert", meta, err)
	}
}

// ----- ActivateMachine -----

func activationServer(t *testing.T, product, code string, valid bool, deleteStatus int) *recordingServer {
	t.Helper()
	return newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/machines"):
			writeJSON(w, 201, `{"data":`+representativeMachineJSON+`}`)
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/actions/validate"):
			writeJSON(w, 200, validationBody(product, onlinePolicy, valid, code))
		case r.Method == "DELETE":
			if deleteStatus >= 400 {
				writeJSON(w, deleteStatus, `{"errors":[{"title":"x","detail":"cannot delete","code":"INTERNAL_SERVER_ERROR"}]}`)
				return
			}
			w.WriteHeader(204)
		default:
			w.WriteHeader(500)
		}
	})
}

func TestActivateMachine_RollsBackOnAnyNonValidVerdict(t *testing.T) {
	tests := []struct {
		name    string
		product string
		code    string
	}{
		{"product scope mismatch", onlineProduct, "PRODUCT_SCOPE_MISMATCH"},
		{"suspended", onlineProduct, "SUSPENDED"},
		{"expired", onlineProduct, "EXPIRED"},
		{"overage", onlineProduct, "TOO_MANY_MACHINES"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rs := activationServer(t, tt.product, tt.code, false, 204)
			c := onlineClient(t, rs)
			machine, meta, err := c.ActivateMachine(context.Background(), CreateMachineOptions{LicenseID: "lic-1", Fingerprint: "fp"}, nil)
			var rejected *ActivationRejectedError
			if !errors.As(err, &rejected) {
				t.Fatalf("error = %v, want *ActivationRejectedError", err)
			}
			if machine != nil || rejected.Code != ValidationCode(tt.code) || rejected.Detail == "" || rejected.RollbackErr != nil {
				t.Fatalf("machine=%v rejected=%+v", machine, rejected)
			}
			if meta == nil || string(meta.Code) != tt.code {
				t.Fatalf("meta = %+v", meta)
			}
			if tt.code == "TOO_MANY_MACHINES" && !errors.Is(err, ErrMachineOverLimit) {
				t.Fatalf("error = %v, want it to keep matching ErrMachineOverLimit", err)
			}
			if errors.Is(err, ErrActivationRollbackFailed) {
				t.Fatalf("error = %v: the rollback succeeded, so ErrActivationRollbackFailed must not match", err)
			}
			if got := rs.callsSnapshot(); got[len(got)-1] != "DELETE /v1/accounts/acct-123/machines/mach-id" {
				t.Fatalf("calls = %v, want the created machine deleted last", got)
			}
		})
	}
}

func TestActivateMachine_RollsBackWhenTheClientSideScopeAssertionFlipsTheVerdict(t *testing.T) {
	rs := activationServer(t, onlineOtherProduct, "VALID", true, 204)
	c := onlineClient(t, rs, WithProductID(onlineProduct))
	_, meta, err := c.ActivateMachine(context.Background(), CreateMachineOptions{LicenseID: "lic-1", Fingerprint: "fp"}, nil)
	var rejected *ActivationRejectedError
	if !errors.As(err, &rejected) || rejected.Code != ValidationCodeProductScopeMismatch {
		t.Fatalf("error = %v, want rejection PRODUCT_SCOPE_MISMATCH", err)
	}
	if meta == nil || meta.Valid {
		t.Fatalf("meta = %+v", meta)
	}
	if got := rs.callsSnapshot(); got[len(got)-1] != "DELETE /v1/accounts/acct-123/machines/mach-id" {
		t.Fatalf("calls = %v, want the created machine deleted", got)
	}
}

func TestActivateMachine_ReportsAFailedRollbackNextToTheVerdict(t *testing.T) {
	rs := activationServer(t, onlineProduct, "SUSPENDED", false, 500)
	c := onlineClient(t, rs)
	_, _, err := c.ActivateMachine(context.Background(), CreateMachineOptions{LicenseID: "lic-1", Fingerprint: "fp"}, nil)
	var rejected *ActivationRejectedError
	if !errors.As(err, &rejected) || rejected.RollbackErr == nil {
		t.Fatalf("error = %v, want an ActivationRejectedError carrying the rollback failure", err)
	}
	if rejected.Code != ValidationCodeSuspended {
		t.Fatalf("Code = %q", rejected.Code)
	}
	if !errors.Is(err, ErrActivationRollbackFailed) {
		t.Fatalf("error = %v, want it to match ErrActivationRollbackFailed", err)
	}
	var api *APIError
	if !errors.As(err, &api) || !errors.Is(err, ErrInternal) {
		t.Fatalf("error = %v, want the rollback's APIError reachable through the chain", err)
	}
	if !strings.Contains(err.Error(), "SUSPENDED") || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("message = %q, want both failures named", err.Error())
	}
}

func TestActivateMachine_HeartbeatNotStartedKeepsTheMachine(t *testing.T) {
	rs := activationServer(t, onlineProduct, "HEARTBEAT_NOT_STARTED", false, 204)
	c := onlineClient(t, rs)
	machine, meta, err := c.ActivateMachine(context.Background(), CreateMachineOptions{LicenseID: "lic-1", Fingerprint: "fp"}, nil)
	if err != nil || machine == nil {
		t.Fatalf("machine=%v err=%v: a fresh machine cannot have pinged, so this verdict must not roll back", machine, err)
	}
	if meta == nil || meta.Code != ValidationCodeHeartbeatNotStarted {
		t.Fatalf("meta = %+v: the verdict must still be reported", meta)
	}
	for _, call := range rs.callsSnapshot() {
		if strings.HasPrefix(call, "DELETE") {
			t.Fatalf("calls = %v, HEARTBEAT_NOT_STARTED must not delete the machine", rs.callsSnapshot())
		}
	}
}

func TestActivateMachine_ValidVerdictKeepsTheMachine(t *testing.T) {
	rs := activationServer(t, onlineProduct, "VALID", true, 204)
	c := onlineClient(t, rs, WithProductID(onlineProduct))
	machine, meta, err := c.ActivateMachine(context.Background(), CreateMachineOptions{LicenseID: "lic-1", Fingerprint: "fp"}, nil)
	if err != nil || machine == nil || !meta.IsValid() {
		t.Fatalf("machine=%v meta=%+v err=%v", machine, meta, err)
	}
	for _, call := range rs.callsSnapshot() {
		if strings.HasPrefix(call, "DELETE") {
			t.Fatalf("calls = %v, a valid activation must not delete the machine", rs.callsSnapshot())
		}
	}
}

// ----- checkout defaults and the new server codes -----

func checkoutQueryServer(t *testing.T, seen *string) *recordingServer {
	t.Helper()
	return newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		*seen = r.URL.RawQuery
		writeJSON(w, 422, `{"errors":[{"title":"t","detail":"d","code":"ENCRYPTION_REQUIRED"}]}`)
	})
}

func TestCheckOut_DefaultsToEncryptedUnderLicenseKeyAuth(t *testing.T) {
	for name, auth := range map[string]Option{
		"license key":       WithLicenseKey("lic-key"),
		"basic license key": WithAuth(NewBasicAuthLicenseKey("lic-key")),
	} {
		t.Run(name, func(t *testing.T) {
			var query string
			rs := checkoutQueryServer(t, &query)
			c := onlineClient(t, rs, auth)
			_, err := c.CheckOutLicense(context.Background(), "lic-1", CheckOutOptions{})
			if !strings.Contains(query, "encrypt=true") {
				t.Fatalf("query = %q, want encrypt=true", query)
			}
			if !errors.Is(err, ErrEncryptionRequired) {
				t.Fatalf("error = %v, want the server's ENCRYPTION_REQUIRED to match ErrEncryptionRequired", err)
			}
			if _, err := c.CheckOutMachine(context.Background(), "mach-1", CheckOutOptions{}); !strings.Contains(query, "encrypt=true") {
				t.Fatalf("machine query = %q (err %v), want encrypt=true", query, err)
			}
		})
	}
}

func TestCheckOut_PlainOnlyWhenExplicitlyAllowedOrNotALicenseKey(t *testing.T) {
	var query string
	rs := checkoutQueryServer(t, &query)
	ctx := context.Background()

	bearer := onlineClient(t, rs, WithAuth(BearerAuth{Token: "tok"}))
	_, _ = bearer.CheckOutLicense(ctx, "lic-1", CheckOutOptions{})
	if !strings.Contains(query, "encrypt=false") {
		t.Errorf("bearer default: query = %q, want encrypt=false", query)
	}

	licenseKey := onlineClient(t, rs)
	_, _ = licenseKey.CheckOutLicense(ctx, "lic-1", CheckOutOptions{AllowPlain: true})
	if !strings.Contains(query, "encrypt=false") {
		t.Errorf("AllowPlain: query = %q, want encrypt=false", query)
	}
	_, _ = licenseKey.CheckOutLicense(ctx, "lic-1", CheckOutOptions{Encrypt: true, AllowPlain: true})
	if !strings.Contains(query, "encrypt=true") {
		t.Errorf("Encrypt wins over AllowPlain: query = %q", query)
	}
}

func TestServerCodes_Parse(t *testing.T) {
	tests := []struct {
		want error
		code string
	}{
		{ErrEncryptionRequired, "ENCRYPTION_REQUIRED"},
		{ErrLicenseSuspended, "LICENSE_SUSPENDED"},
		{ErrLicenseExpired, "LICENSE_EXPIRED"},
	}
	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, 422, fmt.Sprintf(`{"errors":[{"title":"t","detail":"d","code":%q}]}`, tt.code))
			})
			c := onlineClient(t, rs)
			_, err := c.CheckOutLicense(context.Background(), "lic-1", CheckOutOptions{})
			var api *APIError
			if !errors.Is(err, tt.want) || !errors.As(err, &api) || api.HTTPStatus != 422 {
				t.Fatalf("error = %v, want a 422 APIError matching %v", err, tt.want)
			}
		})
	}
}
