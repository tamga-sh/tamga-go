package tamga

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The server's fingerprint provenance (tamga-api 0.5.2): the four read-only
// machine attributes, the policy minimum and the list filter. Every shape is
// what the server's own serializers emit (machines/serializer.rs,
// policies/serializer.rs, list_machines.rs), plus the two shapes an SDK must
// keep decoding: a response from a server that predates the attributes, and
// a strength level it does not know yet.

// machineJSONWithProvenance renders one machines resource whose attributes
// carry extra on top of the pre-0.5.2 shape.
func machineJSONWithProvenance(t *testing.T, extra map[string]any) string {
	t.Helper()
	attrs := map[string]any{
		"fingerprint": "fp-abc123", "cores": nil, "memory": nil, "disk": nil, "ip": nil,
		"hostname": nil, "platform": nil, "name": nil, "heartbeat_status": "ALIVE",
		"last_heartbeat_at": nil, "next_heartbeat_at": nil, "last_check_out_at": nil,
		"metadata": map[string]any{},
		"created":  "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
	}
	for k, v := range extra {
		attrs[k] = v
	}
	out, err := json.Marshal(map[string]any{"id": "mach-1", "type": "machines", "attributes": attrs})
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func getMachineWithProvenance(t *testing.T, extra map[string]any) *Machine {
	t.Helper()
	c, closeFn := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.api+json")
		_, _ = w.Write([]byte(`{"data":` + machineJSONWithProvenance(t, extra) + `}`))
	})
	defer closeFn()
	machine, err := c.GetMachine(context.Background(), "mach-1")
	if err != nil {
		t.Fatalf("GetMachine() error = %v", err)
	}
	return machine
}

func TestMachine_CarriesTheServersProvenanceAttributes(t *testing.T) {
	a := getMachineWithProvenance(t, map[string]any{
		"fingerprint_scheme":        "tamga-hw-v1",
		"fingerprint_source":        "permanent-mac",
		"fingerprint_strength":      "HARDWARE_WEAK",
		"fingerprint_below_minimum": true,
	}).Attributes

	if a.FingerprintScheme == nil || *a.FingerprintScheme != "tamga-hw-v1" {
		t.Errorf("FingerprintScheme = %v", a.FingerprintScheme)
	}
	if a.FingerprintSource == nil || *a.FingerprintSource != "permanent-mac" {
		t.Errorf("FingerprintSource = %v", a.FingerprintSource)
	}
	if a.FingerprintStrength != FingerprintStrengthHardwareWeak {
		t.Errorf("FingerprintStrength = %q", a.FingerprintStrength)
	}
	if !a.FingerprintBelowMinimum {
		t.Error("FingerprintBelowMinimum = false, want true")
	}
}

func TestMachine_EveryStrengthLevelTheServerStoresDecodesToItsOwnConstant(t *testing.T) {
	for wire, want := range map[string]FingerprintStrength{
		"HARDWARE":      FingerprintStrengthHardware,
		"HARDWARE_WEAK": FingerprintStrengthHardwareWeak,
		"OS_INSTALL":    FingerprintStrengthOSInstall,
		"CUSTOM":        FingerprintStrengthCustom,
		"UNREPORTED":    FingerprintStrengthUnreported,
	} {
		t.Run(wire, func(t *testing.T) {
			a := getMachineWithProvenance(t, map[string]any{
				"fingerprint_scheme": nil, "fingerprint_source": nil,
				"fingerprint_strength": wire, "fingerprint_below_minimum": false,
			}).Attributes
			if a.FingerprintStrength != want {
				t.Errorf("FingerprintStrength = %q, want %q", a.FingerprintStrength, want)
			}
			if string(want) != wire || want.String() != wire {
				t.Errorf("constant %q is not the wire spelling %q", want, wire)
			}
		})
	}
}

func TestMachine_AResponseFromAServerWithoutProvenanceReadsAsUnreported(t *testing.T) {
	// The servers before 0.5.2 send none of the four attributes.
	a := getMachineWithProvenance(t, nil).Attributes

	if a.FingerprintScheme != nil || a.FingerprintSource != nil {
		t.Errorf("scheme/source = %v/%v, want nil/nil", a.FingerprintScheme, a.FingerprintSource)
	}
	if a.FingerprintStrength != FingerprintStrengthUnreported {
		t.Errorf("FingerprintStrength = %q, want UNREPORTED, not the empty string", a.FingerprintStrength)
	}
	if a.FingerprintBelowMinimum {
		t.Error("FingerprintBelowMinimum = true, want false")
	}
	// Everything else still decodes.
	if a.Fingerprint != "fp-abc123" || a.HeartbeatStatus != HeartbeatAlive {
		t.Errorf("rest of the machine = %q/%q", a.Fingerprint, a.HeartbeatStatus)
	}
}

func TestMachine_ANullStrengthReadsAsUnreported(t *testing.T) {
	a := getMachineWithProvenance(t, map[string]any{"fingerprint_strength": nil}).Attributes
	if a.FingerprintStrength != FingerprintStrengthUnreported {
		t.Errorf("FingerprintStrength = %q, want UNREPORTED", a.FingerprintStrength)
	}
}

func TestMachine_ALevelTheServerAddsLaterKeepsItsStringAndDoesNotBreakTheMachine(t *testing.T) {
	a := getMachineWithProvenance(t, map[string]any{
		"fingerprint_scheme": "tamga-hw-v2", "fingerprint_source": "tpm-key",
		"fingerprint_strength": "HARDWARE_ATTESTED", "fingerprint_below_minimum": false,
	}).Attributes

	if a.FingerprintStrength != FingerprintStrength("HARDWARE_ATTESTED") {
		t.Errorf("FingerprintStrength = %q, want the raw wire string", a.FingerprintStrength)
	}
	switch a.FingerprintStrength {
	case FingerprintStrengthHardware, FingerprintStrengthHardwareWeak, FingerprintStrengthOSInstall,
		FingerprintStrengthCustom, FingerprintStrengthUnreported:
		t.Errorf("an unknown level collapsed into the known constant %q", a.FingerprintStrength)
	}
	if a.Fingerprint != "fp-abc123" {
		t.Errorf("Fingerprint = %q: the machine must stay whole", a.Fingerprint)
	}
	if a.FingerprintSource == nil || *a.FingerprintSource != "tpm-key" {
		t.Errorf("FingerprintSource = %v", a.FingerprintSource)
	}
}

func TestMachineAttributes_StrengthRoundTripsThroughJSON(t *testing.T) {
	in := getMachineWithProvenance(t, map[string]any{"fingerprint_strength": "SOMETHING_NEW"}).Attributes
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"fingerprint_strength":"SOMETHING_NEW"`) {
		t.Fatalf("marshalled attributes = %s", raw)
	}
	var out MachineAttributes
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if out.FingerprintStrength != "SOMETHING_NEW" {
		t.Errorf("FingerprintStrength = %q after a round trip", out.FingerprintStrength)
	}
}

// ----- signed .machine files -----

func TestMachineFile_SignedWithProvenanceExposesIt(t *testing.T) {
	spec := machSpec{extraAttrs: map[string]any{
		"fingerprint_scheme":        "tamga-hw-v1",
		"fingerprint_source":        "os-machine-id",
		"fingerprint_strength":      "OS_INSTALL",
		"fingerprint_below_minimum": true,
	}}
	file, pub := plainMachine(t, spec)

	got, err := file.Verify(SchemeEd25519Sign, pub, "", testFP)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	a := got.Data.Attributes
	if a.FingerprintStrength != FingerprintStrengthOSInstall || !a.FingerprintBelowMinimum ||
		a.FingerprintScheme == nil || *a.FingerprintScheme != "tamga-hw-v1" ||
		a.FingerprintSource == nil || *a.FingerprintSource != "os-machine-id" {
		t.Errorf("attributes = %+v", a)
	}
	// The signature covers these exact bytes, not a re-marshalled struct.
	if string(got.Raw) != spec.json() {
		t.Errorf("Raw differs from the signed payload:\n got %s\nwant %s", got.Raw, spec.json())
	}
}

func TestMachineFile_SignedWithoutProvenanceStillVerifiesAndReadsAsUnreported(t *testing.T) {
	spec := machSpec{}
	file, pub := plainMachine(t, spec)

	got, err := file.Verify(SchemeEd25519Sign, pub, "", testFP)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	a := got.Data.Attributes
	if a.FingerprintStrength != FingerprintStrengthUnreported || a.FingerprintBelowMinimum ||
		a.FingerprintScheme != nil || a.FingerprintSource != nil {
		t.Errorf("attributes = %+v", a)
	}
	if string(got.Raw) != spec.json() {
		t.Errorf("Raw differs from the signed payload")
	}
}

// ----- policy minimum -----

func policyJSONWithMinimum(t *testing.T, minimum *string, present bool) string {
	t.Helper()
	var attrs map[string]any
	var resource map[string]any
	if err := json.Unmarshal([]byte(representativePolicyJSON), &resource); err != nil {
		t.Fatal(err)
	}
	attrs = resource["attributes"].(map[string]any)
	if present {
		if minimum == nil {
			attrs["fingerprint_min_strength"] = nil
		} else {
			attrs["fingerprint_min_strength"] = *minimum
		}
	}
	out, err := json.Marshal(resource)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestPolicy_ReportsItsFingerprintMinimumOrNone(t *testing.T) {
	str := func(s string) *string { return &s }
	hardware, osInstall, unknown := FingerprintStrengthHardware, FingerprintStrengthOSInstall, FingerprintStrength("SOMETHING_NEW")
	for _, tc := range []struct {
		wire    *string
		want    *FingerprintStrength
		name    string
		present bool
	}{
		{nil, nil, "absent (older server)", false},
		{nil, nil, "null (no minimum)", true},
		{str("HARDWARE"), &hardware, "HARDWARE", true},
		{str("OS_INSTALL"), &osInstall, "OS_INSTALL", true},
		{str("SOMETHING_NEW"), &unknown, "unknown level keeps its string", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := policyJSONWithMinimum(t, tc.wire, tc.present)
			c, closeFn := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/vnd.api+json")
				_, _ = w.Write([]byte(`{"data":` + body + `}`))
			})
			defer closeFn()

			policy, err := c.GetLicensePolicy(context.Background(), "lic-1")
			if err != nil {
				t.Fatalf("GetLicensePolicy() error = %v", err)
			}
			got := policy.Attributes.FingerprintMinStrength
			switch {
			case tc.want == nil && got != nil:
				t.Errorf("FingerprintMinStrength = %q, want nil", *got)
			case tc.want != nil && (got == nil || *got != *tc.want):
				t.Errorf("FingerprintMinStrength = %v, want %q", got, *tc.want)
			}
		})
	}
}

// ----- list filter -----

func TestListMachines_FingerprintStrengthsAreOneCommaSeparatedValue(t *testing.T) {
	var gotQuery url.Values
	var rawQuery string
	c, closeFn := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotQuery, rawQuery = r.URL.Query(), r.URL.RawQuery
		w.Header().Set("Content-Type", "application/vnd.api+json")
		_, _ = w.Write([]byte(`{"data":[` + machineJSONWithProvenance(t, map[string]any{
			"fingerprint_strength": "OS_INSTALL", "fingerprint_below_minimum": true,
		}) + `],"meta":{"page":{"number":1,"size":100,"total":1,"totalPages":1}}}`))
	})
	defer closeFn()

	page, err := c.ListMachines(context.Background(), ListMachinesOptions{
		FingerprintStrengths: []FingerprintStrength{
			FingerprintStrengthHardwareWeak, FingerprintStrengthOSInstall, FingerprintStrengthUnreported,
		},
	})
	if err != nil {
		t.Fatalf("ListMachines() error = %v", err)
	}
	if got := gotQuery["filter[fingerprint_strength]"]; len(got) != 1 || got[0] != "HARDWARE_WEAK,OS_INSTALL,UNREPORTED" {
		t.Errorf("filter[fingerprint_strength] = %q (raw query %q), want ONE value HARDWARE_WEAK,OS_INSTALL,UNREPORTED", got, rawQuery)
	}
	if len(page.Items) != 1 || page.Items[0].Attributes.FingerprintStrength != FingerprintStrengthOSInstall {
		t.Errorf("items = %+v", page.Items)
	}
}

func TestListMachines_NoStrengthsMeansNoFilterParameter(t *testing.T) {
	for name, strengths := range map[string][]FingerprintStrength{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			var rawQuery string
			c, closeFn := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				rawQuery = r.URL.RawQuery
				w.Header().Set("Content-Type", "application/vnd.api+json")
				_, _ = w.Write([]byte(`{"data":[],"meta":{"page":{"number":1,"size":100,"total":0,"totalPages":0}}}`))
			})
			defer closeFn()

			if _, err := c.ListMachines(context.Background(), ListMachinesOptions{FingerprintStrengths: strengths}); err != nil {
				t.Fatalf("ListMachines() error = %v", err)
			}
			if strings.Contains(rawQuery, "fingerprint_strength") {
				t.Errorf("an empty list sent a filter: %q", rawQuery)
			}
		})
	}
}
