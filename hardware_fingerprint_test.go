package tamga

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

const hwTestNS = "6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b"

// fakeReader serves canned results, in the order Detect asks for them.
type fakeReader struct {
	results map[Source]fakeResult
	asked   []Source
}

type fakeResult struct {
	value string
	fail  readFailure
}

func (f *fakeReader) read(src Source) (string, readFailure) {
	f.asked = append(f.asked, src)
	r, ok := f.results[src]
	if !ok {
		return "", fail(ReasonNotOnThisPlatform)
	}
	return r.value, r.fail
}

func detectorWith(r *fakeReader, order ...Source) Detector {
	d := NewDetector(hwTestNS)
	d.reader = r
	d.order = order
	return d
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func TestDetectFirstUsableSourceWins(t *testing.T) {
	r := &fakeReader{results: map[Source]fakeResult{
		SourceBootDiskSerial: {fail: fail(ReasonMissing)},
		SourcePermanentMAC:   {value: "aa:bb:cc:dd:ee:ff"},
	}}
	fp, err := detectorWith(r, SourceBootDiskSerial, SourcePermanentMAC).Detect()
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	if fp.Source() != SourcePermanentMAC || fp.Strength() != StrengthHardwareWeak {
		t.Fatalf("got source %q strength %q", fp.Source(), fp.Strength())
	}
	if !hex64.MatchString(fp.Value()) {
		t.Fatalf("Value() = %q, want 64 lowercase hex", fp.Value())
	}
	if want := []Source{SourceBootDiskSerial, SourcePermanentMAC}; !reflect.DeepEqual(r.asked, want) {
		t.Fatalf("asked %v, want %v", r.asked, want)
	}
}

func TestDetectStopsAtTheFirstUsableSource(t *testing.T) {
	r := &fakeReader{results: map[Source]fakeResult{
		SourceBootDiskSerial: {value: "SN-1"},
		SourcePermanentMAC:   {value: "aa:bb:cc:dd:ee:ff"},
	}}
	if _, err := detectorWith(r, SourceBootDiskSerial, SourcePermanentMAC).Detect(); err != nil {
		t.Fatal(err)
	}
	if len(r.asked) != 1 {
		t.Fatalf("asked %v, want only the first source", r.asked)
	}
}

func TestDetectValueDependsOnNamespaceSourceAndValue(t *testing.T) {
	detect := func(ns string, src Source, value string) string {
		r := &fakeReader{results: map[Source]fakeResult{src: {value: value}}}
		d := detectorWith(r, src)
		d.ns = ns
		fp, err := d.Detect()
		if err != nil {
			t.Fatal(err)
		}
		return fp.Value()
	}
	base := detect(hwTestNS, SourceBootDiskSerial, "SN-1")
	if base != detect(hwTestNS, SourceBootDiskSerial, "SN-1") {
		t.Fatal("detection is not deterministic")
	}
	others := map[string]string{
		"namespace": detect("00000000-0000-4000-8000-000000000001", SourceBootDiskSerial, "SN-1"),
		"source":    detect(hwTestNS, SourcePermanentMAC, "SN-1"),
		"value":     detect(hwTestNS, SourceBootDiskSerial, "SN-2"),
	}
	for what, v := range others {
		if v == base {
			t.Errorf("changing the %s did not change the fingerprint", what)
		}
	}
}

func TestDetectNoUsableSourceListsEveryReason(t *testing.T) {
	r := &fakeReader{results: map[Source]fakeResult{
		SourceBootDiskSerial: {fail: fail(ReasonPermissionDenied)},
		SourcePermanentMAC:   {fail: readFailure{reason: ReasonIOError, osCode: 5}},
	}}
	_, err := detectorWith(r, SourceBootDiskSerial, SourcePermanentMAC).Detect()
	if !errors.Is(err, ErrNoUsableSource) {
		t.Fatalf("err = %v, want ErrNoUsableSource", err)
	}
	var none *NoUsableSourceError
	if !errors.As(err, &none) {
		t.Fatalf("err = %T, want *NoUsableSourceError", err)
	}
	want := []SourceFailure{
		{Source: SourceBootDiskSerial, Reason: ReasonPermissionDenied},
		{Source: SourcePermanentMAC, Reason: ReasonIOError, OSCode: 5},
	}
	if !reflect.DeepEqual(none.Tried, want) {
		t.Fatalf("Tried = %+v, want %+v", none.Tried, want)
	}
	for _, part := range []string{"boot-disk-serial: permission-denied", "permanent-mac: io-error (os error 5)"} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("message %q lacks %q", err.Error(), part)
		}
	}
}

func TestDetectOSInstallIDOnlyWhenAllowed(t *testing.T) {
	r := &fakeReader{results: map[Source]fakeResult{SourceOSMachineID: {value: "abc"}}}
	d := detectorWith(r, SourceBootDiskSerial)
	if _, err := d.Detect(); !errors.Is(err, ErrNoUsableSource) {
		t.Fatalf("without opt-in err = %v, want ErrNoUsableSource", err)
	}
	for _, s := range r.asked {
		if s == SourceOSMachineID {
			t.Fatal("os-machine-id was read without AllowOSInstallIDs")
		}
	}
	fp, err := d.AllowOSInstallIDs(true).Detect()
	if err != nil {
		t.Fatal(err)
	}
	if fp.Source() != SourceOSMachineID || fp.Strength() != StrengthOSInstall {
		t.Fatalf("got %q/%q", fp.Source(), fp.Strength())
	}
}

func TestDetectPinnedSourcesReplaceTheDefaultOrder(t *testing.T) {
	r := &fakeReader{results: map[Source]fakeResult{
		SourceBootDiskSerial:   {value: "SN-1"},
		SourceSMBIOSSystemUUID: {value: "u"},
	}}
	fp, err := detectorWith(r, SourceBootDiskSerial).WithSources(SourceSMBIOSSystemUUID).Detect()
	if err != nil {
		t.Fatal(err)
	}
	if fp.Source() != SourceSMBIOSSystemUUID {
		t.Fatalf("source = %q", fp.Source())
	}
	if len(r.asked) != 1 {
		t.Fatalf("asked %v, want only the pinned source", r.asked)
	}
}

func TestDetectRejectsMisuse(t *testing.T) {
	r := &fakeReader{}
	tests := []struct {
		want error
		name string
		d    Detector
	}{
		{want: ErrInvalidDetectOptions, name: "empty pin", d: detectorWith(r, SourceBootDiskSerial).WithSources()},
		{want: ErrInvalidDetectOptions, name: "duplicate", d: detectorWith(r).WithSources(SourceBootDiskSerial, SourceBootDiskSerial)},
		{want: ErrInvalidDetectOptions, name: "unknown source", d: detectorWith(r).WithSources("nope")},
		{want: ErrInvalidDetectOptions, name: "os id pinned without opt-in", d: detectorWith(r).WithSources(SourceOSMachineID)},
		{want: ErrInvalidNamespace, name: "slug", d: func() Detector { d := detectorWith(r); d.ns = "acct-slug"; return d }()},
		{want: ErrInvalidNamespace, name: "uppercase", d: func() Detector { d := detectorWith(r); d.ns = strings.ToUpper(hwTestNS); return d }()},
		{want: ErrInvalidNamespace, name: "empty", d: func() Detector { d := detectorWith(r); d.ns = ""; return d }()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := tt.d.Detect(); !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
	if len(r.asked) != 0 {
		t.Fatalf("a misuse still read sources: %v", r.asked)
	}
}

func TestDetectorConfigurationDoesNotMutateTheReceiver(t *testing.T) {
	base := detectorWith(&fakeReader{}, SourceBootDiskSerial)
	_ = base.WithSources(SourcePermanentMAC).AllowOSInstallIDs(true)
	if base.sources != nil || base.allowOS {
		t.Fatal("configuring a copy changed the original Detector")
	}
}

const rawSerialValue = "RAW-SERIAL-0042-xyz"

func TestHardwareTypesNeverPrintARawValue(t *testing.T) {
	r := &fakeReader{results: map[Source]fakeResult{
		SourceBootDiskSerial: {value: rawSerialValue},
	}}
	fp, err := detectorWith(r, SourceBootDiskSerial).Detect()
	if err != nil {
		t.Fatal(err)
	}
	_, noneErr := detectorWith(&fakeReader{results: map[Source]fakeResult{
		SourceBootDiskSerial: {fail: readFailure{reason: ReasonIOError, osCode: 13}},
	}}, SourceBootDiskSerial).Detect()
	for name, v := range map[string]any{"value": fp, "pointer": &fp, "error": noneErr, "metadata": fp.Metadata()} {
		if out := formatEveryWay(v); strings.Contains(out, rawSerialValue) {
			t.Errorf("%s leaked the raw value:\n%s", name, out)
		}
	}
	if out := formatEveryWay(fp); strings.Contains(out, fp.Value()) {
		t.Errorf("formatting printed the fingerprint value:\n%s", out)
	}
	if !strings.Contains(fp.String(), "boot-disk-serial") || !strings.Contains(fp.String(), "hardware") {
		t.Errorf("String() = %q, want source and strength", fp.String())
	}
}

func TestHardwareFingerprintMetadata(t *testing.T) {
	fp := HardwareFingerprint{value: strings.Repeat("a", 64), source: SourceBootDiskSerial, strength: StrengthHardware}
	want := map[string]any{"fingerprint": map[string]any{
		"scheme": "tamga-hw-v1", "source": "boot-disk-serial", "strength": "hardware",
	}}
	if got := fp.Metadata(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Metadata() = %v, want %v", got, want)
	}
}

func TestWithFingerprint(t *testing.T) {
	fp := HardwareFingerprint{value: strings.Repeat("b", 64), source: SourcePermanentMAC, strength: StrengthHardwareWeak}

	t.Run("hardware keeps caller metadata and does not mutate opts", func(t *testing.T) {
		in := CreateMachineOptions{LicenseID: "lic", Metadata: map[string]any{"team": "a"}}
		out, err := in.WithFingerprint(fp)
		if err != nil {
			t.Fatal(err)
		}
		if out.Fingerprint != fp.Value() || out.Metadata["team"] != "a" {
			t.Fatalf("out = %+v", out)
		}
		if !reflect.DeepEqual(out.Metadata["fingerprint"], fp.Metadata()["fingerprint"]) {
			t.Fatalf("fingerprint metadata = %v", out.Metadata["fingerprint"])
		}
		if _, leaked := in.Metadata["fingerprint"]; leaked || in.Fingerprint != "" {
			t.Fatal("WithFingerprint modified its receiver")
		}
	})
	t.Run("custom", func(t *testing.T) {
		out, err := CreateMachineOptions{}.WithFingerprint(CustomFingerprint("abc"))
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]any{"scheme": "custom"}
		if out.Fingerprint != "abc" || !reflect.DeepEqual(out.Metadata["fingerprint"], want) {
			t.Fatalf("out = %+v", out)
		}
	})
	t.Run("reserved key is refused, not overwritten", func(t *testing.T) {
		_, err := CreateMachineOptions{Metadata: map[string]any{"fingerprint": "mine"}}.WithFingerprint(fp)
		if !errors.Is(err, ErrReservedMetadataKey) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("misuse", func(t *testing.T) {
		for name, tc := range map[string]struct {
			fp FingerprintInput
			in CreateMachineOptions
		}{
			"nil input":         {in: CreateMachineOptions{}, fp: nil},
			"fingerprint set":   {in: CreateMachineOptions{Fingerprint: "x"}, fp: fp},
			"empty custom":      {in: CreateMachineOptions{}, fp: CustomFingerprint("")},
			"zero hardware val": {in: CreateMachineOptions{}, fp: HardwareFingerprint{}},
		} {
			if _, err := tc.in.WithFingerprint(tc.fp); !errors.Is(err, ErrFingerprintInput) {
				t.Errorf("%s: err = %v, want ErrFingerprintInput", name, err)
			}
		}
	})
}

func TestClientDetectFingerprint(t *testing.T) {
	t.Run("slug account id is refused", func(t *testing.T) {
		c, err := New("acct-123", WithLicenseKey("k"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.DetectFingerprint(context.Background(), nil); !errors.Is(err, ErrInvalidNamespace) {
			t.Fatalf("err = %v, want ErrInvalidNamespace", err)
		}
	})
	t.Run("cancelled context", func(t *testing.T) {
		c, err := New(hwTestNS, WithLicenseKey("k"))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := c.DetectFingerprint(ctx, nil); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
	t.Run("options are forwarded", func(t *testing.T) {
		c, err := New(hwTestNS, WithLicenseKey("k"))
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.DetectFingerprint(context.Background(), &DetectOptions{Sources: []Source{SourceOSMachineID}})
		if !errors.Is(err, ErrInvalidDetectOptions) {
			t.Fatalf("err = %v, want ErrInvalidDetectOptions (os id pinned without opt-in)", err)
		}
	})
}

// TestHardwareSmoke runs the real platform reader on whatever machine the
// tests run on. Detection must either return the same value twice or fail
// with a reason for every source it tried; it must never crash. CI runs it
// on Linux, macOS and Windows runners.
func TestHardwareSmoke(t *testing.T) {
	d := NewDetector(hwTestNS)
	first, err1 := d.Detect()
	second, err2 := d.Detect()
	if (err1 == nil) != (err2 == nil) {
		t.Fatalf("detection flipped between runs: %v / %v", err1, err2)
	}
	if err1 != nil {
		var none *NoUsableSourceError
		if !errors.As(err1, &none) || len(none.Tried) == 0 {
			t.Fatalf("err = %v, want *NoUsableSourceError listing the sources tried", err1)
		}
		for _, f := range none.Tried {
			if f.Reason == "" {
				t.Fatalf("source %s failed without a reason", f.Source)
			}
		}
		t.Logf("no usable source here: %v", err1)
		return
	}
	if first != second {
		t.Fatalf("two detections differ: %v vs %v", first, second)
	}
	if !hex64.MatchString(first.Value()) || first.Strength() == "" {
		t.Fatalf("malformed result %v", first)
	}
	t.Logf("detected via %s (%s)", first.Source(), first.Strength())
}

func TestUnknownSourceHasNoStrength(t *testing.T) {
	if got := Source("nope").Strength(); got != "" {
		t.Fatalf("Strength() = %q", got)
	}
}

func TestSourceFailureString(t *testing.T) {
	if got := (SourceFailure{Source: SourcePermanentMAC, Reason: ReasonMissing}).String(); got != "permanent-mac: missing" {
		t.Fatalf("got %q", got)
	}
}

func TestLowestDiskNumber(t *testing.T) {
	extent := func(buf []byte, disk uint32) []byte {
		rec := make([]byte, diskExtentSize)
		binary.LittleEndian.PutUint32(rec, disk)
		return append(buf, rec...)
	}
	header := func(n uint32) []byte {
		h := make([]byte, diskExtentsHeaderSize)
		binary.LittleEndian.PutUint32(h, n)
		return h
	}
	tests := []struct {
		name   string
		buf    []byte
		want   uint32
		wantOK bool
	}{
		{"empty", nil, 0, false},
		{"short header", []byte{1, 0, 0}, 0, false},
		{"zero extents", header(0), 0, false},
		{"one extent", extent(header(1), 3), 3, true},
		{"lowest of two", extent(extent(header(2), 7), 2), 2, true},
		{"count larger than buffer is clamped", extent(header(1000), 4), 4, true},
		{"truncated extent is ignored", append(header(1), make([]byte, diskExtentSize-1)...), 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := lowestDiskNumber(tt.buf)
			if got != tt.want || ok != tt.wantOK {
				t.Fatalf("got (%d, %v), want (%d, %v)", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestStorageDescriptorSerial(t *testing.T) {
	desc := func(offset uint32, tail string) []byte {
		b := make([]byte, storageDescriptorMinSize)
		binary.LittleEndian.PutUint32(b[storageSerialOffsetField:], offset)
		return append(b, tail...)
	}
	tests := []struct {
		name   string
		want   string
		buf    []byte
		wantOK bool
	}{
		{name: "nil", buf: nil, want: "", wantOK: false},
		{name: "too short", buf: make([]byte, storageDescriptorMinSize-1), want: "", wantOK: false},
		{name: "zero offset", buf: desc(0, "SERIAL\x00"), want: "", wantOK: false},
		{name: "offset past the end", buf: desc(9999, "SERIAL\x00"), want: "", wantOK: false},
		{name: "offset at the end", buf: desc(storageDescriptorMinSize, ""), want: "", wantOK: false},
		{name: "no terminator", buf: desc(storageDescriptorMinSize, "SERIAL"), want: "", wantOK: false},
		{name: "empty string", buf: desc(storageDescriptorMinSize, "\x00"), want: "", wantOK: false},
		{name: "serial", buf: desc(storageDescriptorMinSize, "WD-1234\x00junk"), want: "WD-1234", wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := storageDescriptorSerial(tt.buf)
			if string(got) != tt.want || ok != tt.wantOK {
				t.Fatalf("got (%q, %v), want (%q, %v)", got, ok, tt.want, tt.wantOK)
			}
		})
	}
	if storageDescriptorSize(nil) != 0 {
		t.Error("storageDescriptorSize(nil) != 0")
	}
	if got := storageDescriptorSize([]byte{0, 0, 0, 0, 8, 1, 0, 0}); got != 264 {
		t.Errorf("storageDescriptorSize = %d", got)
	}
}

func capturingClient(t *testing.T) (c *Client, bodies *[]map[string]any, requests *int) {
	t.Helper()
	var got []map[string]any
	var n int
	c, closeFn := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		n++
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		got = append(got, body)
		w.Header().Set("Content-Type", "application/vnd.api+json")
		_, _ = w.Write([]byte(`{"data":` + representativeMachineJSON + `}`))
	})
	t.Cleanup(closeFn)
	return c, &got, &n
}

func sentMetadata(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	attrs := body["data"].(map[string]any)["attributes"].(map[string]any)
	return attrs["metadata"].(map[string]any)
}

func TestCreateMachineStampsACustomFingerprint(t *testing.T) {
	c, bodies, _ := capturingClient(t)
	_, err := c.CreateMachine(context.Background(), CreateMachineOptions{
		Fingerprint: "fp-1", LicenseID: "lic", Metadata: map[string]any{"env": "prod"},
	})
	if err != nil {
		t.Fatal(err)
	}
	md := sentMetadata(t, (*bodies)[0])
	if !reflect.DeepEqual(md["fingerprint"], map[string]any{"scheme": "custom"}) || md["env"] != "prod" {
		t.Fatalf("metadata = %v", md)
	}
}

func TestCreateMachineRefusesTheReservedKeyBeforeAnyRequest(t *testing.T) {
	for _, value := range []any{"mine", nil, map[string]any{"scheme": "x"}} {
		c, _, requests := capturingClient(t)
		opts := CreateMachineOptions{Fingerprint: "fp", LicenseID: "lic", Metadata: map[string]any{"fingerprint": value}}
		if _, err := c.CreateMachine(context.Background(), opts); !errors.Is(err, ErrReservedMetadataKey) {
			t.Errorf("CreateMachine(%v): err = %v", value, err)
		}
		if _, _, err := c.ActivateMachine(context.Background(), opts, nil); !errors.Is(err, ErrReservedMetadataKey) {
			t.Errorf("ActivateMachine(%v): err = %v", value, err)
		}
		if _, _, err := c.ActivateMachineIdempotent(context.Background(), opts, nil); !errors.Is(err, ErrReservedMetadataKey) {
			t.Errorf("ActivateMachineIdempotent(%v): err = %v", value, err)
		}
		if *requests != 0 {
			t.Errorf("%v: %d request(s) were sent", value, *requests)
		}
	}
}

func TestCreateMachineKeepsLookalikeMetadataKeys(t *testing.T) {
	c, bodies, _ := capturingClient(t)
	md := map[string]any{"Fingerprint": 1.0, "fingerprints": 2.0, "nested": map[string]any{"fingerprint": 3.0}}
	if _, err := c.CreateMachine(context.Background(), CreateMachineOptions{Fingerprint: "fp", LicenseID: "lic", Metadata: md}); err != nil {
		t.Fatal(err)
	}
	sent := sentMetadata(t, (*bodies)[0])
	for _, k := range []string{"Fingerprint", "fingerprints", "nested"} {
		if !reflect.DeepEqual(sent[k], md[k]) {
			t.Errorf("key %q = %v, want %v", k, sent[k], md[k])
		}
	}
}

func TestWithFingerprintOptionsAreSentWithTheirOwnStamp(t *testing.T) {
	c, bodies, _ := capturingClient(t)
	fp := HardwareFingerprint{value: strings.Repeat("c", 64), source: SourceBootDiskSerial, strength: StrengthHardware}
	// The activation's validate step fails in this stub; only the create body matters.
	_, _, _ = c.ActivateMachineWith(context.Background(), fp, CreateMachineOptions{LicenseID: "lic"}, nil)
	if len(*bodies) == 0 {
		t.Fatal("no request was sent")
	}
	md := sentMetadata(t, (*bodies)[0])
	if !reflect.DeepEqual(md["fingerprint"], fp.Metadata()["fingerprint"]) {
		t.Fatalf("metadata = %v", md)
	}
	opts, err := CreateMachineOptions{LicenseID: "lic"}.WithFingerprint(fp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateMachine(context.Background(), opts); err != nil {
		t.Fatalf("CreateMachine(WithFingerprint(...)) error = %v", err)
	}
	if got := sentMetadata(t, (*bodies)[len(*bodies)-1]); !reflect.DeepEqual(got["fingerprint"], fp.Metadata()["fingerprint"]) {
		t.Fatalf("metadata = %v", got)
	}
}

func TestDetectWithNothingToTryReportsNotOnThisPlatform(t *testing.T) {
	r := &fakeReader{}
	_, err := detectorWith(r).Detect()
	var none *NoUsableSourceError
	if !errors.As(err, &none) || !errors.Is(err, ErrNoUsableSource) {
		t.Fatalf("err = %v", err)
	}
	if len(none.Tried) != 0 || none.Reason != ReasonNotOnThisPlatform || len(r.asked) != 0 {
		t.Fatalf("Tried = %v, Reason = %q, asked = %v", none.Tried, none.Reason, r.asked)
	}
	if !strings.Contains(err.Error(), "not-on-this-platform") {
		t.Fatalf("message %q", err.Error())
	}
}
