package tamga

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"
)

const (
	testAcct = "01936f3e-0000-7000-8000-00000000a001"
	testProd = "01936f3e-0000-7000-8000-00000000d001"
	testLic  = "01936f3e-0000-7000-8000-00000000b001"
	testMach = "01936f3e-0000-7000-8000-00000000e001"
)

func goodFields() offlineRequestFields {
	return offlineRequestFields{
		kind:        OfflineActivate,
		accountID:   testAcct,
		productID:   testProd,
		fingerprint: "ab12",
		scheme:      "tamga-hw-v1",
		source:      "boot-disk-serial",
		nonce:       base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)),
		iat:         1_800_000_000,
		sdk:         "tamga-go/0.0.0",
	}
}

func TestEncodeOfflineRequest_ExactBytesAndMemberOrder(t *testing.T) {
	f := goodFields()
	f.machine = OfflineMachineInfo{Name: "n", Hostname: "h", Platform: "linux", Cores: 4, Memory: 16384, Disk: 512000}
	got, err := f.encode()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"v":1,"kind":"activate","account_id":"` + testAcct + `","product_id":"` + testProd +
		`","license_id":null,"machine_id":null,"fingerprint":"ab12",` +
		`"fingerprint_meta":{"scheme":"tamga-hw-v1","source":"boot-disk-serial"},` +
		`"machine":{"name":"n","hostname":"h","platform":"linux","cores":4,"memory":16384,"disk":512000},` +
		`"nonce":"` + f.nonce + `","iat":1800000000,"sdk":"tamga-go/0.0.0"}`
	if string(got) != want {
		t.Fatalf("payload\n got %s\nwant %s", got, want)
	}
	if !json.Valid(got) {
		t.Fatal("not valid JSON")
	}
}

func TestEncodeOfflineRequest_OptionalMembers(t *testing.T) {
	f := goodFields()
	f.licenseID, f.machineID = testLic, testMach
	f.scheme, f.source = "custom", ""
	f.kind = OfflineRenew
	got, err := f.encode()
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	for _, want := range []string{
		`"kind":"renew"`, `"license_id":"` + testLic + `"`, `"machine_id":"` + testMach + `"`,
		`"fingerprint_meta":{"scheme":"custom"}`, `"machine":{}`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("payload %s lacks %s", s, want)
		}
	}
}

func TestEncodeOfflineRequest_StringEscapingMatchesSerde(t *testing.T) {
	f := goodFields()
	// The fingerprint is the one member with no character rule, so it carries
	// every character the escaper has to handle.
	f.fingerprint = "a\"b\\c\n\t\r\b\f\x01<>&\u2028\u2029é\x7f"
	got, err := f.encode()
	if err != nil {
		t.Fatal(err)
	}
	want := `"fingerprint":"a\"b\\c\n\t\r\b\f\u0001<>&` + "\u2028\u2029é\x7f" + `"`
	if !strings.Contains(string(got), want) {
		t.Fatalf("got %s, want it to contain %s", got, want)
	}
	var back struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.Unmarshal(got, &back); err != nil || back.Fingerprint != f.fingerprint {
		t.Fatalf("round trip = %q, %v", back.Fingerprint, err)
	}
}

func TestEncodeOfflineRequest_RejectsBadInput(t *testing.T) {
	cases := map[string]func(*offlineRequestFields){
		"invalid UTF-8":       func(f *offlineRequestFields) { f.machine.Name = "\xff" },
		"negative cores":      func(f *offlineRequestFields) { f.machine.Cores = -1 },
		"negative memory":     func(f *offlineRequestFields) { f.machine.Memory = -1 },
		"negative disk":       func(f *offlineRequestFields) { f.machine.Disk = -1 },
		"empty fingerprint":   func(f *offlineRequestFields) { f.fingerprint = "" },
		"long fingerprint":    func(f *offlineRequestFields) { f.fingerprint = strings.Repeat("a", 256) },
		"bad account id":      func(f *offlineRequestFields) { f.accountID = "nope" },
		"upper-case product":  func(f *offlineRequestFields) { f.productID = strings.ToUpper(testProd) },
		"bad license id":      func(f *offlineRequestFields) { f.licenseID = "x" },
		"bad machine id":      func(f *offlineRequestFields) { f.machineID = "x" },
		"short nonce":         func(f *offlineRequestFields) { f.nonce = "AAAA" },
		"long sdk":            func(f *offlineRequestFields) { f.sdk = strings.Repeat("s", 65) },
		"empty scheme":        func(f *offlineRequestFields) { f.scheme = "" },
		"unknown kind":        func(f *offlineRequestFields) { f.kind = "bogus" },
		"renew without ids":   func(f *offlineRequestFields) { f.kind = OfflineRenew },
		"deactivate no ids":   func(f *offlineRequestFields) { f.kind = OfflineDeactivate },
		"activate w/ machine": func(f *offlineRequestFields) { f.machineID = testMach },
		"invalid scheme text": func(f *offlineRequestFields) { f.scheme = "a\xff" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := goodFields()
			mutate(&f)
			if _, err := f.encode(); !errors.Is(err, ErrOfflineConfig) {
				t.Fatalf("err = %v, want ErrOfflineConfig", err)
			}
		})
	}
}

func TestFinishOfflineRequest_TextDigestFileAndURL(t *testing.T) {
	f := goodFields()
	req, digest, err := finishOfflineRequest(f, "https://console.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := f.encode()
	wantText := "tor1." + base64.RawURLEncoding.EncodeToString(payload)
	if req.Text != wantText {
		t.Fatalf("text = %s", req.Text)
	}
	sum := sha256.Sum256([]byte(wantText))
	if digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("digest = %s", digest)
	}
	fpSum := sha256.Sum256([]byte(f.fingerprint))
	if want := "tamga-activate-" + hex.EncodeToString(fpSum[:4]) + ".req"; req.FileName != want {
		t.Fatalf("file name = %s, want %s", req.FileName, want)
	}
	if string(req.FileBytes) != wantText+"\n" {
		t.Fatalf("file bytes = %q", req.FileBytes)
	}
	if want := "https://console.example.com/" + testAcct + "/activate#r=" + wantText; req.URL != want {
		t.Fatalf("url = %s", req.URL)
	}
	if req.Kind != OfflineActivate {
		t.Fatalf("kind = %s", req.Kind)
	}
	noURL, _, err := finishOfflineRequest(f, "")
	if err != nil || noURL.URL != "" {
		t.Fatalf("no page base: url = %q, err = %v", noURL.URL, err)
	}
}

func TestFinishOfflineRequest_SizeLimit(t *testing.T) {
	// Every member at its own limit is over the 1536-byte cap: the cap is the
	// only thing that stops the sum.
	f := goodFields()
	f.fingerprint = strings.Repeat("a", 255)
	f.machine = OfflineMachineInfo{
		Name: strings.Repeat("x", 255), Hostname: strings.Repeat("x", 255), Platform: strings.Repeat("x", 255),
	}
	if _, _, err := finishOfflineRequest(f, ""); !errors.Is(err, ErrOfflineRequestTooLarge) {
		t.Fatalf("err = %v, want ErrOfflineRequestTooLarge", err)
	}
	// Largest text that still fits: binary-search the name length at the edge.
	// A fingerprint of control characters (six bytes each once escaped) puts
	// the edge inside the name's own 255-byte range.
	f = goodFields()
	f.fingerprint = strings.Repeat("\x01", 60)
	f.machine.Hostname = strings.Repeat("x", 255)
	lo, hi := 0, 255
	for lo < hi {
		mid := (lo + hi + 1) / 2
		f.machine.Name = strings.Repeat("x", mid)
		if _, _, err := finishOfflineRequest(f, ""); err == nil {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	if lo == 0 || lo == 255 {
		t.Fatalf("the edge search ended at %d: the test no longer straddles the cap", lo)
	}
	f.machine.Name = strings.Repeat("x", lo)
	req, _, err := finishOfflineRequest(f, "")
	if err != nil || len(req.Text) > 1536 || len(req.Text) < 1534 {
		t.Fatalf("edge text length = %d, err = %v", len(req.Text), err)
	}
	f.machine.Name = strings.Repeat("x", lo+1)
	if _, _, err = finishOfflineRequest(f, ""); !errors.Is(err, ErrOfflineRequestTooLarge) {
		t.Fatalf("one byte over the edge: err = %v, want ErrOfflineRequestTooLarge", err)
	}
}

func TestFinishOfflineRequest_RejectsBadPageBaseURL(t *testing.T) {
	for _, base := range []string{"console.example.com", "ftp://x", "https://x/?a=1", "https://x/#f", "https://", "https://u:p@x"} {
		if _, _, err := finishOfflineRequest(goodFields(), base); !errors.Is(err, ErrOfflineConfig) {
			t.Errorf("base %q: err = %v, want ErrOfflineConfig", base, err)
		}
	}
	req, _, err := finishOfflineRequest(goodFields(), "https://x.example/app")
	if err != nil || !strings.HasPrefix(req.URL, "https://x.example/app/"+testAcct+"/activate#r=tor1.") {
		t.Fatalf("path base: %v %v", req, err)
	}
}

func TestNewOfflineNonce_IsRandom32Bytes(t *testing.T) {
	a, err := newOfflineNonce()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newOfflineNonce()
	raw, err := base64.RawURLEncoding.DecodeString(a)
	if err != nil || len(raw) != 32 || a == b {
		t.Fatalf("nonce = %q (%d bytes, err %v), second %q", a, len(raw), err, b)
	}
}

func TestOfflineRequestValidate_NamesTheSameIDEveryTime(t *testing.T) {
	for i := 0; i < 50; i++ {
		f := goodFields()
		f.accountID, f.productID = "bad", "bad"
		_, err := f.encode()
		if err == nil || !strings.Contains(err.Error(), "account_id") {
			t.Fatalf("run %d: err = %v, want it to name account_id first", i, err)
		}
	}
}

func TestEncodeOfflineRequest_TextMemberRules(t *testing.T) {
	bad := map[string]string{
		"control":             "a\x01b",
		"newline":             "a\nb",
		"tab":                 "a\tb",
		"DEL":                 "a\x7fb",
		"bidi override":       "a\u202eb",
		"zero width space":    "a\u200bb",
		"BOM":                 "\ufeffa",
		"line separator":      "a\u2028b",
		"paragraph separator": "a\u2029b",
		"whitespace only":     "   ",
		"unicode space only":  "\u00a0\u3000",
		"invalid UTF-8":       "\xff",
	}
	members := map[string]func(*offlineRequestFields, string){
		"name":     func(f *offlineRequestFields, v string) { f.machine.Name = v },
		"hostname": func(f *offlineRequestFields, v string) { f.machine.Hostname = v },
		"platform": func(f *offlineRequestFields, v string) { f.machine.Platform = v },
	}
	for mname, set := range members {
		for bname, v := range bad {
			f := goodFields()
			set(&f, v)
			if _, err := f.encode(); !errors.Is(err, ErrOfflineConfig) {
				t.Errorf("machine.%s with %s: err = %v, want ErrOfflineConfig", mname, bname, err)
			}
		}
		f := goodFields()
		set(&f, "Büro-PC 01 \u00e9\u4e2d")
		if _, err := f.encode(); err != nil {
			t.Errorf("machine.%s with ordinary Unicode refused: %v", mname, err)
		}
	}
	for _, sdk := range []string{"tamga-go", "/1.0", "tamga-go/", "", "tamga go/1\n", "tamga-go/1\u200b"} {
		f := goodFields()
		f.sdk = sdk
		if _, err := f.encode(); !errors.Is(err, ErrOfflineConfig) {
			t.Errorf("sdk %q: err = %v", sdk, err)
		}
	}
	// The fingerprint has only its length rule.
	f := goodFields()
	f.fingerprint = strings.Repeat("\u200b", 80) // 240 bytes
	if _, err := f.encode(); err != nil {
		t.Errorf("a fingerprint with format characters must pass: %v", err)
	}
	f.fingerprint = strings.Repeat("a", 256)
	if _, err := f.encode(); !errors.Is(err, ErrOfflineConfig) {
		t.Errorf("a 256-byte fingerprint: %v", err)
	}
}

// A46: the builder refuses locally what the server would refuse at import, one
// test per rule, with the boundary value accepted.

func mustEncode(t *testing.T, f offlineRequestFields) {
	t.Helper()
	if _, err := f.encode(); err != nil {
		t.Fatalf("a value at the limit must be accepted: %v", err)
	}
}

func mustRefuse(t *testing.T, f offlineRequestFields, what string) {
	t.Helper()
	if _, err := f.encode(); !errors.Is(err, ErrOfflineConfig) {
		t.Fatalf("%s: err = %v, want ErrOfflineConfig", what, err)
	}
}

func TestEncodeOfflineRequest_FingerprintWithNULIsRefused(t *testing.T) {
	f := goodFields()
	f.fingerprint = "ab\x00cd"
	mustRefuse(t, f, "a fingerprint with U+0000")
	f.fingerprint = "ab\u0001cd" // every other character stays allowed
	mustEncode(t, f)
}

func TestEncodeOfflineRequest_MachineTextOver255BytesIsRefused(t *testing.T) {
	members := map[string]func(*offlineRequestFields, string){
		"name":     func(f *offlineRequestFields, v string) { f.machine.Name = v },
		"hostname": func(f *offlineRequestFields, v string) { f.machine.Hostname = v },
		"platform": func(f *offlineRequestFields, v string) { f.machine.Platform = v },
	}
	for name, set := range members {
		t.Run(name, func(t *testing.T) {
			f := goodFields()
			set(&f, strings.Repeat("a", 255))
			mustEncode(t, f)
			set(&f, strings.Repeat("a", 256))
			mustRefuse(t, f, name+" of 256 bytes")
			set(&f, strings.Repeat("\u00e9", 128)) // 256 bytes, 128 characters: bytes count, not characters
			mustRefuse(t, f, name+" of 256 bytes in 128 characters")
		})
	}
}

func TestEncodeOfflineRequest_FingerprintMetaLabelOver64BytesIsRefused(t *testing.T) {
	members := map[string]func(*offlineRequestFields, string){
		"scheme": func(f *offlineRequestFields, v string) { f.scheme = v },
		"source": func(f *offlineRequestFields, v string) { f.source = v },
	}
	for name, set := range members {
		t.Run(name, func(t *testing.T) {
			f := goodFields()
			set(&f, strings.Repeat("a", 64))
			mustEncode(t, f)
			set(&f, strings.Repeat("a", 65))
			mustRefuse(t, f, name+" of 65 bytes")
		})
	}
}

func TestEncodeOfflineRequest_FingerprintMetaLabelWithControlOrFormatCharIsRefused(t *testing.T) {
	bad := map[string]string{
		"control":             "a\x01b",
		"newline":             "a\nb",
		"DEL":                 "a\x7fb",
		"bidi override":       "a\u202eb",
		"zero width space":    "a\u200bb",
		"BOM":                 "\ufeffa",
		"line separator":      "a\u2028b",
		"paragraph separator": "a\u2029b",
		"whitespace only":     "  ",
	}
	members := map[string]func(*offlineRequestFields, string){
		"scheme": func(f *offlineRequestFields, v string) { f.scheme = v },
		"source": func(f *offlineRequestFields, v string) { f.source = v },
	}
	for name, set := range members {
		for what, v := range bad {
			f := goodFields()
			set(&f, v)
			mustRefuse(t, f, name+" with "+what)
		}
		f := goodFields()
		set(&f, "tamga-hw-v1 \u00e9")
		mustEncode(t, f)
	}
}

func TestEncodeOfflineRequest_CoresOverInt32MaxIsRefused(t *testing.T) {
	if strconv.IntSize < 64 {
		t.Skip("int cannot exceed the i32 maximum on this platform")
	}
	f := goodFields()
	f.machine.Cores = math.MaxInt32
	mustEncode(t, f)
	over := int64(math.MaxInt32) + 1
	f.machine.Cores = int(over)
	mustRefuse(t, f, "cores above the i32 maximum")
}
