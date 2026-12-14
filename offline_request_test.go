package tamga

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	f.machine = OfflineMachineInfo{Name: "a\"b\\c\n\t\r\b\f\x01<>&\u2028\u2029é\x7f"}
	got, err := f.encode()
	if err != nil {
		t.Fatal(err)
	}
	want := `"name":"a\"b\\c\n\t\r\b\f\u0001<>&` + "\u2028\u2029é\x7f" + `"`
	if !strings.Contains(string(got), want) {
		t.Fatalf("got %s, want it to contain %s", got, want)
	}
	var back struct {
		Machine struct{ Name string } `json:"machine"`
	}
	if err := json.Unmarshal(got, &back); err != nil || back.Machine.Name != f.machine.Name {
		t.Fatalf("round trip = %q, %v", back.Machine.Name, err)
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
	f := goodFields()
	f.machine.Name = strings.Repeat("x", 1200)
	if _, _, err := finishOfflineRequest(f, ""); !errors.Is(err, ErrOfflineRequestTooLarge) {
		t.Fatalf("err = %v, want ErrOfflineRequestTooLarge", err)
	}
	// Largest text that still fits: binary-search the name length at the edge.
	lo, hi := 0, 1200
	for lo < hi {
		mid := (lo + hi + 1) / 2
		f.machine.Name = strings.Repeat("x", mid)
		if _, _, err := finishOfflineRequest(f, ""); err == nil {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	f.machine.Name = strings.Repeat("x", lo)
	req, _, err := finishOfflineRequest(f, "")
	if err != nil || len(req.Text) > 1536 || len(req.Text) < 1534 {
		t.Fatalf("edge text length = %d, err = %v", len(req.Text), err)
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
