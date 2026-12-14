package tamga

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// OfflineRequestKind says what an offline request asks the server for.
type OfflineRequestKind string

// The three request kinds of the tor1 format.
const (
	// OfflineActivate asks for a bundle that activates this machine (a new seat,
	// or the same machine adopted again).
	OfflineActivate OfflineRequestKind = "activate"
	// OfflineRenew asks for a fresh bundle for the machine that holds one.
	OfflineRenew OfflineRequestKind = "renew"
	// OfflineDeactivate hands the machine's seat back. Build it with
	// OfflineActivator.CreateDeactivationReceipt, never CreateRequest.
	OfflineDeactivate OfflineRequestKind = "deactivate"
)

const (
	offlineRequestPrefix   = "tor1."
	maxOfflineRequestBytes = 1536
	offlineNonceBytes      = 32
	maxOfflineFingerprint  = 255
	maxOfflineSDKBytes     = 64
	offlineRequestVersion  = 1
)

// OfflineMachineInfo is the optional description of this machine the console
// shows next to the seat. Every member is optional; a zero value is left out
// of the request. Memory and Disk are megabytes, like the online API.
type OfflineMachineInfo struct {
	Name     string
	Hostname string
	Platform string
	Cores    int
	Memory   int64
	Disk     int64
}

// OfflineRequest is a built tor1 request, ready to be shown or saved.
type OfflineRequest struct {
	// Kind is what the request asks for.
	Kind OfflineRequestKind
	// Text is the request: "tor1." plus base64url of the payload, at most
	// 1536 bytes. Its SHA-256 is the request digest the bundle echoes.
	Text string
	// FileName is "tamga-<kind>-<first 8 hex of SHA-256(fingerprint)>.req".
	FileName string
	// URL opens the offline activation page with the request in the URL
	// fragment (which browsers never send to a server). Empty unless the
	// activator has a PageBaseURL.
	URL string
	// FileBytes is Text plus one newline: the content of the .req file.
	FileBytes []byte
}

// offlineRequestFields is the tor1 payload before encoding. The server parses
// by name but this SDK writes the members in the wire order of the spec, so
// the output is byte-stable.
type offlineRequestFields struct {
	kind        OfflineRequestKind
	accountID   string
	productID   string
	licenseID   string // "" encodes null
	machineID   string // "" encodes null
	fingerprint string
	scheme      string
	source      string // "" omits the member (a "custom" fingerprint has none)
	nonce       string
	sdk         string
	machine     OfflineMachineInfo
	iat         int64
}

func offlineConfigErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrOfflineConfig, fmt.Sprintf(format, args...))
}

func (f offlineRequestFields) validate() error {
	switch f.kind {
	case OfflineActivate:
		if f.machineID != "" {
			return offlineConfigErr("an activate request carries no machine_id")
		}
	case OfflineRenew, OfflineDeactivate:
		if f.licenseID == "" || f.machineID == "" {
			return offlineConfigErr("a %s request needs license_id and machine_id", f.kind)
		}
	default:
		return offlineConfigErr("unknown request kind %q", f.kind)
	}
	for name, id := range map[string]string{"account_id": f.accountID, "product_id": f.productID} {
		if !isCanonicalUUID(id) {
			return offlineConfigErr("%s must be a lower-case canonical UUID", name)
		}
	}
	for name, id := range map[string]string{"license_id": f.licenseID, "machine_id": f.machineID} {
		if id != "" && !isCanonicalUUID(id) {
			return offlineConfigErr("%s must be a lower-case canonical UUID", name)
		}
	}
	if n := len(f.fingerprint); n < 1 || n > maxOfflineFingerprint || !utf8.ValidString(f.fingerprint) {
		return offlineConfigErr("the fingerprint must be 1 to %d bytes of UTF-8", maxOfflineFingerprint)
	}
	if f.scheme == "" || !utf8.ValidString(f.scheme) || !utf8.ValidString(f.source) {
		return offlineConfigErr("the fingerprint provenance is not usable")
	}
	if raw, err := base64.RawURLEncoding.DecodeString(f.nonce); err != nil || len(raw) != offlineNonceBytes {
		return offlineConfigErr("the nonce must be 32 bytes, base64url without padding")
	}
	if n := len(f.sdk); n < 1 || n > maxOfflineSDKBytes {
		return offlineConfigErr("the sdk string must be 1 to %d bytes", maxOfflineSDKBytes)
	}
	m := f.machine
	if m.Cores < 0 || m.Memory < 0 || m.Disk < 0 {
		return offlineConfigErr("machine cores, memory and disk cannot be negative")
	}
	for _, s := range []string{m.Name, m.Hostname, m.Platform} {
		if !utf8.ValidString(s) {
			return offlineConfigErr("machine strings must be valid UTF-8")
		}
	}
	return nil
}

// encode renders the payload JSON by hand, in wire order: encoding/json would
// sort nothing here but also escapes U+2028 and has no member-omission rule
// matching the spec, and the bytes must equal what another SDK produces.
func (f offlineRequestFields) encode() ([]byte, error) {
	if err := f.validate(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString(`{"v":` + strconv.Itoa(offlineRequestVersion))
	member := func(name, value string) {
		b.WriteString(`,"` + name + `":`)
		writeJSONString(&b, value)
	}
	nullable := func(name, value string) {
		if value == "" {
			b.WriteString(`,"` + name + `":null`)
			return
		}
		member(name, value)
	}
	member("kind", string(f.kind))
	member("account_id", f.accountID)
	member("product_id", f.productID)
	nullable("license_id", f.licenseID)
	nullable("machine_id", f.machineID)
	member("fingerprint", f.fingerprint)
	b.WriteString(`,"fingerprint_meta":{"scheme":`)
	writeJSONString(&b, f.scheme)
	if f.source != "" {
		b.WriteString(`,"source":`)
		writeJSONString(&b, f.source)
	}
	b.WriteString(`},"machine":{`)
	first := true
	field := func(name string, write func()) {
		if !first {
			b.WriteByte(',')
		}
		first = false
		b.WriteString(`"` + name + `":`)
		write()
	}
	str := func(name, v string) {
		if v != "" {
			field(name, func() { writeJSONString(&b, v) })
		}
	}
	num := func(name string, v int64) {
		if v != 0 {
			field(name, func() { b.WriteString(strconv.FormatInt(v, 10)) })
		}
	}
	str("name", f.machine.Name)
	str("hostname", f.machine.Hostname)
	str("platform", f.machine.Platform)
	num("cores", int64(f.machine.Cores))
	num("memory", f.machine.Memory)
	num("disk", f.machine.Disk)
	b.WriteByte('}')
	member("nonce", f.nonce)
	b.WriteString(`,"iat":` + strconv.FormatInt(f.iat, 10))
	member("sdk", f.sdk)
	b.WriteByte('}')
	return b.Bytes(), nil
}

// writeJSONString writes s as a JSON string the way serde_json does: only the
// quote, the backslash and the C0 controls are escaped.
func writeJSONString(b *bytes.Buffer, s string) {
	const hexDigits = "0123456789abcdef"
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			b.WriteString(`\"`)
		case c == '\\':
			b.WriteString(`\\`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c == '\b':
			b.WriteString(`\b`)
		case c == '\f':
			b.WriteString(`\f`)
		case c < 0x20:
			b.WriteString(`\u00` + string(hexDigits[c>>4]) + string(hexDigits[c&0xf]))
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
}

func isCanonicalUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

func newOfflineNonce() (string, error) {
	raw := make([]byte, offlineNonceBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("tamga: offline request nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// finishOfflineRequest encodes f into the tor1 text and returns the request
// with its lower-case hex SHA-256 digest.
func finishOfflineRequest(f offlineRequestFields, pageBaseURL string) (*OfflineRequest, string, error) {
	payload, err := f.encode()
	if err != nil {
		return nil, "", err
	}
	text := offlineRequestPrefix + base64.RawURLEncoding.EncodeToString(payload)
	if len(text) > maxOfflineRequestBytes {
		return nil, "", fmt.Errorf("%w: %d bytes", ErrOfflineRequestTooLarge, len(text))
	}
	fpSum := sha256.Sum256([]byte(f.fingerprint))
	req := &OfflineRequest{
		Kind:      f.kind,
		Text:      text,
		FileName:  "tamga-" + string(f.kind) + "-" + hex.EncodeToString(fpSum[:4]) + ".req",
		FileBytes: []byte(text + "\n"),
	}
	if pageBaseURL != "" {
		base, err := normalizePageBaseURL(pageBaseURL)
		if err != nil {
			return nil, "", err
		}
		req.URL = base + "/" + f.accountID + "/activate#r=" + text
	}
	sum := sha256.Sum256([]byte(text))
	return req, hex.EncodeToString(sum[:]), nil
}

// normalizePageBaseURL checks the page base URL and drops a trailing slash.
func normalizePageBaseURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(raw, "?#") {
		return "", offlineConfigErr("PageBaseURL must be an http(s) URL without credentials, query or fragment")
	}
	return strings.TrimRight(raw, "/"), nil
}
