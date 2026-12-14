package tamga

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net/url"
	"strconv"
	"strings"
	"unicode"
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
	maxOfflineLabelBytes   = 64  // fingerprint_meta.scheme and .source
	maxOfflineMachineBytes = 255 // machine.name, .hostname and .platform
	maxOfflineCores        = math.MaxInt32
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
	// A slice, not a map: the first offending id is named, the same one every time.
	for _, e := range []struct {
		name     string
		id       string
		optional bool
	}{
		{"account_id", f.accountID, false}, {"product_id", f.productID, false},
		{"license_id", f.licenseID, true}, {"machine_id", f.machineID, true},
	} {
		if (e.id != "" || !e.optional) && !isCanonicalUUID(e.id) {
			return offlineConfigErr("%s must be a lower-case canonical UUID", e.name)
		}
	}
	// U+0000 is refused because the server cannot store it (a Postgres text
	// column), which would surface as a 500 when the request is imported.
	if n := len(f.fingerprint); n < 1 || n > maxOfflineFingerprint || !utf8.ValidString(f.fingerprint) ||
		strings.ContainsRune(f.fingerprint, 0) {
		return offlineConfigErr("the fingerprint must be 1 to %d bytes of UTF-8 without U+0000", maxOfflineFingerprint)
	}
	if f.scheme == "" {
		return offlineConfigErr("the fingerprint provenance is not usable")
	}
	if raw, err := base64.RawURLEncoding.DecodeString(f.nonce); err != nil || len(raw) != offlineNonceBytes {
		return offlineConfigErr("the nonce must be 32 bytes, base64url without padding")
	}
	return f.validateText()
}

// validateText applies the server's rules for the free-text members: at most
// 64 bytes for the fingerprint labels and the sdk string and 255 for the
// machine members, valid UTF-8, no control, format, line-separator or
// paragraph-separator character (which also rules out bidi overrides and
// zero-width characters), and not whitespace only. The fingerprint is
// deliberately not here: it has only its length rule and no U+0000, the same
// as in online activation.
func (f offlineRequestFields) validateText() error {
	if n := len(f.sdk); n < 1 || n > maxOfflineSDKBytes {
		return offlineConfigErr("the sdk string must be 1 to %d bytes", maxOfflineSDKBytes)
	}
	name, version, ok := strings.Cut(f.sdk, "/")
	if !ok || name == "" || version == "" {
		return offlineConfigErr("the sdk string must be <name>/<version>")
	}
	m := f.machine
	if m.Cores < 0 || m.Memory < 0 || m.Disk < 0 {
		return offlineConfigErr("machine cores, memory and disk cannot be negative")
	}
	if int64(m.Cores) > maxOfflineCores {
		return offlineConfigErr("machine cores cannot exceed %d", maxOfflineCores)
	}
	for _, e := range []struct {
		name, value string
		max         int
	}{
		{"fingerprint_meta.scheme", f.scheme, maxOfflineLabelBytes},
		{"fingerprint_meta.source", f.source, maxOfflineLabelBytes},
		{"machine.name", m.Name, maxOfflineMachineBytes},
		{"machine.hostname", m.Hostname, maxOfflineMachineBytes},
		{"machine.platform", m.Platform, maxOfflineMachineBytes},
		{"sdk", f.sdk, maxOfflineSDKBytes},
	} {
		if err := checkRequestText(e.name, e.value, e.max); err != nil {
			return err
		}
	}
	return nil
}

// checkRequestText rejects an unusable free-text member; "" is the way to leave
// an optional member out and is fine.
func checkRequestText(name, s string, maxBytes int) error {
	if s == "" {
		return nil
	}
	if len(s) > maxBytes {
		return offlineConfigErr("%s must be at most %d bytes", name, maxBytes)
	}
	if !utf8.ValidString(s) {
		return offlineConfigErr("%s must be valid UTF-8", name)
	}
	blank := true
	for _, r := range s {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return offlineConfigErr("%s must not contain control, format or separator characters", name)
		}
		blank = blank && unicode.IsSpace(r)
	}
	if blank {
		return offlineConfigErr("%s must not be whitespace only", name)
	}
	return nil
}

// encode renders the payload JSON by hand, in wire order. encoding/json is not
// used for one reason: it always writes U+2028 and U+2029 as \u2028 and \u2029,
// while serde_json (the server, and so the cross-SDK vectors) writes them raw,
// and the request text must be byte-equal across SDKs because its SHA-256 is the
// request digest the bundle echoes.
func (f offlineRequestFields) encode() ([]byte, error) {
	if err := f.validate(); err != nil {
		return nil, err
	}
	var w requestWriter
	w.b.WriteString(`{"v":` + strconv.Itoa(offlineRequestVersion))
	w.member("kind", string(f.kind))
	w.member("account_id", f.accountID)
	w.member("product_id", f.productID)
	w.nullable("license_id", f.licenseID)
	w.nullable("machine_id", f.machineID)
	w.member("fingerprint", f.fingerprint)
	w.fingerprintMeta(f.scheme, f.source)
	w.machine(f.machine)
	w.member("nonce", f.nonce)
	w.b.WriteString(`,"iat":` + strconv.FormatInt(f.iat, 10))
	w.member("sdk", f.sdk)
	w.b.WriteByte('}')
	return w.b.Bytes(), nil
}

// requestWriter appends the members of the tor1 payload.
type requestWriter struct {
	b bytes.Buffer
}

func (w *requestWriter) member(name, value string) {
	w.b.WriteString(`,"` + name + `":`)
	writeJSONString(&w.b, value)
}

// nullable writes the member as null when value is empty.
func (w *requestWriter) nullable(name, value string) {
	if value == "" {
		w.b.WriteString(`,"` + name + `":null`)
		return
	}
	w.member(name, value)
}

// fingerprintMeta writes {"scheme", "source"?}: the source is left out when the
// fingerprint has none, and "strength" is never sent.
func (w *requestWriter) fingerprintMeta(scheme, source string) {
	w.b.WriteString(`,"fingerprint_meta":{"scheme":`)
	writeJSONString(&w.b, scheme)
	if source != "" {
		w.b.WriteString(`,"source":`)
		writeJSONString(&w.b, source)
	}
	w.b.WriteByte('}')
}

// machine writes the machine object with the members that are set.
func (w *requestWriter) machine(m OfflineMachineInfo) {
	w.b.WriteString(`,"machine":{`)
	first := true
	field := func(name, rendered string) {
		if !first {
			w.b.WriteByte(',')
		}
		first = false
		w.b.WriteString(`"` + name + `":` + rendered)
	}
	for _, e := range []struct{ name, value string }{{"name", m.Name}, {"hostname", m.Hostname}, {"platform", m.Platform}} {
		if e.value != "" {
			var q bytes.Buffer
			writeJSONString(&q, e.value)
			field(e.name, q.String())
		}
	}
	for _, e := range []struct {
		name  string
		value int64
	}{{"cores", int64(m.Cores)}, {"memory", m.Memory}, {"disk", m.Disk}} {
		if e.value != 0 {
			field(e.name, strconv.FormatInt(e.value, 10))
		}
	}
	w.b.WriteByte('}')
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

// offlineRandom is the randomness of the nonces, the state record and the temp
// file names. A variable so a test can make it fail; crypto/rand's own Read
// never reports an error on current Go, but the callers must not depend on that.
var offlineRandom io.Reader = rand.Reader

func newOfflineNonce() (string, error) {
	raw := make([]byte, offlineNonceBytes)
	if _, err := io.ReadFull(offlineRandom, raw); err != nil {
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
	req, err := requestFromText(f.kind, text, f.fingerprint, f.accountID, pageBaseURL)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256([]byte(text))
	return req, hex.EncodeToString(sum[:]), nil
}

// requestFromText rebuilds the OfflineRequest of a stored request text, so a
// request created before a restart can be shown again byte for byte.
func requestFromText(kind OfflineRequestKind, text, fingerprint, accountID, pageBaseURL string) (*OfflineRequest, error) {
	fpSum := sha256.Sum256([]byte(fingerprint))
	req := &OfflineRequest{
		Kind:      kind,
		Text:      text,
		FileName:  "tamga-" + string(kind) + "-" + hex.EncodeToString(fpSum[:4]) + ".req",
		FileBytes: []byte(text + "\n"),
	}
	if pageBaseURL != "" {
		base, err := normalizePageBaseURL(pageBaseURL)
		if err != nil {
			return nil, err
		}
		req.URL = base + "/" + accountID + "/activate#r=" + text
	}
	return req, nil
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
