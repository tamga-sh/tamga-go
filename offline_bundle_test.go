package tamga_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	tamga "github.com/tamga-sh/tamga-go"
	"github.com/tamga-sh/tamga-go/tamgatest"
)

func TestOffline_SignedButMalformedPayloads(t *testing.T) {
	cases := map[string]struct {
		edit func(map[string]any)
		want error
	}{
		"wrong type":    {func(p map[string]any) { p["data"].(map[string]any)["type"] = "licenses" }, tamga.ErrOfflineBundleInvalid},
		"deactivate":    {func(p map[string]any) { attrs(p)["kind"] = "deactivate" }, tamga.ErrOfflineBundleInvalid},
		"id is not jti": {func(p map[string]any) { p["data"].(map[string]any)["id"] = "other" }, tamga.ErrOfflineBundleInvalid},
		"no meta":       {func(p map[string]any) { delete(p, "meta") }, tamga.ErrOfflineBundleInvalid},
		"no machine":    {func(p map[string]any) { attrs(p)["machine_file"] = "" }, tamga.ErrOfflineBundleInvalid},
		"no nonce":      {func(p map[string]any) { delete(attrs(p), "request_nonce") }, tamga.ErrOfflineBundleInvalid},
		"exp dropped":   {func(p map[string]any) { delete(p["meta"].(map[string]any), "exp") }, tamga.ErrOfflineBundleInvalid},
		"exp changed":   {func(p map[string]any) { p["meta"].(map[string]any)["exp"] = float64(t0 + 5) }, tamga.ErrOfflineBundleInvalid},
		"machine id":    {func(p map[string]any) { attrs(p)["machine_id"] = otherUUID }, tamga.ErrOfflineBundleInvalid},
		"license id":    {func(p map[string]any) { attrs(p)["license_id"] = otherUUID }, tamga.ErrOfflineBundleInvalid},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			req := h.request(tamga.OfflineActivate)
			_, err := h.act.ImportBundle(h.mutate(h.bundle(req), c.edit))
			wantErr(t, err, c.want)
			if st, _ := h.act.Status(); st.State != tamga.OfflinePending {
				t.Fatalf("state after refusal = %+v", st)
			}
		})
	}
	t.Run("unknown members are tolerated", func(t *testing.T) {
		h := newHarness(t)
		req := h.request(tamga.OfflineActivate)
		b := h.mutate(h.bundle(req), func(p map[string]any) { p["extra"] = 1; attrs(p)["future"] = "x" })
		if _, err := h.act.ImportBundle(b); err != nil {
			t.Fatal(err)
		}
	})
}

func TestOffline_UnauthenticatedBundlesAreOneError(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	good := h.bundle(req)
	stranger := mustKey(t)
	foreign, err := stranger.BuildOfflineBundle(tamgatest.OfflineBundleSpec{Request: req.Text, Claims: tamgatest.Claims{IssuedAt: time.Unix(t0, 0)}})
	if err != nil {
		t.Fatal(err)
	}
	enc, sig := envelopeParts(t, good)
	wrongCtx, _ := h.key.Sign([]byte(enc), tamgatest.ContextLicenseFile)
	overOther, _ := h.key.Sign([]byte(enc+"A"), tamgatest.ContextOfflineBundle)
	b64 := base64.StdEncoding.EncodeToString
	wrap := func(enc, sig, alg string) string {
		s, err := tamgatest.WrapOfflineBundle(enc, sig, alg)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	badSig := []byte(sig)
	badSigRaw, _ := base64.StdEncoding.DecodeString(string(badSig))
	badSigRaw[100] ^= 1
	cases := map[string]string{
		"foreign key":        foreign,
		"wrong context":      wrap(enc, b64(wrongCtx), "base64+ml-dsa-87"),
		"signature of other": wrap(enc, b64(overOther), "base64+ml-dsa-87"),
		"flipped bit":        wrap(enc, b64(badSigRaw), "base64+ml-dsa-87"),
		"short signature":    wrap(enc, b64(badSigRaw[:100]), "base64+ml-dsa-87"),
		"not base64 sig":     wrap(enc, "!!!", "base64+ml-dsa-87"),
		"empty signature":    wrap(enc, "", "base64+ml-dsa-87"),
	}
	var first string
	for name, b := range cases {
		_, err := h.act.ImportBundle(b)
		wantErr(t, err, tamga.ErrOfflineBundleInvalid)
		if name == "foreign key" || name == "wrong context" || name == "flipped bit" {
			if first == "" {
				first = err.Error()
			} else if err.Error() != first {
				t.Errorf("%s gave %q, others gave %q: the verdicts must not differ", name, err.Error(), first)
			}
		}
	}
}

func TestOffline_NothingInsideAnUnsignedBundleIsInspected(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	// A payload that would be ErrInvalidPayload if it were looked at, with no signature.
	enc := base64.StdEncoding.EncodeToString([]byte(`{"data":{"type":"x"},"meta":null}`))
	b, _ := tamgatest.WrapOfflineBundle(enc, "", "base64+ml-dsa-87")
	_, err := h.act.ImportBundle(b)
	wantErr(t, err, tamga.ErrOfflineBundleInvalid)
	if errors.Is(err, tamga.ErrInvalidPayload) || errors.Is(err, tamga.ErrMissingClaims) {
		t.Fatalf("the payload was inspected before the signature: %v", err)
	}
	_ = req
}

func TestOffline_MalformedEnvelopes(t *testing.T) {
	h := newHarness(t)
	h.request(tamga.OfflineActivate)
	good := h.bundle(h.request(tamga.OfflineActivate))
	enc, sig := envelopeParts(t, good)
	pem := func(body string) string {
		return "-----BEGIN TAMGA OFFLINE BUNDLE-----\n" + body + "\n-----END TAMGA OFFLINE BUNDLE-----\n"
	}
	jsn := func(s string) string { return pem(base64.StdEncoding.EncodeToString([]byte(s))) }
	wrongAlg, _ := tamgatest.WrapOfflineBundle(enc, sig, "aes-256-gcm+ml-dsa-87")
	v2Alg, _ := tamgatest.WrapOfflineBundle(enc, sig, "base64+ml-dsa-87+v2")
	cases := map[string]string{
		"empty":           "",
		"garbage":         "hello",
		"licence markers": strings.ReplaceAll(strings.ReplaceAll(good, "TAMGA OFFLINE BUNDLE", "LICENSE FILE"), "  ", " "),
		"no footer":       strings.Split(good, "-----END")[0],
		"body not base64": pem("%%%%"),
		"body not json":   jsn("not json"),
		"unknown member":  jsn(`{"enc":"a","sig":"b","alg":"base64+ml-dsa-87","x":1}`),
		"trailing data":   jsn(`{"enc":"a","sig":"b","alg":"base64+ml-dsa-87"} {}`),
		"missing alg":     jsn(`{"enc":"a","sig":"b"}`),
		"encrypted alg":   wrongAlg,
		"v2 alg":          v2Alg,
		"oversized":       pem(strings.Repeat("A", 2<<20)),
	}
	for name, b := range cases {
		_, err := h.act.ImportBundle(b)
		if !errors.Is(err, tamga.ErrOfflineBundleInvalid) {
			t.Errorf("%s: err = %v, want ErrOfflineBundleInvalid", name, err)
		}
	}
	if _, err := h.act.ImportBundle("  \n" + good + "\n  "); errors.Is(err, tamga.ErrOfflineBundleInvalid) {
		t.Fatalf("surrounding whitespace rejected: %v", err)
	}
}

func TestOffline_EverythingBeforeTheSignatureIsOneOpaqueError(t *testing.T) {
	h := newHarness(t)
	good := h.bundle(h.request(tamga.OfflineActivate))
	enc, sig := envelopeParts(t, good)
	sigRaw, _ := base64.StdEncoding.DecodeString(sig)
	flipped := bytes.Clone(sigRaw)
	flipped[7] ^= 1
	wrap := func(enc, sig, alg string) string {
		s, _ := tamgatest.WrapOfflineBundle(enc, sig, alg)
		return s
	}
	pem := func(body string) string {
		return "-----BEGIN TAMGA OFFLINE BUNDLE-----\n" + body + "\n-----END TAMGA OFFLINE BUNDLE-----\n"
	}
	stranger, _ := mustKey(t).BuildOfflineBundle(tamgatest.OfflineBundleSpec{RequestNonce: "n", RequestDigest: "d"})
	cases := map[string]string{
		"empty":         "",
		"no markers":    "hello",
		"not base64":    pem("%%%%"),
		"not json":      pem(base64.StdEncoding.EncodeToString([]byte("x"))),
		"trailing":      pem(base64.StdEncoding.EncodeToString([]byte(`{"enc":"a","sig":"b","alg":"base64+ml-dsa-87"} 1`))),
		"oversized":     pem(strings.Repeat("A", 2<<20)),
		"wrong alg":     wrap(enc, sig, "aes-256-gcm+ml-dsa-87"),
		"short sig":     wrap(enc, base64.StdEncoding.EncodeToString(sigRaw[:9]), "base64+ml-dsa-87"),
		"sig not b64":   wrap(enc, "%%", "base64+ml-dsa-87"),
		"bad signature": wrap(enc, base64.StdEncoding.EncodeToString(flipped), "base64+ml-dsa-87"),
		"foreign key":   stranger,
	}
	for name, b := range cases {
		_, err := h.act.ImportBundle(b)
		if !errors.Is(err, tamga.ErrOfflineBundleInvalid) || err.Error() != tamga.ErrOfflineBundleInvalid.Error() {
			t.Errorf("%s: err = %q, want exactly the fixed ErrOfflineBundleInvalid message", name, err)
		}
	}
}

func TestOffline_EnvelopeAndPayloadToleranceForNewMembers(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	enc, sig := envelopeParts(t, h.bundle(req))
	raw, _ := json.Marshal(map[string]any{"enc": enc, "sig": sig, "alg": "base64+ml-dsa-87", "added_by_a_newer_server": 1})
	b := "-----BEGIN TAMGA OFFLINE BUNDLE-----\n" + base64.StdEncoding.EncodeToString(raw) + "\n-----END TAMGA OFFLINE BUNDLE-----\n"
	if _, err := h.act.ImportBundle(b); err != nil {
		t.Fatalf("an envelope with an unknown member: %v", err)
	}
}

// meta.exp and the machine file agree here, so only the shape rule
// "exp is after iat" can refuse the bundle (the A8 agreement check cannot).
func TestOffline_AnExpiryNotAfterTheIssueTimeIsAShapeError(t *testing.T) {
	for name, exp := range map[string]int64{"equal": t0, "before": t0 - 10} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			req := h.request(tamga.OfflineActivate)
			b := h.bundle(req, func(s *tamgatest.OfflineBundleSpec) {
				s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0, 0), ExpiresAt: time.Unix(exp, 0)}
			})
			_, err := h.act.ImportBundle(b)
			wantErr(t, err, tamga.ErrOfflineBundleInvalid)
			if !strings.Contains(err.Error(), "does not expire after") {
				t.Fatalf("a different rule fired: %v", err)
			}
		})
	}
}

// A29: what is stored is the signed enc and sig re-armoured, not the imported
// text, so unsigned padding (extra envelope members, blank lines) cannot grow
// the sealed record toward its size cap.
func TestOffline_TheInstalledBundleIsStoredCanonically(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	good := h.bundle(req)
	body := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(good), "-----BEGIN TAMGA OFFLINE BUNDLE-----"), "-----END TAMGA OFFLINE BUNDLE-----"))
	envJSON, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		t.Fatal(err)
	}
	var env map[string]any
	if err = json.Unmarshal(envJSON, &env); err != nil {
		t.Fatal(err)
	}
	env["padding"] = strings.Repeat("x", 400_000)
	padded, _ := json.Marshal(env)
	text := "\n\n-----BEGIN TAMGA OFFLINE BUNDLE-----\n" + base64.StdEncoding.EncodeToString(padded) +
		"\n-----END TAMGA OFFLINE BUNDLE-----\n\n\n"
	if _, err = h.act.ImportBundle(text); err != nil {
		t.Fatal(err)
	}
	var stored string
	tamga.RewriteOfflineState(t, h.act, func(m map[string]any) { stored = m["installed"].(map[string]any)["bundle"].(string) })
	if len(stored) > len(good)+16 || strings.Contains(stored, "padding") {
		t.Fatalf("stored %d bytes for a %d-byte canonical bundle", len(stored), len(good))
	}
	if _, err = h.other().VerifyInstalled(); err != nil {
		t.Fatalf("the canonical copy must verify: %v", err)
	}
}

// A37: after a valid signature, an unknown kind or another account or product
// is OFFLINE_BUNDLE_INVALID; the more specific error may stay if it is also
// matched by errors.Is(err, ErrOfflineBundleInvalid).
func TestOffline_APayloadForAnotherAccountProductOrKindIsABundleError(t *testing.T) {
	cases := map[string]struct {
		mod      func(*tamgatest.OfflineBundleSpec)
		specific error
	}{
		"account": {func(s *tamgatest.OfflineBundleSpec) { s.AccountID = otherUUID }, tamga.ErrInvalidPayload},
		"product": {func(s *tamgatest.OfflineBundleSpec) { s.ProductID = otherUUID }, tamga.ErrProductMismatch},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			_, err := h.act.ImportBundle(h.bundle(h.request(tamga.OfflineActivate), c.mod))
			wantErr(t, err, tamga.ErrOfflineBundleInvalid)
			wantErr(t, err, c.specific)
		})
	}
	t.Run("kind", func(t *testing.T) {
		h := newHarness(t)
		b := h.mutate(h.bundle(h.request(tamga.OfflineActivate)), func(p map[string]any) { attrs(p)["kind"] = "teleport" })
		_, err := h.act.ImportBundle(b)
		wantErr(t, err, tamga.ErrOfflineBundleInvalid)
	})
}

// A33: sig and enc must be canonical base64, so padding inside them (which
// Go's decoder skips) can neither be stored nor grow the sealed record.
func TestOffline_NonCanonicalSigAndEncAreRefused(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	good := h.bundle(req)
	body := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(good), "-----BEGIN TAMGA OFFLINE BUNDLE-----"), "-----END TAMGA OFFLINE BUNDLE-----"))
	envJSON, _ := base64.StdEncoding.DecodeString(body)
	var env struct{ Enc, Sig, Alg string }
	if err := json.Unmarshal(envJSON, &env); err != nil {
		t.Fatal(err)
	}
	wrap := func(enc, sig string) string {
		b, err := tamgatest.WrapOfflineBundle(enc, sig, env.Alg)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	t.Run("sig with line breaks", func(t *testing.T) {
		padded := env.Sig[:100] + strings.Repeat("\n", 300_000) + env.Sig[100:]
		_, err := h.act.ImportBundle(wrap(env.Enc, padded))
		if err == nil || err.Error() != tamga.ErrOfflineBundleInvalid.Error() {
			t.Fatalf("err = %v, want the bare bundle error", err)
		}
	})
	t.Run("signed enc with line breaks", func(t *testing.T) {
		enc := env.Enc[:100] + "\n" + env.Enc[100:]
		sig, err := h.key.Sign([]byte(enc), tamgatest.ContextOfflineBundle)
		if err != nil {
			t.Fatal(err)
		}
		_, err = h.act.ImportBundle(wrap(enc, base64.StdEncoding.EncodeToString(sig)))
		wantErr(t, err, tamga.ErrOfflineBundleInvalid)
	})
	if _, err := h.act.ImportBundle(good); err != nil {
		t.Fatalf("the canonical bundle must still import: %v", err)
	}
}
