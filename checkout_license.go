package tamga

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	internalcrypto "github.com/tamga-sh/tamga-go/internal/crypto"
)

// CheckOutOptions configures CheckOutLicense and CheckOutMachine.
type CheckOutOptions struct {
	// TTL is the requested lifetime in seconds. The server caps the file's
	// exp at the license's own expiry, but a perpetual license checked out
	// without a TTL yields a file that never expires — pass a TTL (and verify
	// with WithRequireExpiry) when the offline period must be bounded.
	TTL *int
	// Encrypt requests an AES-256-GCM encrypted file.
	Encrypt bool
	UsePOST bool
	// AllowPlain lets a client authenticated with a license key ask for a
	// plain file. Without it such a client always requests an encrypted one:
	// the server answers 422 ENCRYPTION_REQUIRED (ErrEncryptionRequired) to a
	// plain request from a license key anyway, and a plain file can be copied
	// to any machine. It has no effect for other credentials, whose default
	// stays Encrypt as given.
	AllowPlain bool
}

// effectiveEncrypt is the encrypt flag actually sent. Encrypt always wins; a
// license-key credential encrypts by default unless AllowPlain says otherwise.
func (c *Client) effectiveEncrypt(opts CheckOutOptions) bool {
	if opts.Encrypt {
		return true
	}
	return !opts.AllowPlain && usesLicenseKey(c.auth)
}

// usesLicenseKey reports whether auth presents a license key (the License
// scheme, or Basic's license:<key> form) rather than a vendor token.
func usesLicenseKey(auth AuthTransport) bool {
	switch a := auth.(type) {
	case LicenseKeyAuth, *LicenseKeyAuth:
		return true
	case BasicAuth:
		return strings.HasPrefix(a.userPass, "license:")
	case *BasicAuth:
		return a != nil && strings.HasPrefix(a.userPass, "license:")
	default:
		return false
	}
}

// LicenseFile is a parsed .lic checkout certificate: the {Enc, Sig, Alg}
// fields from its inner JSON payload, plus the raw PEM text it was parsed
// from. Call Verify to check the signature (and decrypt, if encrypted).
type LicenseFile struct {
	TTL      *int64
	Expiry   *string
	Now      func() int64
	Enc      string
	Sig      string
	Alg      string
	PEM      string
	ID       string
	Issued   string
	Includes []string
}

// Algorithm constants for LicenseFile.Alg (and, for the signature half, the
// machine-file alg strings): ML-DSA-87 only (FIPS 204, pure, 4627-byte
// signature). The only two values the server issues and the only two Verify
// accepts.
//
// Anything else — any other alg, including every "+v2" alg — was issued
// before API 0.6.0 and is refused outright with
// ErrUnsupportedAlgorithm: the signature scheme is pinned, never negotiated
// from the file's own alg string. The alg is read only to learn whether enc is
// encrypted.
const (
	AlgBase64MLDSA87    = "base64+ml-dsa-87"
	AlgAES256GCMMLDSA87 = "aes-256-gcm+ml-dsa-87"
)

// validateLicenseFileAlg is the format gate every license-file verifying
// entry point runs FIRST — before the signature is base64-decoded, before
// any key is consulted. Both entry points share it so an old-format file is
// refused the same way from each, and never as ErrInvalidSignature: an old
// file's signature may well be genuine, and reporting it as a forgery sends
// support to the wrong place.
func validateLicenseFileAlg(alg string) error {
	switch alg {
	case AlgBase64MLDSA87, AlgAES256GCMMLDSA87:
		return nil
	default:
		return fmt.Errorf("%w: license file alg %q is not %q or %q (issued before API 0.6.0, or unknown)",
			ErrUnsupportedAlgorithm, alg, AlgBase64MLDSA87, AlgAES256GCMMLDSA87)
	}
}

// clockSkewToleranceSeconds is how much clock skew Verify tolerates when
// checking exp.
//
// Deliberately small: the client's clock is under the attacker's control, so a
// generous allowance is just a free extension on every expired file. This
// covers ordinary NTP drift and nothing more.
const clockSkewToleranceSeconds = 60

const (
	licenseFilePEMHeader = "-----BEGIN LICENSE FILE-----"
	licenseFilePEMFooter = "-----END LICENSE FILE-----"
)

// certPayload is the inner {enc, sig, alg} JSON payload wrapped by the PEM
// envelope, shared shape between license and machine checkout files.
type certPayload struct {
	Enc string `json:"enc"`
	Sig string `json:"sig"`
	Alg string `json:"alg"`
}

// dataPayload is what enc decodes/decrypts to:
// {"data": <resource>, "meta": <claims>}.
type dataPayload[T any] struct {
	Data T                  `json:"data"`
	Meta *LicenseFileClaims `json:"meta"`
}

// LicenseFileClaims are the claims carried inside the signed bytes.
//
// These are the point of the signed claims: unlike the response envelope, they cannot
// be edited by whoever holds the file.
type LicenseFileClaims struct {
	ID        string `json:"jti"`
	KeyID     string `json:"kid"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

// licenseFileResourceAttrs is the license-files JSON:API resource
// attribute bag returned by the POST checkout variant:
// {certificate, algorithm, includes, ttl, expiry, issued}. includes is
// always [] server-side today — there is no working include[] param
// despite the field existing; don't build an "embedded relationships"
// checkout feature around it.
type licenseFileResourceAttrs struct {
	TTL         *int64   `json:"ttl"`
	Expiry      *string  `json:"expiry"`
	Certificate string   `json:"certificate"`
	Algorithm   string   `json:"algorithm"`
	Issued      string   `json:"issued"`
	Includes    []string `json:"includes"`
}

type licenseFileResource struct {
	ID         string                   `json:"id"`
	Type       string                   `json:"type"`
	Attributes licenseFileResourceAttrs `json:"attributes"`
}

// CheckOutLicense downloads an offline .lic checkout certificate for a
// license, dispatching to the GET (raw octet-stream PEM) or POST
// (JSON:API license-files resource) variant per opts.UsePOST.
//
// The checkout id is a fresh UUIDv7 per call, not idempotent — calling
// checkout twice yields two different certificates (a different signature
// nonce for the encrypted variant).
func (c *Client) CheckOutLicense(ctx context.Context, licenseID string, opts CheckOutOptions) (*LicenseFile, error) {
	path := fmt.Sprintf("/licenses/%s/actions/check-out", escapePathSegment(licenseID))
	if opts.UsePOST {
		return c.checkOutLicensePOST(ctx, path, opts)
	}
	return c.checkOutLicenseGET(ctx, path, opts)
}

func (c *Client) checkOutLicenseGET(ctx context.Context, path string, opts CheckOutOptions) (*LicenseFile, error) {
	query := url.Values{}
	query.Set("encrypt", strconv.FormatBool(c.effectiveEncrypt(opts)))
	if opts.TTL != nil {
		query.Set("ttl", strconv.Itoa(*opts.TTL))
	}
	pem, err := doRawText(ctx, c, "GET", path, query)
	if err != nil {
		return nil, err
	}
	return ParseLicenseFile(pem)
}

func (c *Client) checkOutLicensePOST(ctx context.Context, path string, opts CheckOutOptions) (*LicenseFile, error) {
	meta := map[string]any{"encrypt": c.effectiveEncrypt(opts)}
	if opts.TTL != nil {
		meta["ttl"] = *opts.TTL
	} else {
		meta["ttl"] = nil
	}
	body := map[string]any{"meta": meta}
	resource, err := decodeJSONAPI[licenseFileResource](ctx, c, "POST", path, body)
	if err != nil {
		return nil, err
	}
	file, err := ParseLicenseFile(resource.Attributes.Certificate)
	if err != nil {
		return nil, err
	}
	file.ID = resource.ID
	file.TTL = resource.Attributes.TTL
	file.Expiry = resource.Attributes.Expiry
	file.Issued = resource.Attributes.Issued
	file.Includes = resource.Attributes.Includes
	return file, nil
}

// ParseLicenseFile strips the -----BEGIN/END LICENSE FILE----- markers,
// base64-decodes the body, and unmarshals the inner {enc, sig, alg} JSON —
// it does not verify the signature; call (*LicenseFile).Verify for that.
func ParseLicenseFile(pemText string) (*LicenseFile, error) {
	body, err := stripPEM(pemText, licenseFilePEMHeader, licenseFilePEMFooter)
	if err != nil {
		return nil, err
	}
	certJSON, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, fmt.Errorf("tamga: invalid base64 in license file certificate: %w", err)
	}
	var cert certPayload
	if err := json.Unmarshal(certJSON, &cert); err != nil {
		return nil, fmt.Errorf("tamga: invalid JSON in license file certificate: %w", err)
	}
	return &LicenseFile{Enc: cert.Enc, Sig: cert.Sig, Alg: cert.Alg, PEM: pemText}, nil
}

// stripPEM trims whitespace and the given header/footer markers from pem,
// returning the base64 body between them.
func stripPEM(pem, header, footer string) (string, error) {
	trimmed := strings.TrimSpace(pem)
	rest, ok := strings.CutPrefix(trimmed, header)
	if !ok {
		return "", fmt.Errorf("tamga: malformed PEM envelope: missing %q header", header)
	}
	body, ok := strings.CutSuffix(rest, footer)
	if !ok {
		return "", fmt.Errorf("tamga: malformed PEM envelope: missing %q footer", footer)
	}
	return strings.TrimSpace(body), nil
}

// LicensePayload is the {"data": License} payload a verified LicenseFile
// decodes to.
type LicensePayload struct {
	// Raw is the verified, decrypted payload exactly as signed. Keep it if
	// you need a field this SDK does not model yet: a future signed field
	// is never lost, only unparsed.
	Raw    json.RawMessage
	Claims LicenseFileClaims
	Data   License
}

// Verify orchestrates the full verify -> decrypt -> parse pipeline for an
// offline .lic file, using pub (the account's ML-DSA-87 public key) to check
// the signature. licenseKey is required only for the encrypted
// AlgAES256GCMMLDSA87 variant — pass "" for a plain AlgBase64MLDSA87 file.
//
// A payload with no signed meta claims is rejected with ErrMissingClaims;
// there is no fallback path. Once the signature passes, the signed exp claim is
// enforced with a clockSkewToleranceSeconds allowance, returning an
// *ExpiredError (distinct from ErrInvalidSignature so callers can tell an
// ended trial from a forgery).
//
// Verification order matters and is deliberately fail-closed: the
// signature is checked BEFORE enc is base64-decoded, decrypted, or parsed
// as JSON in any way — an attacker-controlled file never reaches any
// decoding/decryption/JSON-parsing step without first passing signature
// verification.
//
// The signature is verified as pure ML-DSA-87 with the FIPS 204 context
// string "tamga/license-file/v1", chosen by this method, never by the file: a
// machine-file signature over the same bytes does not verify here.
//
// ⚠️ THE CENTRAL GOTCHA OF THIS FILE: the ML-DSA-87 signature covers f.Enc's
// ASCII/UTF-8 bytes — the base64 STRING itself, NOT f.Enc's decoded
// bytes. Get this backwards and every signature check silently fails
// against real server-issued files while still passing against a
// self-generated test fixture that repeats the same mistake (see
// checkout_license_test.go's dedicated regression test for exactly this).
//
// One key only. If the account has rotated its signing key, a file issued
// before the rotation is authentic but fails here with ErrInvalidSignature
// — indistinguishable from a forgery. VerifyWithKeySet
// (checkout_key_set.go) is the rotation-aware equivalent and tells those
// two apart; this method is the right call when you hold one key and know
// it.
//
// The alg gate runs before all of it: an unrecognized alg is
// ErrUnsupportedAlgorithm from here and from VerifyWithKeySet alike, never
// ErrInvalidSignature. And a decryption failure after a good signature is
// ErrDecryptionFailed — the wrong license key — not ErrInvalidSignature.
func (f *LicenseFile) Verify(pub *mldsa.PublicKey, licenseKey string) (*LicensePayload, error) {
	return f.VerifyWithOptions(pub, licenseKey)
}

// VerifyWithOptions is Verify with caller-chosen checks (see VerifyOption).
// The order is fixed and fail-closed: signature, encryption requirement,
// decrypt/decode, payload shape, license-key comparison, product/policy,
// exp/iat, license state, entitlements. Failures up to and including the
// product/policy check never expose the verified license or claims; the
// file-exp, LICENSE_EXPIRED and LICENSE_SUSPENDED errors, which do carry them,
// are raised only after that check passed — an expired file of another product
// is ErrProductMismatch, not an expiry.
//
// Checks that are always on, whatever the options: a plain file whose signed
// key differs from licenseKey is ErrLicenseKeyMismatch; an iat more than 60 s
// ahead of the clock is ErrFileNotYetValid; a payload without policy_id and
// product_id is ErrInvalidPayload. By default a suspended or expired license
// is also refused (WithEnforceLicenseState).
func (f *LicenseFile) VerifyWithOptions(pub *mldsa.PublicKey, licenseKey string, opts ...VerifyOption) (*LicensePayload, error) {
	cfg := newVerifyConfig(opts)

	// Step 0: the format gate, before any key or signature work. See
	// validateLicenseFileAlg.
	if err := validateLicenseFileAlg(f.Alg); err != nil {
		return nil, err
	}

	sigBytes, err := base64.StdEncoding.DecodeString(f.Sig)
	if err != nil {
		return nil, fmt.Errorf("tamga: invalid base64 in license file signature: %w", err)
	}

	// Step 1: verify the signature over enc's base64 STRING bytes — see
	// the gotcha documented above. Nothing past this point runs against
	// unverified input.
	if !internalcrypto.VerifyMLDSA87(pub, internalcrypto.ContextLicenseFile, []byte(f.Enc), sigBytes) {
		return nil, ErrInvalidSignature
	}

	return f.finishVerify(licenseKey, cfg)
}

// finishVerify runs every step after a passed signature: the encryption
// requirement, decode/decrypt and the payload checks. Shared by both entry
// points so they cannot disagree about what a verified file must satisfy.
func (f *LicenseFile) finishVerify(licenseKey string, cfg verifyConfig) (*LicensePayload, error) {
	if cfg.requireEncrypted && f.Alg != AlgAES256GCMMLDSA87 {
		return nil, fmt.Errorf("tamga: the license file is not encrypted (alg %q): %w", f.Alg, ErrEncryptionRequired)
	}
	plaintext, err := f.decodePlaintext(licenseKey)
	if err != nil {
		return nil, err
	}
	return f.payloadFrom(plaintext, licenseKey, cfg)
}

// decodePlaintext performs step 2 of the pipeline — base64-decoding enc and,
// for the AlgAES256GCMMLDSA87 variant, decrypting it under the license-key-
// derived AES key.
//
// Extracted so the single-key and key-set entry points cannot drift into
// decoding the same file two different ways; it is not a public step and
// carries no judgement of its own about whether the bytes should be
// trusted. (*LicenseFile).Verify reaches it only after the signature has
// passed. (*LicenseFile).VerifyWithKeySet also calls it on its failure
// path, to read the kid claim of a file that verified under no key at all —
// see that method's doc comment for why that is sound.
func (f *LicenseFile) decodePlaintext(licenseKey string) ([]byte, error) {
	encBytes, err := base64.StdEncoding.DecodeString(f.Enc)
	if err != nil {
		return nil, fmt.Errorf("tamga: invalid base64 in license file enc: %w", err)
	}

	switch f.Alg {
	case AlgBase64MLDSA87:
		return encBytes, nil
	case AlgAES256GCMMLDSA87:
		if licenseKey == "" {
			return nil, ErrLicenseKeyRequired
		}
		key, kerr := internalcrypto.DeriveLicenseFileKey(licenseKey)
		if kerr != nil {
			return nil, kerr
		}
		const nonceSize = 12
		const tagSize = 16
		if len(encBytes) < nonceSize+tagSize {
			return nil, fmt.Errorf("tamga: encrypted license file payload too short (%d bytes)", len(encBytes))
		}
		nonce, ciphertextAndTag := encBytes[:nonceSize], encBytes[nonceSize:]
		plaintext, oerr := internalcrypto.OpenAESGCM(key, nonce, ciphertextAndTag)
		if oerr != nil {
			return nil, oerr
		}
		return plaintext, nil
	default:
		// Unreachable behind validateLicenseFileAlg; kept as defense in depth.
		return nil, fmt.Errorf("%w: license file alg %q", ErrUnsupportedAlgorithm, f.Alg)
	}
}

// payloadFrom performs the post-signature checks — parsing the decoded
// payload and enforcing the signed claims and the caller's options, in the
// contract's fixed order: shape, plain-key compare, product/policy, exp/iat,
// license state, entitlements. Only ever reached with plaintext whose
// signature has already been verified.
func (f *LicenseFile) payloadFrom(plaintext []byte, licenseKey string, cfg verifyConfig) (*LicensePayload, error) {
	var payload dataPayload[License]
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return nil, fmt.Errorf("tamga: invalid JSON in decoded license file payload: %w", err)
	}

	// Second line behind the Alg gate: a file must not reach the expiry check
	// with nothing to check.
	if payload.Meta == nil {
		return nil, ErrMissingClaims
	}

	attrs := payload.Data.Attributes
	if attrs.PolicyID == "" || attrs.ProductID == "" {
		return nil, fmt.Errorf("%w: a signed license file always carries policy_id and product_id", ErrInvalidPayload)
	}

	// A plain file does not bind itself to the license key the way an
	// encrypted one does (decryption fails under another key), so compare.
	if f.Alg == AlgBase64MLDSA87 && licenseKey != "" && attrs.Key != nil && !constantTimeEqual(*attrs.Key, licenseKey) {
		return nil, ErrLicenseKeyMismatch
	}

	// Steps 1-6 end here: nothing before this point returns the verified
	// license or claims, so a file of another product or policy is refused
	// without ever reaching a grace-period handler.
	if cfg.expectedProductID != "" && !constantTimeEqual(attrs.ProductID, cfg.expectedProductID) {
		return nil, ErrProductMismatch
	}
	if !policyAllowed(cfg.expectedPolicyIDs, attrs.PolicyID) {
		return nil, ErrPolicyMismatch
	}

	result := &LicensePayload{Raw: append(json.RawMessage(nil), plaintext...), Data: payload.Data, Claims: *payload.Meta}
	now := cfg.now(f.now)

	// The signature proves the file is authentic. It does not prove it is still
	// valid — that is this check, and skipping it is what made v1 files
	// permanent.
	if result.Claims.ExpiresAt != 0 && now-clockSkewToleranceSeconds > result.Claims.ExpiresAt {
		return nil, &ExpiredError{ExpiresAt: result.Claims.ExpiresAt, License: result}
	}
	// A file issued "in the future" means the local clock was wound back.
	if result.Claims.IssuedAt > now+clockSkewToleranceSeconds {
		return nil, ErrFileNotYetValid
	}
	if cfg.requireExpiry && result.Claims.ExpiresAt == 0 {
		return nil, ErrExpiryRequired
	}

	if !cfg.skipStateCheck {
		if err := checkLicenseState(result, now); err != nil {
			return nil, err
		}
	}

	if len(cfg.requiredEntitlements) > 0 {
		if err := missingEntitlementsError(cfg.requiredEntitlements, attrs.Entitlements); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// checkLicenseState refuses a suspended license and one whose own expiry
// passed more than clockSkewToleranceSeconds ago. Both errors carry the
// verified payload so an application with a grace period can still read the
// signed limits.
func checkLicenseState(result *LicensePayload, now int64) error {
	attrs := result.Data.Attributes
	if attrs.Suspended {
		return &LicenseSuspendedError{Payload: result}
	}
	if attrs.Expiry == nil {
		return nil
	}
	expiry, err := time.Parse(time.RFC3339, *attrs.Expiry)
	if err != nil {
		return fmt.Errorf("%w: license expiry %q is not RFC 3339", ErrInvalidPayload, *attrs.Expiry)
	}
	if expiry.Unix()+clockSkewToleranceSeconds < now {
		return &LicenseExpiredError{Payload: result, Expiry: *attrs.Expiry}
	}
	return nil
}

// now returns the current Unix timestamp, or the injected one.
//
// Overridable so tests are deterministic, and so an application that keeps a
// server-supplied timestamp — the recommended defence against a user winding
// the system clock back to revive an expired file — can pass that instead of
// trusting the local clock.
func (f *LicenseFile) now() int64 {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now().Unix()
}

// ErrMissingClaims is returned when a checkout file's payload has no signed
// meta claims — i.e. it is not a file this SDK accepts. Returned bare by both
// (*LicenseFile).Verify and (*MachineFile).Verify, so its message names no
// file type: the caller knows which one it called, and naming one here made
// the machine-file message contradict itself.
var ErrMissingClaims = errors.New("tamga: checkout file payload is missing the signed meta claims (no claims)")

// ExpiredError is returned when a checkout file's signature verified but its
// signed exp claim has passed. Both (*LicenseFile).Verify and
// (*MachineFile).Verify return it, with the same
// clockSkewToleranceSeconds allowance, so a caller handles offline expiry
// in one place regardless of which file type it holds.
//
// Its own type on purpose: a caller that cannot tell "expired" from "forged"
// either warns the user about tampering when their trial merely ended, or
// treats a forgery as a renewal prompt.
type ExpiredError struct {
	// License is the verified payload of an expired license file, nil for a
	// machine file. The signature passed, so it is trustworthy: an app with
	// a grace period can keep reading the signed limits.
	License *LicensePayload
	// Machine is the verified payload of an expired machine file, nil for a
	// license file.
	Machine *MachinePayload
	// ExpiresAt is the exp claim, seconds since the Unix epoch.
	ExpiresAt int64
}

func (e *ExpiredError) Error() string {
	return fmt.Sprintf("tamga: license file expired at unix timestamp %d", e.ExpiresAt)
}

// ErrInvalidSignature is returned by (*LicenseFile).Verify and
// (*MachineFile).Verify when ML-DSA-87 signature verification
// fails, before any decode/decrypt of the payload is attempted.
var ErrInvalidSignature = errors.New("tamga: invalid signature")
