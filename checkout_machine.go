package tamga

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	internalcrypto "github.com/tamga-sh/tamga-go/internal/crypto"
)

const (
	machineFilePEMHeader = "-----BEGIN MACHINE FILE-----"
	machineFilePEMFooter = "-----END MACHINE FILE-----"
)

// maxCheckoutTTLSeconds is the server-validated upper bound for a checkout
// TTL — 365 days (Tamga API protocol specification §6). Both license and
// machine checkout accept a ttl param, but only machine checkout validates
// it server-side; this SDK pre-checks it client-side only for
// CheckOutMachine, mirroring that asymmetry rather than inventing a
// client-side check the server itself doesn't enforce for license checkout.
const maxCheckoutTTLSeconds = 365 * 24 * 3600

// checkTTL mirrors the server's validated ttl range for machine checkout
// (> 0 and <= 31536000 seconds), short-circuiting with ErrTTLInvalid
// before the request is even sent.
func checkTTL(ttl int) error {
	if ttl <= 0 || ttl > maxCheckoutTTLSeconds {
		return fmt.Errorf("%w: must be > 0 and <= %d, got %d", ErrTTLInvalid, maxCheckoutTTLSeconds, ttl)
	}
	return nil
}

// MachineFile is a parsed .machine checkout certificate — same
// {Enc, Sig, Alg} shape as LicenseFile (checkout_license.go), plus the raw
// PEM text and checkout metadata when fetched via the POST variant.
type MachineFile struct {
	Enc string
	Sig string
	Alg string
	PEM string

	// Now overrides the clock Verify uses to check the signed exp claim.
	//
	// Same escape hatch, and the same reason, as (*LicenseFile).Now: on an
	// offline check the local clock belongs to the attacker, so an
	// application that keeps a server-supplied timestamp should pass it
	// here rather than let a user wind the system clock back to revive an
	// expired file. Leave nil to use time.Now().
	Now func() int64

	ID       string
	TTL      *int64
	Expiry   *string
	Issued   string
	Includes []string
}

type machineFileResourceAttrs struct {
	TTL         *int64   `json:"ttl"`
	Expiry      *string  `json:"expiry"`
	Certificate string   `json:"certificate"`
	Algorithm   string   `json:"algorithm"`
	Issued      string   `json:"issued"`
	Includes    []string `json:"includes"`
}

type machineFileResource struct {
	ID         string                   `json:"id"`
	Type       string                   `json:"type"`
	Attributes machineFileResourceAttrs `json:"attributes"`
}

// CheckOutMachine downloads an offline .machine checkout certificate for a
// machine, dispatching to the GET (raw octet-stream PEM) or POST (JSON:API
// machine-files resource) variant per opts.UsePOST. Same encrypt/ttl shape
// as CheckOutLicense (CheckOutOptions), with one machine-specific
// difference: if opts.TTL is set, it is validated client-side (> 0 and
// <= 31536000 seconds) via checkTTL before the request is sent, mirroring
// the server's own validated range and short-circuiting with an error
// matching ErrTTLInvalid instead of round-tripping to find out.
func (c *Client) CheckOutMachine(ctx context.Context, machineID string, opts CheckOutOptions) (*MachineFile, error) {
	if opts.TTL != nil {
		if err := checkTTL(*opts.TTL); err != nil {
			return nil, err
		}
	}
	path := fmt.Sprintf("/machines/%s/actions/check-out", escapePathSegment(machineID))
	if opts.UsePOST {
		return c.checkOutMachinePOST(ctx, path, opts)
	}
	return c.checkOutMachineGET(ctx, path, opts)
}

func (c *Client) checkOutMachineGET(ctx context.Context, path string, opts CheckOutOptions) (*MachineFile, error) {
	query := url.Values{}
	query.Set("encrypt", strconv.FormatBool(c.effectiveEncrypt(opts)))
	if opts.TTL != nil {
		query.Set("ttl", strconv.Itoa(*opts.TTL))
	}
	pem, err := doRawText(ctx, c, "GET", path, query)
	if err != nil {
		return nil, err
	}
	return ParseMachineFile(pem)
}

func (c *Client) checkOutMachinePOST(ctx context.Context, path string, opts CheckOutOptions) (*MachineFile, error) {
	meta := map[string]any{"encrypt": c.effectiveEncrypt(opts)}
	if opts.TTL != nil {
		meta["ttl"] = *opts.TTL
	} else {
		meta["ttl"] = nil
	}
	body := map[string]any{"meta": meta}
	resource, err := decodeJSONAPI[machineFileResource](ctx, c, "POST", path, body)
	if err != nil {
		return nil, err
	}
	file, err := ParseMachineFile(resource.Attributes.Certificate)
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

// ParseMachineFile strips the -----BEGIN/END MACHINE FILE----- markers,
// base64-decodes the body, and unmarshals the inner {enc, sig, alg} JSON —
// it does not verify the signature; call (*MachineFile).Verify for that.
func ParseMachineFile(pemText string) (*MachineFile, error) {
	body, err := stripPEM(pemText, machineFilePEMHeader, machineFilePEMFooter)
	if err != nil {
		return nil, err
	}
	certJSON, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, fmt.Errorf("tamga: invalid base64 in machine file certificate: %w", err)
	}
	var cert certPayload
	if err := json.Unmarshal(certJSON, &cert); err != nil {
		return nil, fmt.Errorf("tamga: invalid JSON in machine file certificate: %w", err)
	}
	return &MachineFile{Enc: cert.Enc, Sig: cert.Sig, Alg: cert.Alg, PEM: pemText}, nil
}

// MachinePayload is the {"data": Machine, "meta": <claims>} payload a
// verified MachineFile decodes to.
type MachinePayload struct {
	// Raw is the verified, decrypted payload exactly as signed; see
	// LicensePayload.Raw.
	Raw json.RawMessage
	// Claims are the signed meta claims the server binds into the signed
	// bytes (check_out_machine.rs builds them from the same
	// LicenseFileClaims type the license-file path uses). Verify has
	// already enforced ExpiresAt by the time a caller sees these; IssuedAt,
	// ID (jti) and KeyID (kid) are exposed for the caller's own use —
	// jti for replay detection, kid for a future key rotation.
	Data   Machine
	Claims LicenseFileClaims
}

// Verify orchestrates the full verify -> decrypt -> parse pipeline for an
// offline .machine file.
//
// pub is the account's ML-DSA-87 public key. Machine files, like license
// files, are always signed with it (a 4627-byte ML-DSA-87 signature, made
// with the context string "tamga/machine-file/v1", so a licence-file
// signature over the same bytes does not verify here): there is no
// per-licence signing scheme any more, so there is no scheme argument and
// nothing in the file's own alg string selects the primitive. The alg is
// matched exactly against the two values the server issues
// (AlgBase64MLDSA87, AlgAES256GCMMLDSA87) and read only to learn whether
// enc is encrypted; any other alg is ErrUnsupportedAlgorithm, before any
// crypto runs.
//
// licenseKey/fingerprint are required to decrypt an encrypted
// (aes-256-gcm+...) file — both are needed to re-derive the HKDF key (see
// internal/crypto/hkdf.go); pass "" for a plain file. For an encrypted file
// the fingerprint binds it to one machine through the key: it cannot be
// opened anywhere else, even with the license key. A PLAIN file has no such
// key, so whenever fingerprint is non-empty it is compared with the signed
// fingerprint and a mismatch is ErrFingerprintMismatch — without that a plain
// .machine file would copy to any number of machines.
//
// A machine file carries the same signed meta claims as a license file —
// check_out_machine.rs builds {"data": .., "meta": LicenseFileClaims} and
// signs the pair — so the signed exp is enforced here exactly as
// (*LicenseFile).Verify enforces its own, with the same
// clockSkewToleranceSeconds allowance and the same *ExpiredError outcome.
// exp is optional by design: a checkout requested with no ttl produces a
// file with no exp that genuinely never expires, so an absent exp is not an
// error. The fingerprint binding still bounds an encrypted file to one
// machine regardless.
//
// Reuses the same "sign over the base64 string, not decoded bytes"
// convention as checkout_license.go — see that file's Verify doc comment for
// the gotcha this shares.
//
// One key only, with the same rotation caveat (*LicenseFile).Verify
// carries: VerifyWithKeySet (checkout_key_set.go) is the rotation-aware
// equivalent.
func (f *MachineFile) Verify(pub *mldsa.PublicKey, licenseKey, fingerprint string) (*MachinePayload, error) {
	return f.VerifyWithOptions(pub, licenseKey, fingerprint)
}

// VerifyWithOptions is Verify with caller-chosen checks. Of the VerifyOption
// set, WithRequireEncrypted, WithRequireExpiry, WithExpectedLicenseID,
// WithExpectedPolicyIDs and WithClock apply to a machine file; the rest are
// ignored.
//
// Always on: when fingerprint is non-empty it must equal the signed
// fingerprint (ErrFingerprintMismatch) — an encrypted file is bound to its
// machine by its key, a plain one only by this comparison — and an iat more
// than 60 s ahead of the clock is ErrFileNotYetValid. A file without
// license_id and policy_id is ErrInvalidPayload, at every verify entry point:
// the server has signed both since 2026-09-06, so an older cached file must be
// checked out again.
func (f *MachineFile) VerifyWithOptions(pub *mldsa.PublicKey, licenseKey, fingerprint string, opts ...VerifyOption) (*MachinePayload, error) {
	cfg := newVerifyConfig(opts)

	encPrefix, err := parseMachineFileAlg(f.Alg)
	if err != nil {
		return nil, err
	}

	sigBytes, err := base64.StdEncoding.DecodeString(f.Sig)
	if err != nil {
		return nil, fmt.Errorf("tamga: invalid base64 in machine file signature: %w", err)
	}
	if !internalcrypto.VerifyMLDSA87(pub, internalcrypto.ContextMachineFile, []byte(f.Enc), sigBytes) {
		return nil, ErrInvalidSignature
	}

	// Only now, with the signature checked, is enc decoded. Which decoding
	// applies is decided by the encoding prefix parsed out of the alg
	// string — never by sniffing enc itself for a dot, which would let the
	// file's own body pick its parser.
	//
	// ⚠️ alg is NOT covered by the signature: the server signs enc's bytes
	// and nothing else, so the encoding prefix is not authenticated. Holder
	// of a validly-signed file can therefore flip the prefix and force the
	// other branch to run over the same still-valid enc. That is currently
	// harmless because the two wire formats have disjoint alphabets — a
	// dot-joined enc is never valid standalone base64, and a base64 blob
	// never contains the dot splitEncryptedEnc needs — so each branch
	// rejects the other's input outright. Note that this is a property of
	// the two encodings, not a cryptographic binding; a third encoding
	// without that incompatibility would need the encrypted/plain bit moved
	// inside the signed meta claims server-side to stay safe.
	return f.finishVerify(encPrefix, licenseKey, fingerprint, cfg)
}

// finishVerify runs every step after a passed signature; shared by both entry
// points so they cannot disagree about what a verified machine file must
// satisfy.
func (f *MachineFile) finishVerify(encPrefix, licenseKey, fingerprint string, cfg verifyConfig) (*MachinePayload, error) {
	if cfg.requireEncrypted && encPrefix != "aes-256-gcm" {
		return nil, fmt.Errorf("tamga: the machine file is not encrypted (alg %q): %w", f.Alg, ErrEncryptionRequired)
	}
	plaintext, err := f.decodePlaintext(encPrefix, licenseKey, fingerprint)
	if err != nil {
		return nil, err
	}
	return f.payloadFrom(plaintext, fingerprint, cfg)
}

// decodePlaintext decodes (and, for the aes-256-gcm prefix, decrypts) enc
// under the encoding prefix parsed out of the alg string.
//
// Extracted so the single-key and key-set entry points cannot drift into
// decoding the same file two different ways. (*MachineFile).Verify reaches
// it only after the signature has passed; (*MachineFile).VerifyWithKeySet
// also calls it on its failure path, to read the kid claim of a file that
// verified under no key at all — see that method's doc comment for why that
// is sound.
func (f *MachineFile) decodePlaintext(encPrefix, licenseKey, fingerprint string) ([]byte, error) {
	switch encPrefix {
	case "base64":
		plaintext, err := base64.StdEncoding.DecodeString(f.Enc)
		if err != nil {
			return nil, fmt.Errorf("tamga: invalid base64 in machine file enc: %w", err)
		}
		return plaintext, nil
	case "aes-256-gcm":
		if licenseKey == "" {
			return nil, ErrLicenseKeyRequired
		}
		if fingerprint == "" {
			return nil, ErrFingerprintRequired
		}
		nonce, ciphertextAndTag, splitErr := splitEncryptedEnc(f.Enc)
		if splitErr != nil {
			return nil, splitErr
		}
		key, keyErr := internalcrypto.DeriveMachineFileKey(licenseKey, fingerprint)
		if keyErr != nil {
			return nil, keyErr
		}
		plaintext, openErr := internalcrypto.OpenAESGCM(key, nonce, ciphertextAndTag)
		if openErr != nil {
			return nil, openErr
		}
		return plaintext, nil
	default:
		return nil, fmt.Errorf("%w: machine file algorithm prefix %q", ErrUnsupportedAlgorithm, encPrefix)
	}
}

// payloadFrom parses the decoded payload and enforces the signed claims and
// the caller's options. Only ever reached with plaintext whose signature has
// already been verified.
func (f *MachineFile) payloadFrom(plaintext []byte, fingerprint string, cfg verifyConfig) (*MachinePayload, error) {
	var payload dataPayload[Machine]
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return nil, fmt.Errorf("tamga: invalid JSON in decoded machine file payload: %w", err)
	}

	// Same second line behind the alg gate as the license-file path: a file
	// always carries meta (check_out_machine.rs builds it unconditionally),
	// so reaching the expiry check with nothing to check means the file is
	// not what its alg claims.
	if payload.Meta == nil {
		return nil, ErrMissingClaims
	}

	attrs := payload.Data.Attributes
	// license_id and policy_id are required on EVERY verified machine file
	// (the server signs MachineResource, which carries both since 2026-09-06):
	// absent is a payload error, never a pass. Files minted before that date
	// are rejected here and must be checked out again.
	if attrs.LicenseID == "" || attrs.PolicyID == "" {
		return nil, fmt.Errorf("%w: a signed machine file always carries license_id and policy_id (a file minted before 2026-09-06 does not: check it out again)", ErrInvalidPayload)
	}

	// A plain file is not bound to a machine by its key; compare.
	if fingerprint != "" && !constantTimeEqual(attrs.Fingerprint, fingerprint) {
		return nil, ErrFingerprintMismatch
	}

	result := &MachinePayload{Raw: append(json.RawMessage(nil), plaintext...), Data: payload.Data, Claims: *payload.Meta}
	now := cfg.now(f.now)

	// The signature proves the file is authentic. It does not prove it is
	// still valid — that is this check. exp is optional server-side
	// (check_out_machine.rs sets it to ttl.map(..)), so a file checked out
	// with no ttl has no exp and never expires unless WithRequireExpiry says
	// the caller will not accept that.
	if result.Claims.ExpiresAt != 0 && now-clockSkewToleranceSeconds > result.Claims.ExpiresAt {
		return nil, &ExpiredError{ExpiresAt: result.Claims.ExpiresAt, Machine: result}
	}
	if result.Claims.IssuedAt > now+clockSkewToleranceSeconds {
		return nil, ErrFileNotYetValid
	}
	if cfg.requireExpiry && result.Claims.ExpiresAt == 0 {
		return nil, ErrExpiryRequired
	}

	if cfg.expectedLicenseID != "" && !constantTimeEqual(attrs.LicenseID, cfg.expectedLicenseID) {
		return nil, ErrLicenseMismatch
	}
	if !policyAllowed(cfg.expectedPolicyIDs, attrs.PolicyID) {
		return nil, ErrPolicyMismatch
	}
	return result, nil
}

// now returns the current Unix timestamp, or the injected one — same
// contract as (*LicenseFile).now, see that method for why the override
// exists.
func (f *MachineFile) now() int64 {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now().Unix()
}

// parseMachineFileAlg maps a machine file's alg string to its encoding
// prefix. Only the two exact values the server issues are accepted:
// "base64+ml-dsa-87" and "aes-256-gcm+ml-dsa-87". Any other alg, including
// every "+v2" alg, was issued by a server older than API 0.6.0 and is
// ErrUnsupportedAlgorithm — never a fallback to another
// verifier. The comparison is exact, not a prefix or substring test, so
// "base64+ml-dsa-87+v2" or "base64+ml-dsa-87junk" are refused too.
func parseMachineFileAlg(alg string) (encPrefix string, err error) {
	switch alg {
	case AlgBase64MLDSA87:
		return "base64", nil
	case AlgAES256GCMMLDSA87:
		return "aes-256-gcm", nil
	default:
		return "", fmt.Errorf("%w: machine file alg %q is not %q or %q (issued before API 0.6.0, or unknown)",
			ErrUnsupportedAlgorithm, alg, AlgBase64MLDSA87, AlgAES256GCMMLDSA87)
	}
}

// splitEncryptedEnc splits an encrypted machine file's enc field into its
// nonce and ciphertext||tag halves and base64-decodes each.
//
// ⚠️ An encrypted machine file's enc is "<nonce_b64>.<cipher_b64>" — two
// SEPARATELY base64-encoded halves joined by a dot, produced by the
// server's FieldEncryption::encrypt. It is NOT base64(nonce||ciphertext||
// tag): decoding the whole string as one blob and slicing 12 bytes off the
// front is wrong, and in Go fails outright because
// base64.StdEncoding.DecodeString rejects the ".". The server's own doc
// comment on encode_machine_file still describes the single-blob form and
// is stale — the code beside it (field_encryption.rs, pinned by its
// encrypt_produces_dot_separated_format test) is authoritative.
//
// A license file's enc really is a single base64 blob (encode_license_file
// base64s nonce||ciphertext||tag itself), so checkout_license.go's decode
// is correct as written and must not be "fixed" to match this.
//
// Only ever called after the signature over the whole enc STRING has
// already passed.
func splitEncryptedEnc(enc string) (nonce, ciphertextAndTag []byte, err error) {
	nonceB64, cipherB64, ok := strings.Cut(enc, ".")
	if !ok {
		return nil, nil, fmt.Errorf("tamga: encrypted machine file enc is not in <nonce>.<ciphertext> form")
	}
	if strings.Contains(cipherB64, ".") {
		return nil, nil, fmt.Errorf("tamga: encrypted machine file enc has more than one \".\" separator")
	}
	nonce, err = base64.StdEncoding.DecodeString(nonceB64)
	if err != nil {
		return nil, nil, fmt.Errorf("tamga: invalid base64 in machine file enc nonce: %w", err)
	}
	ciphertextAndTag, err = base64.StdEncoding.DecodeString(cipherB64)
	if err != nil {
		return nil, nil, fmt.Errorf("tamga: invalid base64 in machine file enc ciphertext: %w", err)
	}
	// The 16-byte GCM tag is already appended to the ciphertext half
	// (field_encryption.rs seals in place and appends). OpenAESGCM checks
	// the nonce length itself; this only catches a ciphertext half too
	// short to even hold a tag, so the failure reads as "malformed" rather
	// than as an authentication failure.
	const gcmTagSize = 16
	if len(ciphertextAndTag) < gcmTagSize {
		return nil, nil, fmt.Errorf("tamga: encrypted machine file ciphertext too short (%d bytes)", len(ciphertextAndTag))
	}
	return nonce, ciphertextAndTag, nil
}

// ParsePKIXPublicKey parses a SubjectPublicKeyInfo (SPKI) DER blob into the
// *mldsa.PublicKey that (*LicenseFile).Verify and (*MachineFile).Verify take.
//
// It accepts exactly what the server publishes — the 2614-byte SPKI of an
// ML-DSA-87 key (the fixed 22-byte id-ml-dsa-87 prefix, OID
// 2.16.840.1.101.3.4.3.19, then the 2592-byte raw key) — and refuses anything
// else: another ML-DSA parameter set, any classical key, a bare raw key,
// trailing bytes, a wrong length. The key arrives as standard base64
// (`mlDsa87PublicKey` on the
// account, `publicKey` on a signing-keys row); decode it first:
//
//	der, err := base64.StdEncoding.DecodeString(publicKeyB64)
//	pub, err := tamga.ParsePKIXPublicKey(der)
func ParsePKIXPublicKey(der []byte) (*mldsa.PublicKey, error) {
	return internalcrypto.ParseSPKI(der)
}
