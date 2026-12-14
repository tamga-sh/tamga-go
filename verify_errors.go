package tamga

import (
	"errors"
	"fmt"
)

// Client-side verification errors. Each is matched with errors.Is; the
// upper-case token in the message is the cross-SDK error code.
//
// ENCRYPTION_REQUIRED, LICENSE_SUSPENDED and LICENSE_EXPIRED are not new
// variants here: the same codes already exist as server responses
// (ErrEncryptionRequired below, ErrLicenseSuspended and ErrLicenseExpired in
// errors.go), and a client-side refusal wraps that very sentinel so one
// errors.Is check covers both the server's 422 and the local check.
var (
	// ErrProductMismatch: the file's product_id is not the expected one.
	ErrProductMismatch = errors.New("tamga: PRODUCT_MISMATCH: the file belongs to a different product")
	// ErrPolicyMismatch: the file's policy_id is not among the expected ones.
	ErrPolicyMismatch = errors.New("tamga: POLICY_MISMATCH: the file belongs to an unexpected policy")
	// ErrLicenseMismatch: a machine file belongs to a different license.
	ErrLicenseMismatch = errors.New("tamga: LICENSE_MISMATCH: the file belongs to a different license")
	// ErrFingerprintMismatch: a machine file was issued for another machine.
	ErrFingerprintMismatch = errors.New("tamga: FINGERPRINT_MISMATCH: the machine file was issued for a different fingerprint")
	// ErrLicenseKeyMismatch: a plain license file carries a different key
	// than the one the caller holds.
	ErrLicenseKeyMismatch = errors.New("tamga: LICENSE_KEY_MISMATCH: the license file belongs to a different license key")
	// ErrExpiryRequired: WithRequireExpiry was set and the file has no exp.
	ErrExpiryRequired = errors.New("tamga: EXPIRY_REQUIRED: the file carries no expiry")
	// ErrFileNotYetValid: the file's iat lies in the future beyond the clock
	// skew tolerance — the signal of a rolled-back system clock. From
	// OfflineActivator.ImportBundle it means the device clock is more than 60
	// seconds behind real time: fix the clock, then import the same bundle
	// again (a replay of the request returns the same bundle).
	ErrFileNotYetValid = errors.New("tamga: FILE_NOT_YET_VALID: the file was issued in the future")
	// ErrEntitlementsMissing: a required entitlement code is not held.
	ErrEntitlementsMissing = errors.New("tamga: ENTITLEMENTS_MISSING: a required entitlement is not held")
	// ErrEntitlementsUnavailable: entitlements were required but the signed
	// payload does not carry the field (a file from a server that predates
	// it). Fails closed rather than guessing.
	ErrEntitlementsUnavailable = errors.New("tamga: ENTITLEMENTS_UNAVAILABLE: the signed payload carries no entitlements")
	// ErrInvalidPayload: the verified payload is not shaped as the format
	// requires (for example a missing policy_id or product_id).
	ErrInvalidPayload = errors.New("tamga: the verified payload is malformed")
	// ErrResponseSignatureInvalid: a signed API response failed verification.
	ErrResponseSignatureInvalid = errors.New("tamga: RESPONSE_SIGNATURE_INVALID: the response signature did not verify")
	// ErrResponseSignatureMissing: signatures were required and the response
	// carried none.
	ErrResponseSignatureMissing = errors.New("tamga: RESPONSE_SIGNATURE_MISSING: the response is not signed")
	// ErrProofTooOld: an offline proof is older than the caller's max age.
	ErrProofTooOld = errors.New("tamga: PROOF_TOO_OLD: the offline proof is older than the allowed age")
	// ErrProofNotYetValid: an offline proof was issued in the future.
	ErrProofNotYetValid = errors.New("tamga: PROOF_NOT_YET_VALID: the offline proof was issued in the future")
	// ErrProofMismatch: an offline proof is for another account or machine.
	ErrProofMismatch = errors.New("tamga: PROOF_MISMATCH: the offline proof is for a different account, machine or dataset")
)

// ErrEncryptionRequired is the 422 ENCRYPTION_REQUIRED the server answers a
// plain (encrypt=false) checkout from a license key or an encrypted policy,
// and the error VerifyOptions' WithRequireEncrypted returns for a plain
// file. Match it with errors.Is.
var ErrEncryptionRequired = &APIError{HTTPStatus: 422, Err: Error{Code: "ENCRYPTION_REQUIRED"}}

// LicenseSuspendedError reports a verified license file whose license is
// suspended. The signature already passed, so Payload is trustworthy: an
// application with a grace period can catch this and keep reading the signed
// limits. It matches ErrLicenseSuspended via errors.Is.
type LicenseSuspendedError struct {
	// Payload is the verified license payload.
	Payload *LicensePayload
}

func (e *LicenseSuspendedError) Error() string {
	return "tamga: LICENSE_SUSPENDED: the license in the verified file is suspended"
}

// Unwrap lets errors.Is(err, ErrLicenseSuspended) match.
func (e *LicenseSuspendedError) Unwrap() error { return ErrLicenseSuspended }

// LicenseExpiredError reports a verified license file whose license expiry
// has passed (beyond the 60 s tolerance). Payload is the verified payload;
// see LicenseSuspendedError. It matches ErrLicenseExpired via errors.Is.
type LicenseExpiredError struct {
	// Payload is the verified license payload.
	Payload *LicensePayload
	// Expiry is the license's own expiry, RFC 3339.
	Expiry string
}

func (e *LicenseExpiredError) Error() string {
	return fmt.Sprintf("tamga: LICENSE_EXPIRED: the license in the verified file expired at %s", e.Expiry)
}

// Unwrap lets errors.Is(err, ErrLicenseExpired) match.
func (e *LicenseExpiredError) Unwrap() error { return ErrLicenseExpired }
