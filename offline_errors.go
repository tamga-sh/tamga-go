package tamga

import "errors"

// Offline activation errors (module 21). They are SDK-side only and never
// appear on the wire; each is matched with errors.Is, and the upper-case token
// in its message is the cross-SDK error code. The pair verifier's own errors
// (ErrProductMismatch, ErrFingerprintMismatch, *ExpiredError, ...) pass
// through ImportBundle and VerifyInstalled unchanged.
var (
	// ErrOfflineBundleInvalid: the bundle is not a well-formed .tamga file (or is
	// over 1 MiB), its alg is not exactly "base64+ml-dsa-87", or its signature
	// does not verify under the compiled-in key set. A forgery, a wrong-context
	// signature and an unknown signing key all give this one bare error on
	// purpose: nothing about an unauthenticated bundle is allowed to refine the
	// verdict. A validly signed bundle that breaks a shape rule (wrong type, id
	// not the jti, non-canonical nonce, bad digest, impossible times, an exp or
	// id that disagrees with its files) is this error too, with a reason.
	ErrOfflineBundleInvalid = errors.New("tamga: OFFLINE_BUNDLE_INVALID: not a valid offline bundle")
	// ErrOfflineNoPendingRequest: a bundle arrived but no activation or renewal
	// request is waiting for one: none was made, the state has no record, or the
	// pending one is older than 30 days or was created more than 5 minutes ahead
	// of the clock. It is also what a second import of an already imported
	// bundle returns.
	ErrOfflineNoPendingRequest = errors.New("tamga: OFFLINE_NO_PENDING_REQUEST: no offline request is waiting for a bundle")
	// ErrOfflineNonceMismatch: the bundle answers a different request than the
	// pending one (nonce, request digest or kind differ), or was issued more
	// than 5 minutes before that request was created.
	ErrOfflineNonceMismatch = errors.New("tamga: OFFLINE_NONCE_MISMATCH: the bundle does not answer the pending request")
	// ErrOfflineBundleOutdated: a renewal that is not newer than the installed
	// bundle, or one for a different licence or machine.
	ErrOfflineBundleOutdated = errors.New("tamga: OFFLINE_BUNDLE_OUTDATED: the bundle is not newer than the installed one")
	// ErrOfflineBundleRevoked: the bundle's jti is in the local tombstone list
	// (it was deactivated on this machine).
	ErrOfflineBundleRevoked = errors.New("tamga: OFFLINE_BUNDLE_REVOKED: the bundle was deactivated on this machine")
	// ErrClockRollback: the system clock is earlier than the highest time this
	// machine has already seen, by more than the rollback tolerance.
	ErrClockRollback = errors.New("tamga: CLOCK_ROLLBACK: the system clock is earlier than a time already seen")
	// ErrStateTampered: the sealed state record does not open (edited, copied
	// from another machine or licence key) or is malformed.
	ErrStateTampered = errors.New("tamga: STATE_TAMPERED: the offline state record is damaged or was altered")
	// ErrStateMissing: there is no state record, or it holds nothing the call
	// needs (no installed bundle to verify, renew or deactivate). Recovery is a
	// new activation request: the server adopts the same machine, no new seat.
	ErrStateMissing = errors.New("tamga: STATE_MISSING: there is no offline activation on this machine")
	// ErrOfflineAlreadyInstalled: an activation was asked for (a request, or an
	// activate bundle to import) while a bundle is installed. Renew it or
	// deactivate it first; silently replacing it would strand its seat.
	ErrOfflineAlreadyInstalled = errors.New("tamga: OFFLINE_ALREADY_INSTALLED: a bundle is already installed; renew or deactivate it first")
	// ErrOfflineReceiptLimit: 16 deactivation receipts are already waiting to be
	// delivered. The installed bundle is untouched; clear a delivered receipt
	// (ClearDeactivationReceipt) and deactivate again. A receipt the server
	// answered with 404 (the seat is already gone) or a non-retryable 4xx can
	// never succeed: clear it too, or it keeps counting toward the cap.
	ErrOfflineReceiptLimit = errors.New("tamga: OFFLINE_RECEIPT_LIMIT: too many undelivered deactivation receipts")
	// ErrOfflineRequestTooLarge: the request text would exceed the 1536-byte
	// limit of the tor1 format.
	ErrOfflineRequestTooLarge = errors.New("tamga: OFFLINE_REQUEST_TOO_LARGE: the offline request exceeds 1536 bytes")
	// ErrOfflineConfig: the OfflineConfig, an option or a request input is not
	// acceptable. The message names the offending field.
	ErrOfflineConfig = errors.New("tamga: invalid offline activation configuration")
)
