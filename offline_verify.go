package tamga

import (
	"errors"
	"fmt"
	"slices"
)

// OfflineBundleInfo is the verified envelope data of a bundle.
type OfflineBundleInfo struct {
	// Kind is "activate" or "renew".
	Kind OfflineRequestKind
	// JTI is the bundle's unique id.
	JTI string
	// KeyID is the kid the bundle names (informational: the signature was
	// checked against the whole compiled-in set).
	KeyID string
	// LicenseID and MachineID are the licence and machine the bundle is for.
	LicenseID string
	MachineID string
	// IssuedAt is the bundle's iat and ExpiresAt its exp, in Unix seconds;
	// ExpiresAt is 0 when the files never expire.
	IssuedAt  int64
	ExpiresAt int64
}

// VerifiedOffline is an installed offline activation that passed every check.
type VerifiedOffline struct {
	// License and Machine are the verified licence file and machine file.
	License *VerifiedLicenseFile
	Machine *VerifiedMachineFile
	Bundle  OfflineBundleInfo
}

// checkAgainstConfig is step 3: the bundle is for this account, product and machine.
func (a *OfflineActivator) checkAgainstConfig(p *offlineBundlePayload) error {
	at := p.Data.Attributes
	if !constantTimeEqual(at.AccountID, a.cfg.AccountID) {
		return fmt.Errorf("%w: the bundle belongs to another account (%w)", ErrOfflineBundleInvalid, ErrInvalidPayload)
	}
	if !constantTimeEqual(at.ProductID, a.cfg.ProductID) {
		return fmt.Errorf("%w: the bundle belongs to another product (%w)", ErrOfflineBundleInvalid, ErrProductMismatch)
	}
	if !constantTimeEqual(at.Fingerprint, a.value) {
		return ErrFingerprintMismatch
	}
	if a.cfg.LicenseID != "" && !constantTimeEqual(at.LicenseID, a.cfg.LicenseID) {
		return ErrLicenseMismatch
	}
	return nil
}

// verifyPair is step 7 plus the consistency checks between the signed envelope
// and the two files it carries.
func (a *OfflineActivator) verifyPair(p *offlineBundlePayload, now int64) (*VerifiedOffline, error) {
	at := p.Data.Attributes
	opts := []VerifyOption{
		WithExpectedProductID(a.cfg.ProductID),
		WithRequireEncrypted(),
		WithClock(func() int64 { return now }),
	}
	if len(a.cfg.PolicyIDs) > 0 {
		opts = append(opts, WithExpectedPolicyIDs(a.cfg.PolicyIDs...))
	}
	if a.cfg.LicenseID != "" {
		opts = append(opts, WithExpectedLicenseID(a.cfg.LicenseID))
	}
	pair, err := VerifyLicenseAndMachine(at.LicenseFile, at.MachineFile, a.key.reveal(), a.value, a.cfg.TrustedKeys, opts...)
	if err != nil {
		return nil, err
	}
	if !constantTimeEqual(pair.License.Payload.Data.ID, at.LicenseID) ||
		!constantTimeEqual(pair.Machine.Payload.Data.ID, at.MachineID) {
		return nil, bundleInvalid("the bundle names other ids than its files")
	}
	exp := pair.Machine.Payload.Claims.ExpiresAt
	if (p.Meta.EXP != nil) != (exp != 0) || (p.Meta.EXP != nil && *p.Meta.EXP != exp) {
		return nil, bundleInvalid("the bundle expiry is not its machine file's")
	}
	return &VerifiedOffline{
		License: pair.License,
		Machine: pair.Machine,
		Bundle: OfflineBundleInfo{
			Kind: OfflineRequestKind(at.Kind), JTI: p.Meta.JTI, KeyID: p.Meta.KID,
			IssuedAt: p.Meta.IAT, ExpiresAt: exp, LicenseID: at.LicenseID, MachineID: at.MachineID,
		},
	}, nil
}

// openBundle runs steps 1 to 3 on a bundle text; liveOnly is true for an import.
func (a *OfflineActivator) openBundle(text string, liveOnly bool) (*offlineBundlePayload, offlineEnvelope, error) {
	env, err := parseOfflineEnvelope(text)
	if err != nil {
		return nil, env, err
	}
	payload, err := verifyOfflineEnvelope(env, a.cfg.TrustedKeys, liveOnly)
	if err != nil {
		return nil, env, err
	}
	if err := payload.checkShape(); err != nil {
		return nil, env, err
	}
	if err := a.checkAgainstConfig(payload); err != nil {
		return nil, env, err
	}
	return payload, env, nil
}

// ImportBundle installs the bundle that answers the pending request.
//
// The order is fixed and strict: the envelope signature is checked against
// the compiled-in key set before anything inside it is decoded, and nothing
// decrypted or parsed is returned or logged before that; then the bundle is
// matched to the pending request (kind, nonce and digest, constant time; the
// request must be at most 30 days old and not created more than 5 minutes
// ahead of the clock, and the bundle's iat at least 5 minutes before its
// creation), screened for replay and for being older than the installed one,
// refused when it is an activation while a bundle is installed, checked against
// the trusted time, and its licence and machine files go through
// VerifyLicenseAndMachine with encryption required. Only then is the new state
// stored, atomically, and the verified result returned.
//
// Errors: ErrOfflineBundleInvalid, ErrOfflineNoPendingRequest,
// ErrOfflineNonceMismatch, ErrOfflineBundleRevoked, ErrOfflineBundleOutdated,
// ErrOfflineAlreadyInstalled, ErrFileNotYetValid (the bundle was issued more
// than 60 seconds after the system clock), ErrClockRollback, ErrStateTampered,
// and whatever the pair verifier returns (ErrProductMismatch,
// ErrFingerprintMismatch, ErrLicenseMismatch, *ExpiredError, ...).
//
// Only a live (non-retired) key of TrustedKeys may have signed the bundle; a
// bundle already installed is later accepted from any key of the set.
//
// The time used is max(system clock, bundle iat) and the stored time mark is set
// to it, even when that lowers it: importing a renewal is how a device recovers
// from a clock that was once set far forward (ErrClockRollback on every start).
func (a *OfflineActivator) ImportBundle(bundleText string) (*VerifiedOffline, error) {
	payload, env, err := a.openBundle(bundleText, true)
	if err != nil {
		return nil, err
	}
	at := payload.Data.Attributes

	unlock, err := a.begin()
	if err != nil {
		return nil, err
	}
	defer unlock()
	st, _, err := a.load()
	if err != nil {
		return nil, err
	}
	// Revoked first: a deactivated bundle replayed later must say so, not
	// "no request pending".
	if st.hasTombstone(payload.Meta.JTI) {
		return nil, ErrOfflineBundleRevoked
	}
	sys := a.clock() // the one clock read of this call
	pending := st.livePending(sys)
	if pending == nil {
		return nil, ErrOfflineNoPendingRequest
	}
	if string(pending.Kind) != at.Kind ||
		!constantTimeEqual(pending.Nonce, at.RequestNonce) ||
		!constantTimeEqual(pending.Digest, at.RequestDigest) ||
		payload.Meta.IAT < pending.Created-pendingIATSkewSeconds {
		// A bundle issued before the request existed cannot be its answer.
		return nil, ErrOfflineNonceMismatch
	}
	if at.Kind == string(OfflineActivate) && st.Installed != nil {
		return nil, ErrOfflineAlreadyInstalled
	}
	if at.Kind == string(OfflineRenew) {
		inst := st.Installed
		if inst == nil {
			return nil, fmt.Errorf("%w: a renewal needs an installed bundle", ErrStateMissing)
		}
		if !constantTimeEqual(inst.LicenseID, at.LicenseID) || !constantTimeEqual(inst.MachineID, at.MachineID) ||
			payload.Meta.IAT <= inst.IAT {
			return nil, ErrOfflineBundleOutdated
		}
	}
	// A fresh server-signed bundle is the evidence for the time, so an import
	// does not consult the stored mark: it is the way out of a stuck
	// ErrClockRollback. A bundle issued ahead of the system clock is still refused.
	if payload.Meta.IAT > sys+bundleIssuedSkewSeconds {
		return nil, fmt.Errorf("%w: the bundle was issued after the system time", ErrFileNotYetValid)
	}
	now := max(sys, payload.Meta.IAT)
	verified, err := a.verifyPair(payload, now)
	if err != nil {
		return nil, err
	}
	st.Installed = &offlineInstalled{
		Bundle: canonicalBundle(env), JTI: payload.Meta.JTI, IAT: payload.Meta.IAT,
		EXP: verified.Bundle.ExpiresAt, LicenseID: at.LicenseID, MachineID: at.MachineID,
	}
	st.Pending = nil
	// A receipt says "this device has disabled itself"; this bundle makes that
	// false for its machine, so the receipt must not stay submittable. Same
	// locked write as the import.
	st.Receipts = slices.DeleteFunc(slices.Clone(st.Receipts), func(r offlineReceipt) bool {
		return constantTimeEqual(r.MachineID, at.MachineID)
	})
	st.HighWater = now
	if err := a.save(st, true); err != nil {
		return nil, err
	}
	return verified, nil
}

// VerifyInstalled re-verifies the installed bundle: call it at every start and
// before every gated feature. It repeats the signature, account, product and
// machine checks and verifies the files at the trusted time, so an expired
// bundle is *ExpiredError and a system clock set back is ErrClockRollback.
// Nothing installed is ErrStateMissing.
//
// A success raises the stored time mark to the system time (written at most
// once a minute). If that write fails the call fails too: a mark that cannot be
// kept is a clock check that silently stopped working.
func (a *OfflineActivator) VerifyInstalled() (*VerifiedOffline, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	verified, err := a.verifyInstalledOnce()
	if errors.Is(err, errInstalledChanged) {
		// Another activator renewed the bundle while this one was verified:
		// verify what is installed now, once.
		verified, err = a.verifyInstalledOnce()
		if errors.Is(err, errInstalledChanged) {
			return nil, fmt.Errorf("tamga: the installed bundle changed again while it was verified; call again: %w", err)
		}
	}
	return verified, err
}

// errInstalledChanged says the record's installed bundle is no longer the one
// a verification was about to report. It is internal: VerifyInstalled retries.
var errInstalledChanged = errors.New("tamga: the installed bundle changed")

func (a *OfflineActivator) verifyInstalledOnce() (*VerifiedOffline, error) {
	st, _, err := a.load()
	if err != nil {
		return nil, err
	}
	if st.Installed == nil {
		return nil, fmt.Errorf("%w: no bundle is installed", ErrStateMissing)
	}
	if st.hasTombstone(st.Installed.JTI) {
		return nil, ErrOfflineBundleRevoked
	}
	payload, _, err := a.openBundle(st.Installed.Bundle, false)
	if err != nil {
		return nil, err
	}
	sys := a.clock() // the one clock read of this call
	now, err := a.trustedNow(st, sys)
	if err != nil {
		return nil, err
	}
	if payload.Meta.IAT > now+bundleIssuedSkewSeconds {
		return nil, fmt.Errorf("%w: the installed bundle was issued after the trusted time", ErrFileNotYetValid)
	}
	verified, err := a.verifyPair(payload, now)
	if err != nil {
		return nil, err
	}
	if sys-st.HighWater >= highWaterPersistSeconds {
		if err := a.raiseHighWater(sys, st.Installed.JTI); err != nil {
			return nil, err
		}
	} else {
		a.memoHW = max(a.memoHW, sys)
	}
	return verified, nil
}

// raiseHighWater stores a time mark of at least sys. It never writes back the
// record VerifyInstalled loaded before its (slow) verification: under the
// store's lock it loads the record afresh and changes nothing but the mark, so
// a deactivation or renewal another activator stored meanwhile survives. The
// fresh record is checked again for what the call is about to report: the
// bundle that was verified must still be the installed one and must not have
// been deactivated, or the call fails instead of reporting it valid (a bundle
// replaced by a renewal is errInstalledChanged: the caller verifies again). A record
// that vanished is never created here. The caller holds a.mu.
func (a *OfflineActivator) raiseHighWater(sys int64, jti string) error {
	if locker, ok := a.state.(StateLocker); ok {
		unlock, err := locker.LockState()
		if err != nil {
			return err
		}
		defer unlock()
	}
	fresh, found, err := a.load()
	if err != nil {
		return err
	}
	if fresh.hasTombstone(jti) {
		return ErrOfflineBundleRevoked
	}
	if !found || fresh.Installed == nil {
		return fmt.Errorf("%w: the installed bundle was removed while it was verified", ErrStateMissing)
	}
	if fresh.Installed.JTI != jti {
		return errInstalledChanged
	}
	// The stored mark is the truth: another activator's import may have lowered
	// it on purpose, so this process's memo of an older, higher value is not
	// written back (save would apply it).
	fresh.HighWater = max(fresh.HighWater, sys)
	fresh.Writes++
	blob, err := a.sealer.seal(fresh)
	if err != nil {
		return err
	}
	if err := a.state.Store(blob); err != nil {
		return fmt.Errorf("tamga: store offline state: %w", err)
	}
	a.memoHW = fresh.HighWater
	return nil
}
