package tamga

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

const (
	// DefaultRollbackTolerance is how far behind its highest seen time the
	// system clock may be before OfflineActivator reports ErrClockRollback.
	DefaultRollbackTolerance = 300 * time.Second
	// MinRollbackTolerance is the smallest OfflineConfig.RollbackTolerance:
	// below a minute, ordinary clock adjustments would lock a device out.
	MinRollbackTolerance = 60 * time.Second
	// MaxRollbackTolerance is the largest OfflineConfig.RollbackTolerance.
	MaxRollbackTolerance = 3600 * time.Second

	// bundleIssuedSkewSeconds is how far ahead of the trusted time a bundle's
	// iat may lie.
	bundleIssuedSkewSeconds = 60
	// highWaterPersistSeconds spaces the writes that VerifyInstalled makes to
	// raise the stored time mark.
	highWaterPersistSeconds = 60
)

// OfflineConfig configures an OfflineActivator.
type OfflineConfig struct {
	// Fingerprint is this machine's fingerprint, from Detector.Detect or
	// CustomFingerprint(CanonicalFingerprint(...)). It is the same value the
	// application would send on online activation, and its provenance goes into
	// the request exactly as it would into metadata.fingerprint.
	Fingerprint FingerprintInput
	// TrustedKeys is the account's signing key set compiled into the build
	// (NewSigningKeySetFromPublicKeys). Never fill it from a fetched key set:
	// see GetSigningKeySet.
	TrustedKeys *SigningKeySet
	// State stores the sealed state record. Nil means a FileStateBackend in
	// DefaultOfflineStateDir, which does not exist on iOS and Android: pass a
	// backend there.
	State StateBackend
	// Clock returns the system time in Unix seconds. Nil means time.Now. It is
	// the one clock of the activator and also drives file expiry checks.
	Clock func() int64
	// AccountID and ProductID are the account and product this application
	// belongs to, as lower-case canonical UUIDs.
	AccountID string
	ProductID string
	// LicenseKey is the customer's licence key. It opens the encrypted files in
	// a bundle and seals the local state; it is never written anywhere.
	LicenseKey string
	// LicenseID is the licence's id. Optional: set it when the application
	// knows it, and a bundle for another licence is refused.
	LicenseID string
	// PageBaseURL is the console origin ("https://console.example.com"). When
	// set, a request also carries the URL of the offline activation page.
	PageBaseURL string
	// PolicyIDs, when set, restricts the bundle's files to these policies.
	PolicyIDs []string
	// RollbackTolerance is how far the system clock may fall behind the highest
	// time already seen before ErrClockRollback. Zero means
	// DefaultRollbackTolerance; otherwise it must lie between
	// MinRollbackTolerance and MaxRollbackTolerance.
	RollbackTolerance time.Duration
}

// OfflineActivator runs the offline (air-gapped) activation flow of one
// (account, product) on one machine. It does no networking: it builds a request
// for the customer to carry to the offline activation page, imports the signed
// bundle that comes back, and re-verifies it at every start against a trusted
// time that cannot be moved backwards by changing the system clock.
//
// It is safe for concurrent use inside one process. Two processes sharing one
// state store are not coordinated.
type OfflineActivator struct {
	state     StateBackend
	clock     func() int64
	sealer    offlineStateSealer
	scheme    string
	source    string
	value     string
	cfg       OfflineConfig
	mu        sync.Mutex
	tolerance int64
	memoHW    int64
}

// NewOfflineActivator validates cfg and returns an activator.
func NewOfflineActivator(cfg OfflineConfig) (*OfflineActivator, error) {
	tolerance := cfg.RollbackTolerance
	if tolerance == 0 {
		tolerance = DefaultRollbackTolerance
	}
	if tolerance < MinRollbackTolerance || tolerance > MaxRollbackTolerance {
		return nil, offlineConfigErr("RollbackTolerance must be %s to %s", MinRollbackTolerance, MaxRollbackTolerance)
	}
	cfg.PolicyIDs = slices.Clone(cfg.PolicyIDs)
	if !isCanonicalUUID(cfg.AccountID) || !isCanonicalUUID(cfg.ProductID) {
		return nil, offlineConfigErr("AccountID and ProductID must be lower-case canonical UUIDs")
	}
	if cfg.LicenseID != "" && !isCanonicalUUID(cfg.LicenseID) {
		return nil, offlineConfigErr("LicenseID must be a lower-case canonical UUID")
	}
	if cfg.LicenseKey == "" {
		return nil, offlineConfigErr("LicenseKey is required")
	}
	if cfg.TrustedKeys.Len() == 0 {
		return nil, offlineConfigErr("TrustedKeys must hold at least one ML-DSA-87 key")
	}
	if cfg.Fingerprint == nil {
		return nil, offlineConfigErr("Fingerprint is required")
	}
	value, scheme, source, err := fingerprintParts(cfg.Fingerprint)
	if err != nil {
		return nil, err
	}
	if cfg.PageBaseURL != "" {
		if _, err := normalizePageBaseURL(cfg.PageBaseURL); err != nil {
			return nil, err
		}
	}
	a := &OfflineActivator{
		cfg:       cfg,
		state:     cfg.State,
		clock:     cfg.Clock,
		tolerance: int64(tolerance / time.Second),
		value:     value, scheme: scheme, source: source,
		sealer: offlineStateSealer{licenseKey: cfg.LicenseKey, accountID: cfg.AccountID, productID: cfg.ProductID, fingerprint: value},
	}
	if a.clock == nil {
		a.clock = func() int64 { return time.Now().Unix() }
	}
	if a.state == nil {
		dir, err := DefaultOfflineStateDir(cfg.AccountID, cfg.ProductID)
		if err != nil {
			return nil, err
		}
		if a.state, err = NewFileStateBackend(dir); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// fingerprintParts reads the value and the provenance (scheme, source) a
// FingerprintInput describes.
func fingerprintParts(fp FingerprintInput) (value, scheme, source string, err error) {
	value, described := fp.fingerprintInput()
	entry, _ := described[metadataFingerprintKey].(map[string]any)
	scheme, _ = entry["scheme"].(string)
	source, _ = entry["source"].(string)
	if value == "" || scheme == "" {
		return "", "", "", offlineConfigErr("the fingerprint is empty")
	}
	return value, scheme, source, nil
}

func (a *OfflineActivator) load() (offlineState, bool, error) {
	blob, found, err := a.state.Load()
	if err != nil {
		return offlineState{}, false, fmt.Errorf("tamga: load offline state: %w", err)
	}
	if !found {
		return offlineState{V: offlineStateVersion}, false, nil
	}
	st, err := a.sealer.open(blob)
	if err != nil {
		return offlineState{}, true, err
	}
	return st, true, nil
}

// save stores st. The time mark only ever rises here, except when resetMark is
// set (a successful import): then st.HighWater is stored as it is, even if lower.
func (a *OfflineActivator) save(st offlineState, resetMark bool) error {
	st.Writes++
	if !resetMark {
		st.HighWater = max(st.HighWater, a.memoHW)
	}
	blob, err := a.sealer.seal(st)
	if err != nil {
		return err
	}
	if err := a.state.Store(blob); err != nil {
		return fmt.Errorf("tamga: store offline state: %w", err)
	}
	if resetMark {
		a.memoHW = st.HighWater
	} else {
		a.memoHW = max(a.memoHW, st.HighWater)
	}
	return nil
}

// trustedNow is max(system time, high-water mark), or ErrClockRollback when the
// system clock is behind the mark by more than the tolerance.
func (a *OfflineActivator) trustedNow(st offlineState) (int64, error) {
	sys := a.clock()
	hw := max(st.HighWater, a.memoHW)
	if sys+a.tolerance < hw {
		return 0, fmt.Errorf("%w: the clock reads %d, an earlier run saw %d", ErrClockRollback, sys, hw)
	}
	return max(sys, hw), nil
}

// TrustedNow returns the time offline verification trusts, in Unix seconds:
// the later of the system clock and the highest time this machine has seen. A
// system clock set back by more than the rollback tolerance is ErrClockRollback.
func (a *OfflineActivator) TrustedNow() (int64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st, _, err := a.load()
	if err != nil {
		return 0, err
	}
	return a.trustedNow(st)
}

// OfflineState says where this machine is in the offline flow.
type OfflineState string

// The states Status reports.
const (
	// OfflineNone: nothing has been requested or installed.
	OfflineNone OfflineState = "none"
	// OfflinePending: a request waits for its bundle and nothing is installed.
	OfflinePending OfflineState = "pending"
	// OfflineInstalled: a bundle is installed (a renewal may also be pending).
	OfflineInstalled OfflineState = "installed"
	// OfflineTombstoned: the installed bundle was deactivated here; the receipt
	// has to reach the server for the seat to come free.
	OfflineTombstoned OfflineState = "tombstoned"
)

// OfflineStatus is the result of Status.
type OfflineStatus struct {
	State OfflineState
	// PendingKind is the kind of the waiting request, "" when none.
	PendingKind OfflineRequestKind
	// ExpiresAt is the installed bundle's expiry in Unix seconds, 0 when it has
	// none or nothing is installed.
	ExpiresAt int64
	// ReceiptOutstanding reports a deactivation receipt that has not been
	// cleared yet (PendingReceipt shows it again).
	ReceiptOutstanding bool
}

// Status reports the offline state without verifying anything. A damaged
// record is ErrStateTampered. Call it at start-up instead of creating a new
// request: a request already waiting is shown again by PendingRequest.
func (a *OfflineActivator) Status() (OfflineStatus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st, _, err := a.load()
	if err != nil {
		return OfflineStatus{}, err
	}
	out := OfflineStatus{ReceiptOutstanding: st.Receipt != nil}
	if st.Pending != nil {
		out.PendingKind = st.Pending.Kind
	}
	switch {
	case st.Installed != nil:
		out.State, out.ExpiresAt = OfflineInstalled, st.Installed.EXP
	case st.Pending != nil:
		out.State = OfflinePending
	case st.Receipt != nil || len(st.Tombstones) > 0:
		out.State = OfflineTombstoned
	default:
		out.State = OfflineNone
	}
	return out, nil
}

// PendingRequest returns the activation or renewal request that is waiting for
// its bundle, exactly as it was created (same text, same nonce), so a restart
// between creating the request and importing the answer loses nothing. It is
// ErrOfflineNoPendingRequest when none is waiting.
func (a *OfflineActivator) PendingRequest() (*OfflineRequest, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st, _, err := a.load()
	if err != nil {
		return nil, err
	}
	if st.Pending == nil {
		return nil, ErrOfflineNoPendingRequest
	}
	return a.showAgain(st.Pending.Kind, st.Pending.Text)
}

// DiscardPending drops the waiting activation or renewal request, so that the
// next CreateRequest makes a new one. It does nothing when none is waiting.
func (a *OfflineActivator) DiscardPending() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	st, _, err := a.load()
	if err != nil {
		return err
	}
	if st.Pending == nil {
		return nil
	}
	st.Pending = nil
	return a.save(st, false)
}

// PendingReceipt returns the outstanding deactivation receipt again, exactly as
// created. It is ErrStateMissing when none is outstanding.
func (a *OfflineActivator) PendingReceipt() (*OfflineRequest, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st, _, err := a.load()
	if err != nil {
		return nil, err
	}
	if st.Receipt == nil {
		return nil, fmt.Errorf("%w: no deactivation receipt is outstanding", ErrStateMissing)
	}
	return a.showAgain(OfflineDeactivate, st.Receipt.Text)
}

// ClearDeactivationReceipt forgets the outstanding receipt. Call it once the
// receipt has reached the server (the page confirmed the seat is free). It does
// nothing when none is outstanding.
func (a *OfflineActivator) ClearDeactivationReceipt() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	st, _, err := a.load()
	if err != nil {
		return err
	}
	if st.Receipt == nil {
		return nil
	}
	st.Receipt = nil
	return a.save(st, false)
}

func (a *OfflineActivator) showAgain(kind OfflineRequestKind, text string) (*OfflineRequest, error) {
	return requestFromText(kind, text, a.value, a.cfg.AccountID, a.cfg.PageBaseURL)
}

func (a *OfflineActivator) fields(kind OfflineRequestKind, licenseID, machineID string, info OfflineMachineInfo) (offlineRequestFields, error) {
	nonce, err := newOfflineNonce()
	if err != nil {
		return offlineRequestFields{}, err
	}
	return offlineRequestFields{
		kind: kind, accountID: a.cfg.AccountID, productID: a.cfg.ProductID,
		licenseID: licenseID, machineID: machineID,
		fingerprint: a.value, scheme: a.scheme, source: a.source,
		machine: info, nonce: nonce, iat: a.clock(), sdk: userAgent,
	}, nil
}

// CreateRequest builds an activation or renewal request and records it as the
// pending one. It is idempotent: while a request of the same kind is already
// pending, that same request is returned (info is not consulted again), so a
// caller that restarts does not strand the bundle the customer is about to
// bring back. A pending request of the other kind is replaced; DiscardPending
// drops one explicitly. A renewal needs an installed bundle (ErrStateMissing
// otherwise). Deactivation has its own call, CreateDeactivationReceipt.
//
// An outstanding deactivation receipt is never touched, so a device can
// activate again while its old seat is still being released.
//
// Activation can start from a damaged state record (ErrStateTampered): that is
// the recovery path. It starts from an empty record, which also forgets the
// time mark and the revoked-bundle list (a rollback-mark reset the server's own
// offline_ttl and seat limits bound), and the server adopts the same machine
// instead of using a second seat. Nothing else resets a damaged record by itself.
func (a *OfflineActivator) CreateRequest(kind OfflineRequestKind, info OfflineMachineInfo) (*OfflineRequest, error) {
	if kind != OfflineActivate && kind != OfflineRenew {
		return nil, offlineConfigErr("CreateRequest builds activate and renew requests; use CreateDeactivationReceipt for deactivate")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	st, _, err := a.load()
	if err != nil {
		if kind != OfflineActivate || !errors.Is(err, ErrStateTampered) {
			return nil, err
		}
		st = offlineState{V: offlineStateVersion}
	}
	if st.Pending != nil && st.Pending.Kind == kind {
		return a.showAgain(kind, st.Pending.Text)
	}
	licenseID, machineID := a.cfg.LicenseID, ""
	if kind == OfflineRenew {
		if st.Installed == nil {
			return nil, fmt.Errorf("%w: a renewal needs an installed bundle", ErrStateMissing)
		}
		licenseID, machineID = st.Installed.LicenseID, st.Installed.MachineID
	}
	f, err := a.fields(kind, licenseID, machineID, info)
	if err != nil {
		return nil, err
	}
	req, digest, err := finishOfflineRequest(f, a.cfg.PageBaseURL)
	if err != nil {
		return nil, err
	}
	st.Pending = &offlinePending{
		Kind: kind, Nonce: f.nonce, Digest: digest, Text: req.Text,
		LicenseID: licenseID, MachineID: machineID, Created: f.iat,
	}
	if err := a.save(st, false); err != nil {
		return nil, err
	}
	return req, nil
}

// CreateDeactivationReceipt hands this machine's seat back. It first records
// the deactivation locally (the installed bundle's id joins the revoked list,
// the bundle is removed and the licence stops verifying) and only then returns
// the receipt, so a crash in between leaves the licence disabled, never the seat
// held. The customer carries the receipt to the offline activation page, which
// releases the seat.
//
// It is idempotent: while a receipt is outstanding, the same receipt is
// returned again (PendingReceipt does the same without the call). It stays
// until ClearDeactivationReceipt. With no receipt and no installed bundle there
// is nothing to receipt: ErrStateMissing. A renewal still pending is dropped,
// since nothing is left to renew.
func (a *OfflineActivator) CreateDeactivationReceipt() (*OfflineRequest, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st, _, err := a.load()
	if err != nil {
		return nil, err
	}
	if st.Receipt != nil {
		return a.showAgain(OfflineDeactivate, st.Receipt.Text)
	}
	if st.Installed == nil {
		return nil, fmt.Errorf("%w: there is no installed bundle to deactivate", ErrStateMissing)
	}
	f, err := a.fields(OfflineDeactivate, st.Installed.LicenseID, st.Installed.MachineID, OfflineMachineInfo{})
	if err != nil {
		return nil, err
	}
	req, digest, err := finishOfflineRequest(f, a.cfg.PageBaseURL)
	if err != nil {
		return nil, err
	}
	st = st.withTombstone(st.Installed.JTI)
	st.Receipt = &offlineReceipt{
		Nonce: f.nonce, Digest: digest, Text: req.Text,
		LicenseID: st.Installed.LicenseID, MachineID: st.Installed.MachineID, Created: f.iat,
	}
	st.Installed = nil
	if st.Pending != nil && st.Pending.Kind == OfflineRenew {
		st.Pending = nil
	}
	if err := a.save(st, false); err != nil {
		return nil, err
	}
	return req, nil
}
