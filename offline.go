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
//
// Use it through the pointer NewOfflineActivator returns; a copy is rejected by
// go vet (it holds a sync.Mutex). The licence key is held in a redacting type
// and not kept in the copy of the configuration the activator keeps.
type OfflineActivator struct {
	state     StateBackend
	clock     func() int64
	sealer    offlineStateSealer
	scheme    string
	source    string
	value     string
	key       secretString
	cfg       OfflineConfig
	tolerance int64
	memoHW    int64
	mu        sync.Mutex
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
	key := secretString(cfg.LicenseKey)
	cfg.LicenseKey = ""
	a := &OfflineActivator{
		key:       key,
		cfg:       cfg,
		state:     cfg.State,
		clock:     cfg.Clock,
		tolerance: int64(tolerance / time.Second),
		value:     value, scheme: scheme, source: source,
		sealer: offlineStateSealer{licenseKey: key, accountID: cfg.AccountID, productID: cfg.ProductID, fingerprint: value},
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
//
// sys is the one clock read of the public call that asks; a call never reads
// the clock twice, so two checks inside it cannot disagree about the time.
func (a *OfflineActivator) trustedNow(st offlineState, sys int64) (int64, error) {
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
	return a.trustedNow(st, a.clock())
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
	// cleared yet (PendingReceipts shows them again).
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
	if st.Installed != nil && st.hasTombstone(st.Installed.JTI) {
		return OfflineStatus{}, ErrOfflineBundleRevoked
	}
	out := OfflineStatus{ReceiptOutstanding: len(st.Receipts) > 0}
	pending := st.livePending(a.clock())
	if pending != nil {
		out.PendingKind = pending.Kind
	}
	switch {
	case st.Installed != nil:
		out.State, out.ExpiresAt = OfflineInstalled, st.Installed.EXP
	case pending != nil:
		out.State = OfflinePending
	case len(st.Receipts) > 0 || len(st.Tombstones) > 0:
		out.State = OfflineTombstoned
	default:
		out.State = OfflineNone
	}
	return out, nil
}

// PendingRequest returns the activation or renewal request that is waiting for
// its bundle, exactly as it was created (same text, same nonce), so a restart
// between creating the request and importing the answer loses nothing. A
// request waits 30 days, the server's own freshness window; it is
// ErrOfflineNoPendingRequest when none is waiting or the last one expired.
func (a *OfflineActivator) PendingRequest() (*OfflineRequest, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st, _, err := a.load()
	if err != nil {
		return nil, err
	}
	pending := st.livePending(a.clock())
	if pending == nil {
		return nil, ErrOfflineNoPendingRequest
	}
	return a.showAgain(pending.Kind, pending.Text)
}

// DiscardPending drops the waiting activation or renewal request, so that the
// next CreateRequest makes a new one. It does nothing when none is waiting.
//
// It is the first step of the recovery from OFFLINE_REPLAY_EXPIRED (the page
// answered that the bundle already issued for the request has expired) and from
// an import that fails because the bundle has already expired: discard, create
// a new request, fetch a new bundle.
func (a *OfflineActivator) DiscardPending() error {
	unlock, err := a.beginWhen(func(st offlineState) bool { return st.Pending != nil })
	if err != nil {
		return err
	}
	defer unlock()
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

// OfflineReceipt is one deactivation receipt that has not been delivered yet.
type OfflineReceipt struct {
	// Request is the receipt to carry to the offline activation page.
	Request *OfflineRequest
	// JTI is the id of the bundle the receipt released; it keys
	// ClearDeactivationReceipt.
	JTI string
	// LicenseID and MachineID are the licence and machine whose seat the
	// receipt releases.
	LicenseID string
	MachineID string
	// Created is when the text of Request was issued, in Unix seconds. A
	// receipt older than a week is re-minted when shown (see PendingReceipts),
	// so this moves forward then.
	Created int64
}

// receiptRemintAge is how old a receipt's request may get before it is shown
// as a fresh one: the server refuses a request older than 30 days. One dated
// more than pendingFutureSkewSeconds ahead of the clock is re-minted as well.
const receiptRemintAge = 7 * 24 * 3600

// PendingReceipts returns every deactivation receipt still waiting to be
// delivered, oldest first. The list is empty when none is. A receipt whose
// request is more than 7 days old is re-minted first (fresh nonce and issue
// time, same jti, licence and machine) and stored, because the server answers
// OFFLINE_REQUEST_EXPIRED to a request older than 30 days and an expired
// receipt would leave its seat taken.
func (a *OfflineActivator) PendingReceipts() ([]OfflineReceipt, error) {
	sys := a.clock() // the one clock read of this call
	unlock, locked, _ := a.beginBestEffort(func(st offlineState) bool {
		now := a.receiptNow(st, sys)
		return slices.ContainsFunc(st.Receipts, func(r offlineReceipt) bool { return receiptIsStale(r, now) })
	})
	defer unlock()
	st, _, err := a.load()
	if err != nil {
		return nil, err
	}
	// A store that cannot be locked (read-only, timed out, no lock support)
	// must not hide the receipts that free a seat: they are re-minted in
	// memory and nothing is persisted.
	st, err = a.remintStaleReceipts(st, sys, locked)
	if err != nil {
		return nil, err
	}
	out := make([]OfflineReceipt, 0, len(st.Receipts))
	for _, r := range st.Receipts {
		req, err := a.showAgain(OfflineDeactivate, r.Text)
		if err != nil {
			// One unusable page URL must not hide the other receipts or this
			// one's jti: list the receipt without its URL.
			req, _ = requestFromText(OfflineDeactivate, r.Text, a.value, a.cfg.AccountID, "")
		}
		out = append(out, OfflineReceipt{Request: req, JTI: r.JTI, LicenseID: r.LicenseID, MachineID: r.MachineID, Created: r.Created})
	}
	return out, nil
}

// receiptNow is the trusted time a receipt is judged and minted against, not
// the raw system clock, and without the rollback check: a clock set back must
// neither re-mint a receipt on every call (everything would look future-dated)
// nor hide the receipts.
func (a *OfflineActivator) receiptNow(st offlineState, sys int64) int64 {
	return max(sys, st.HighWater, a.memoHW)
}

func receiptIsStale(r offlineReceipt, now int64) bool {
	return now-r.Created > receiptRemintAge || r.Created-now > pendingFutureSkewSeconds
}

// remintStaleReceipts replaces the request of every receipt older than
// receiptRemintAge, or dated ahead of the trusted time, by a fresh one for the
// same jti, licence and machine, and stores the record when anything changed.
// A record that cannot be stored does not fail it: every receipt stays listable. The caller holds a.mu.
func (a *OfflineActivator) remintStaleReceipts(st offlineState, sys int64, persist bool) (offlineState, error) {
	now := a.receiptNow(st, sys)
	receipts := slices.Clone(st.Receipts)
	changed := false
	for i, r := range receipts {
		if !receiptIsStale(r, now) {
			continue
		}
		f, err := a.fields(OfflineDeactivate, r.LicenseID, r.MachineID, OfflineMachineInfo{}, now)
		if err != nil {
			return st, err
		}
		req, _, err := finishOfflineRequest(f, a.cfg.PageBaseURL)
		if err != nil {
			return st, err // no entropy: nothing can be minted, and nothing else would work either
		}
		receipts[i].Text, receipts[i].Created = req.Text, now
		changed = true
	}
	if !changed {
		return st, nil
	}
	st.Receipts = receipts
	st.HighWater = max(st.HighWater, now)
	// A failed write is not fatal: the caller still gets the re-minted text
	// from st, and the next call mints again.
	if persist {
		_ = a.save(st, false)
	}
	return st, nil
}

// ClearDeactivationReceipt forgets the receipt of the bundle with this jti.
// Call it once that receipt has reached the server (the page confirmed the seat
// is free). It does nothing when there is no such receipt.
func (a *OfflineActivator) ClearDeactivationReceipt(jti string) error {
	unlock, err := a.beginWhen(func(st offlineState) bool {
		return slices.ContainsFunc(st.Receipts, func(r offlineReceipt) bool { return r.JTI == jti })
	})
	if err != nil {
		return err
	}
	defer unlock()
	st, _, err := a.load()
	if err != nil {
		return err
	}
	kept := slices.DeleteFunc(slices.Clone(st.Receipts), func(r offlineReceipt) bool { return r.JTI == jti })
	if len(kept) == len(st.Receipts) {
		return nil
	}
	st.Receipts = kept
	return a.save(st, false)
}

func (a *OfflineActivator) showAgain(kind OfflineRequestKind, text string) (*OfflineRequest, error) {
	return requestFromText(kind, text, a.value, a.cfg.AccountID, a.cfg.PageBaseURL)
}

func (a *OfflineActivator) fields(kind OfflineRequestKind, licenseID, machineID string, info OfflineMachineInfo, now int64) (offlineRequestFields, error) {
	nonce, err := newOfflineNonce()
	if err != nil {
		return offlineRequestFields{}, err
	}
	return offlineRequestFields{
		kind: kind, accountID: a.cfg.AccountID, productID: a.cfg.ProductID,
		licenseID: licenseID, machineID: machineID,
		fingerprint: a.value, scheme: a.scheme, source: a.source,
		machine: info, nonce: nonce, iat: now, sdk: userAgent,
	}, nil
}

// CreateRequest builds an activation or renewal request and records it as the
// pending one. It is idempotent: while a request of the same kind is already
// pending, that same request is returned (info is not consulted again), so a
// caller that restarts does not strand the bundle the customer is about to
// bring back; DiscardPending drops one explicitly. A renewal needs an installed
// bundle (ErrStateMissing otherwise) and an activation is refused while one is
// installed (ErrOfflineAlreadyInstalled): renew it or deactivate it first, so a
// seat is never silently stranded. Deactivation has its own call,
// CreateDeactivationReceipt.
//
// Creating a request never touches an outstanding deactivation receipt, so a
// device can ask to activate again while an old seat is still being released.
// Importing the answering bundle voids the receipts of that bundle's machine.
//
// Activation can start from a damaged state record (ErrStateTampered): that is
// the recovery path. It starts from an empty record, exactly as if the file had
// been deleted: the time mark (also the in-process one), the revoked-bundle
// list and every outstanding receipt are gone (a lost receipt means the vendor
// frees that seat in the console). The server's own offline_ttl and seat limits
// bound the rollback this allows, and it adopts the same machine instead of
// using a second seat. Nothing else resets a damaged record by itself.
func (a *OfflineActivator) CreateRequest(kind OfflineRequestKind, info OfflineMachineInfo) (*OfflineRequest, error) {
	if kind != OfflineActivate && kind != OfflineRenew {
		return nil, offlineConfigErr("CreateRequest builds activate and renew requests; use CreateDeactivationReceipt for deactivate")
	}
	unlock, err := a.begin()
	if err != nil {
		return nil, err
	}
	defer unlock()
	st, _, err := a.load()
	if err != nil {
		if kind != OfflineActivate || !errors.Is(err, ErrStateTampered) {
			return nil, err
		}
		// A1: start over from an empty record, and forget the in-process
		// time mark too, so "the mark is reset" holds in this process as well.
		st = offlineState{V: offlineStateVersion}
		a.memoHW = 0
	}
	if kind == OfflineActivate && st.Installed != nil {
		return nil, ErrOfflineAlreadyInstalled
	}
	now := a.clock()
	if pending := st.livePending(now); pending != nil && pending.Kind == kind {
		return a.showAgain(kind, pending.Text)
	}
	licenseID, machineID := a.cfg.LicenseID, ""
	if kind == OfflineRenew {
		if st.Installed == nil {
			return nil, fmt.Errorf("%w: a renewal needs an installed bundle", ErrStateMissing)
		}
		licenseID, machineID = st.Installed.LicenseID, st.Installed.MachineID
	}
	f, err := a.fields(kind, licenseID, machineID, info, now)
	if err != nil {
		return nil, err
	}
	req, digest, err := finishOfflineRequest(f, a.cfg.PageBaseURL)
	if err != nil {
		return nil, err
	}
	st.Pending = &offlinePending{Kind: kind, Nonce: f.nonce, Digest: digest, Text: req.Text, Created: f.iat}
	if err := a.save(st, false); err != nil {
		return nil, err
	}
	return req, nil
}

// CreateDeactivationReceipt hands this machine's seat back. With a bundle
// installed it first records the deactivation locally (the bundle's id joins the
// revoked list, the bundle is removed and the licence stops verifying) and only
// then returns the receipt, so a crash in between leaves the licence disabled,
// never the seat held. The customer carries the receipt to the offline
// activation page, which releases the seat.
//
// Receipts are a list, one per deactivated bundle, because replacing an
// undelivered receipt would strand its seat: two deactivations of different
// machines give two receipts, both in PendingReceipts, each until its
// ClearDeactivationReceipt. Importing an activate or renew bundle for a machine
// voids that machine's receipts (the device has enabled itself again, so the
// receipt's statement is false); another machine's receipts stay. At most 16
// wait at once; one more is
// ErrOfflineReceiptLimit and leaves the installed bundle alone. With nothing
// installed the most recent outstanding receipt is returned again, and with no
// receipt either it is ErrStateMissing. A renewal still pending is dropped,
// since nothing is left to renew.
func (a *OfflineActivator) CreateDeactivationReceipt() (*OfflineRequest, error) {
	unlock, locked, lockErr := a.beginBestEffort(func(offlineState) bool { return true })
	defer unlock()
	st, _, err := a.load()
	if err != nil {
		return nil, err
	}
	if !locked && (st.Installed != nil || len(st.Receipts) == 0) {
		// Writing a new receipt needs the lock; only showing one again does not.
		return nil, lockErr
	}
	inst := st.Installed
	if inst == nil {
		if len(st.Receipts) > 0 {
			if st, err = a.remintStaleReceipts(st, a.clock(), locked); err != nil {
				return nil, err
			}
			return a.showAgain(OfflineDeactivate, st.Receipts[len(st.Receipts)-1].Text)
		}
		return nil, fmt.Errorf("%w: there is no installed bundle to deactivate", ErrStateMissing)
	}
	if len(st.Receipts) >= maxOfflineReceipts {
		return nil, ErrOfflineReceiptLimit
	}
	f, err := a.fields(OfflineDeactivate, inst.LicenseID, inst.MachineID, OfflineMachineInfo{}, a.clock())
	if err != nil {
		return nil, err
	}
	req, _, err := finishOfflineRequest(f, a.cfg.PageBaseURL)
	if err != nil {
		return nil, err
	}
	st = st.withTombstone(inst.JTI)
	st.Receipts = append(slices.Clone(st.Receipts), offlineReceipt{
		JTI: inst.JTI, Text: req.Text, LicenseID: inst.LicenseID, MachineID: inst.MachineID, Created: f.iat,
	})
	st.Installed = nil
	if st.Pending != nil && st.Pending.Kind == OfflineRenew {
		st.Pending = nil
	}
	if err := a.save(st, false); err != nil {
		return nil, err
	}
	return req, nil
}

// begin takes the activator's mutex and, when the store can lock, the store's
// lock, held until the returned function runs: every read-modify-write of the
// record happens under it so another activator's update is never lost.
func (a *OfflineActivator) begin() (func(), error) {
	return a.beginWhen(func(offlineState) bool { return true })
}

// beginBestEffort is beginWhen for a call that can still answer from the record
// when the store cannot be locked: it then holds only the activator's mutex,
// reports locked=false with the lock error, and the caller must persist nothing.
func (a *OfflineActivator) beginBestEffort(writes func(offlineState) bool) (unlock func(), locked bool, lockErr error) {
	unlock, err := a.beginWhen(writes)
	if err != nil {
		a.mu.Lock()
		return a.mu.Unlock, false, err
	}
	return unlock, true, nil
}

// beginWhen is begin for a call that writes only sometimes: the store's lock
// is taken only when writes(record) says the call will change the record, so a
// call with nothing to do never creates the state directory or the lock file
// and works on a read-only store. The record is read once without the lock to
// decide; the caller reads it again under whatever it holds, so a record that
// changed in between is still handled correctly. A record that cannot be read
// is left for the caller's own read to report.
func (a *OfflineActivator) beginWhen(writes func(offlineState) bool) (func(), error) {
	a.mu.Lock()
	locker, ok := a.state.(StateLocker)
	if !ok {
		return a.mu.Unlock, nil
	}
	if st, found, err := a.load(); err == nil && (!found || !writes(st)) {
		return a.mu.Unlock, nil
	}
	unlock, err := locker.LockState()
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	return func() {
		unlock()
		a.mu.Unlock()
	}, nil
}
