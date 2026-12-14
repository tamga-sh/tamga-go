package tamga_test

// A27: no lost updates between activators that share one store.

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tamga "github.com/tamga-sh/tamga-go"
)

// hookBackend lets a test run code at chosen points of a call that uses it:
// after the n-th Load has returned, and when a lock is requested.
type hookBackend struct {
	afterLoad func(n int32)
	tamga.MemoryStateBackend
	hookMu      sync.Mutex
	hideFromNth int32 // from this Load on, report the record as missing (0: never)
	loads       atomic.Int32
	stores      atomic.Int32
	held        atomic.Int32 // state locks currently held through this backend
}

func (b *hookBackend) Load() ([]byte, bool, error) {
	data, found, err := b.MemoryStateBackend.Load()
	n := b.loads.Add(1)
	if b.hideFromNth != 0 && n >= b.hideFromNth {
		data, found = nil, false
	}
	if hook := b.afterLoadHook(); hook != nil {
		hook(n)
	}
	return data, found, err
}

func (b *hookBackend) afterLoadHook() func(int32) {
	b.hookMu.Lock()
	defer b.hookMu.Unlock()
	return b.afterLoad
}

func (b *hookBackend) setAfterLoad(hook func(int32)) {
	b.hookMu.Lock()
	defer b.hookMu.Unlock()
	b.afterLoad = hook
}

func (b *hookBackend) Store(data []byte) error {
	b.stores.Add(1)
	return b.MemoryStateBackend.Store(data)
}

func (b *hookBackend) LockState() (func(), error) {
	unlock, err := b.MemoryStateBackend.LockState()
	if err != nil {
		return nil, err
	}
	b.held.Add(1)
	return func() {
		b.held.Add(-1)
		unlock()
	}, nil
}

// deactivateElsewhere runs second.CreateDeactivationReceipt in a goroutine and
// returns a channel that yields its error when it has finished.
func deactivateElsewhere(second *tamga.OfflineActivator) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := second.CreateDeactivationReceipt()
		done <- err
	}()
	return done
}

func assertDeactivated(t *testing.T, h *harness, jti string) {
	t.Helper()
	check := h.other()
	st, err := check.Status()
	if err != nil || st.State != tamga.OfflineTombstoned || !st.ReceiptOutstanding {
		t.Fatalf("the deactivation was lost: %+v, %v", st, err)
	}
	if _, err := check.VerifyInstalled(); err == nil {
		t.Fatal("the deactivated bundle verifies again")
	}
	if list, _ := check.PendingReceipts(); len(list) != 1 || list[0].JTI != jti {
		t.Fatalf("receipts = %+v", list)
	}
}

// A27 and A34: a deactivation stored between VerifyInstalled's read and its
// write survives, and the call does not report the deactivated bundle as valid.
func TestOffline_VerifyInstalledNeverWritesBackAStaleRecordAndNeverReportsTheRevokedBundle(t *testing.T) {
	hb := &hookBackend{}
	h := newHarness(t, func(c *tamga.OfflineConfig) { c.State = hb })
	installed := h.install()
	second := h.other()
	h.now.Store(t0 + 120) // far enough for VerifyInstalled to persist the time mark

	var once sync.Once
	first := hb.loads.Load() + 1
	hb.setAfterLoad(func(n int32) {
		if n != first {
			return
		}
		once.Do(func() {
			// VerifyInstalled holds no lock yet, so the deactivation completes right here.
			if err := <-deactivateElsewhere(second); err != nil {
				t.Errorf("CreateDeactivationReceipt: %v", err)
			}
		})
	})
	_, err := h.act.VerifyInstalled()
	hb.setAfterLoad(nil)
	if !errors.Is(err, tamga.ErrOfflineBundleRevoked) {
		t.Fatalf("VerifyInstalled = %v, want OFFLINE_BUNDLE_REVOKED: the bundle was deactivated meanwhile", err)
	}
	assertDeactivated(t, h, installed.Bundle.JTI)
}

// F2-GO-2: the re-load and the write happen under the store's lock; that lock
// is what keeps a writer that arrives between them out. Checked directly: the
// lock is held at the instant of the re-load, with no timing involved.
func TestOffline_RaiseHighWaterHoldsTheStoreLockFromReloadToWrite(t *testing.T) {
	hb := &hookBackend{}
	h := newHarness(t, func(c *tamga.OfflineConfig) { c.State = hb })
	h.install()
	h.now.Store(t0 + 120)

	reload := hb.loads.Load() + 2 // the first Load starts the call, the second is the re-load
	var heldAtReload atomic.Int32
	heldAtReload.Store(-1)
	hb.setAfterLoad(func(n int32) {
		if n == reload {
			heldAtReload.Store(hb.held.Load())
		}
	})
	_, err := h.act.VerifyInstalled()
	hb.setAfterLoad(nil)
	if err != nil {
		t.Fatalf("VerifyInstalled = %v", err)
	}
	if got := heldAtReload.Load(); got != 1 {
		t.Fatalf("state locks held at the re-load = %d, want 1: a writer could slip in before the write", got)
	}
	if hb.held.Load() != 0 {
		t.Fatal("the state lock was not released")
	}
}

// A34: the re-load never creates a record from nothing.
func TestOffline_VerifyInstalledDoesNotCreateARecordThatVanished(t *testing.T) {
	hb := &hookBackend{}
	h := newHarness(t, func(c *tamga.OfflineConfig) { c.State = hb })
	h.install()
	h.now.Store(t0 + 120)
	stores := hb.stores.Load()
	hb.hideFromNth = hb.loads.Load() + 2 // the re-load finds nothing
	_, err := h.act.VerifyInstalled()
	wantErr(t, err, tamga.ErrStateMissing)
	if hb.stores.Load() != stores {
		t.Fatal("a record was written although the re-load found none")
	}
}

func TestStateLocker_ActivatorsOnOneFileStoreExcludeEachOther(t *testing.T) {
	dir := t.TempDir()
	first, err := tamga.NewFileStateBackend(dir)
	if err != nil {
		t.Fatal(err)
	}
	second, _ := tamga.NewFileStateBackend(dir)
	for name, pair := range map[string][2]tamga.StateLocker{
		"file":   {first, second},
		"memory": {new(tamga.MemoryStateBackend), nil},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := pair[0], pair[1]
			if b == nil {
				b = a
			}
			unlock, err := a.LockState()
			if err != nil {
				t.Fatal(err)
			}
			acquired := make(chan struct{})
			go func() {
				release, err := b.LockState()
				if err != nil {
					t.Error(err)
					return
				}
				close(acquired)
				release()
			}()
			select {
			case <-acquired:
				t.Fatal("the second lock was granted while the first was held")
			case <-time.After(150 * time.Millisecond):
			}
			unlock()
			select {
			case <-acquired:
			case <-time.After(5 * time.Second):
				t.Fatal("the second lock was never granted after the first was released")
			}
		})
	}
}

// F2-GO-7: a time mark another activator lowered on purpose (an import resets
// it) is not raised again from this process's memo of an older value.
func TestOffline_RaiseHighWaterDoesNotReapplyAStaleMemo(t *testing.T) {
	h := newHarness(t)
	h.install()
	h.now.Store(t0 + 500)
	if _, err := h.act.VerifyInstalled(); err != nil { // memo and stored mark: t0+500
		t.Fatal(err)
	}
	tamga.RewriteOfflineState(t, h.act, func(m map[string]any) { m["high_water"] = float64(t0 + 100) })
	h.now.Store(t0 + 450) // within the rollback tolerance of the memo
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}
	var stored float64
	tamga.RewriteOfflineState(t, h.act, func(m map[string]any) { stored, _ = m["high_water"].(float64) })
	if int64(stored) != t0+450 {
		t.Fatalf("stored mark = %d, want %d: the stale memo %d was written back", int64(stored), t0+450, t0+500)
	}
}

// A34b: a renewal another activator stored between the read and the re-load is
// a valid newer bundle: the call verifies it and reports it, never STATE_MISSING.
func TestOffline_VerifyInstalledReportsABundleRenewedMeanwhile(t *testing.T) {
	hb := &hookBackend{}
	h := newHarness(t, func(c *tamga.OfflineConfig) { c.State = hb })
	old := h.install()
	second := h.other()
	h.now.Store(t0 + 120)

	var renewed *tamga.VerifiedOffline
	var once sync.Once
	first := hb.loads.Load() + 1
	hb.setAfterLoad(func(n int32) {
		if n != first {
			return
		}
		once.Do(func() {
			req, err := second.CreateRequest(tamga.OfflineRenew, tamga.OfflineMachineInfo{})
			if err != nil {
				t.Errorf("CreateRequest: %v", err)
				return
			}
			if renewed, err = second.ImportBundle(h.bundle(req)); err != nil {
				t.Errorf("ImportBundle: %v", err)
			}
		})
	})
	got, err := h.act.VerifyInstalled()
	hb.setAfterLoad(nil)
	if err != nil || renewed == nil {
		t.Fatalf("VerifyInstalled = %v (renewed %v): a valid newer bundle is installed", err, renewed)
	}
	if got.Bundle.JTI != renewed.Bundle.JTI || got.Bundle.JTI == old.Bundle.JTI {
		t.Fatalf("reported jti %s, want the renewed %s (not the old %s)", got.Bundle.JTI, renewed.Bundle.JTI, old.Bundle.JTI)
	}
}
