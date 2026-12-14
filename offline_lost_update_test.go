package tamga_test

// A27: no lost updates between activators that share one store.

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tamga "github.com/tamga-sh/tamga-go"
)

// hookBackend calls afterLoad once a Load has returned, so a test can run a
// second activator between another one's read and its write.
type hookBackend struct {
	afterLoad func()
	tamga.MemoryStateBackend
	loads atomic.Int32
}

func (b *hookBackend) Load() ([]byte, bool, error) {
	data, found, err := b.MemoryStateBackend.Load()
	b.loads.Add(1)
	if hook := b.afterLoad; hook != nil {
		hook()
	}
	return data, found, err
}

func TestOffline_VerifyInstalledNeverWritesBackAStaleRecord(t *testing.T) {
	hb := &hookBackend{}
	h := newHarness(t, func(c *tamga.OfflineConfig) { c.State = hb })
	installed := h.install()
	second := h.other()
	h.now.Store(t0 + 120) // far enough for VerifyInstalled to persist the time mark

	var done sync.WaitGroup
	var once sync.Once
	hb.afterLoad = func() {
		once.Do(func() {
			// The other activator deactivates right after VerifyInstalled read the record.
			done.Add(1)
			go func() {
				defer done.Done()
				if _, err := second.CreateDeactivationReceipt(); err != nil {
					t.Errorf("CreateDeactivationReceipt: %v", err)
				}
			}()
			time.Sleep(50 * time.Millisecond) // let it finish before the first one writes
		})
	}
	_, _ = h.act.VerifyInstalled()
	done.Wait()
	hb.afterLoad = nil

	check := h.other()
	st, err := check.Status()
	if err != nil || st.State != tamga.OfflineTombstoned || !st.ReceiptOutstanding {
		t.Fatalf("the deactivation was lost: %+v, %v", st, err)
	}
	if _, err := check.VerifyInstalled(); err == nil {
		t.Fatal("the deactivated bundle verifies again")
	}
	list, _ := check.PendingReceipts()
	if len(list) != 1 || list[0].JTI != installed.Bundle.JTI {
		t.Fatalf("receipts = %+v", list)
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
