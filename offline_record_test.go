package tamga_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tamga "github.com/tamga-sh/tamga-go"
	"github.com/tamga-sh/tamga-go/tamgatest"
)

func TestOffline_StateTamper(t *testing.T) {
	h := newHarness(t)
	h.install()
	pending := h.bundle(h.request(tamga.OfflineRenew), func(s *tamgatest.OfflineBundleSpec) {
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+10, 0), ExpiresAt: time.Unix(t0+3000, 0)}
	})
	flip(t, h.backend, 20)
	_, err := h.act.VerifyInstalled()
	wantErr(t, err, tamga.ErrStateTampered)
	_, err = h.act.Status()
	wantErr(t, err, tamga.ErrStateTampered)
	_, err = h.act.TrustedNow()
	wantErr(t, err, tamga.ErrStateTampered)
	_, err = h.act.CreateDeactivationReceipt()
	wantErr(t, err, tamga.ErrStateTampered)
	_, err = h.act.CreateRequest(tamga.OfflineRenew, tamga.OfflineMachineInfo{})
	wantErr(t, err, tamga.ErrStateTampered)
	_, err = h.act.ImportBundle(pending)
	wantErr(t, err, tamga.ErrStateTampered)
}

func TestOffline_RecoveryFromDamagedOrMissingStateIsANewActivation(t *testing.T) {
	h := newHarness(t)
	h.install()
	flip(t, h.backend, 20)
	req := h.request(tamga.OfflineActivate)
	if _, err := h.act.ImportBundle(h.bundle(req)); err != nil {
		t.Fatalf("recovery import: %v", err)
	}
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}

	h = newHarness(t)
	_, err := h.act.VerifyInstalled()
	wantErr(t, err, tamga.ErrStateMissing)
	if n, err := h.act.TrustedNow(); err != nil || n != t0 {
		t.Fatalf("TrustedNow without state = %d, %v", n, err)
	}
}

func TestOffline_BackendFailuresSurface(t *testing.T) {
	h := newHarness(t)
	h.backend.failLoad = errors.New("keychain locked")
	if _, err := h.act.CreateRequest(tamga.OfflineActivate, tamga.OfflineMachineInfo{}); err == nil || !strings.Contains(err.Error(), "keychain locked") {
		t.Fatalf("load failure: %v", err)
	}
	for name, call := range map[string]func() error{
		"status":  func() error { _, e := h.act.Status(); return e },
		"verify":  func() error { _, e := h.act.VerifyInstalled(); return e },
		"now":     func() error { _, e := h.act.TrustedNow(); return e },
		"receipt": func() error { _, e := h.act.CreateDeactivationReceipt(); return e },
	} {
		if err := call(); err == nil {
			t.Errorf("%s: load failure swallowed", name)
		}
	}
	h.backend.failLoad = nil
	h.backend.failSave = errors.New("disk full")
	if _, err := h.act.CreateRequest(tamga.OfflineActivate, tamga.OfflineMachineInfo{}); err == nil {
		t.Fatal("store failure swallowed")
	}
	h.backend.failSave = nil
	req := h.request(tamga.OfflineActivate)
	b := h.bundle(req)
	h.backend.failSave = errors.New("disk full")
	if _, err := h.act.ImportBundle(b); err == nil {
		t.Fatal("import reported success without storing")
	}
	h.backend.failSave = nil
	if _, err := h.act.ImportBundle(b); err != nil {
		t.Fatalf("retry after a failed store: %v", err)
	}
}

func TestOffline_ConcurrentUseLeavesOneConsistentRecord(t *testing.T) {
	h := newHarness(t)
	h.install(longLived)
	const workers, rounds = 8, 5
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		texts = map[string]int{}
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < rounds; j++ {
				if _, err := h.act.VerifyInstalled(); err != nil {
					t.Error(err)
				}
				if _, err := h.act.Status(); err != nil {
					t.Error(err)
				}
				req, err := h.act.CreateRequest(tamga.OfflineRenew, tamga.OfflineMachineInfo{})
				if err != nil {
					t.Error(err)
					continue
				}
				mu.Lock()
				texts[req.Text]++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	// CreateRequest is idempotent while a request is pending, so exactly one
	// request came out of 40 racing calls.
	if len(texts) != 1 {
		t.Fatalf("%d different renewal requests came out of %d calls, want 1", len(texts), workers*rounds)
	}
	// The stored record is intact, still installed, with that one renewal pending.
	fresh := h.other()
	st, err := fresh.Status()
	if err != nil || st.State != tamga.OfflineInstalled || st.PendingKind != tamga.OfflineRenew {
		t.Fatalf("status after the race = %+v, %v", st, err)
	}
	pending, err := fresh.PendingRequest()
	if err != nil {
		t.Fatal(err)
	}
	if texts[pending.Text] != workers*rounds {
		t.Fatalf("the stored pending request is not the one every caller got")
	}
	if _, err := fresh.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}
	renewal := h.bundle(pending, func(s *tamgatest.OfflineBundleSpec) {
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+10, 0), ExpiresAt: time.Unix(t0+9000, 0)}
	})
	if _, err := fresh.ImportBundle(renewal); err != nil {
		t.Fatalf("the surviving request must be answerable: %v", err)
	}
}

func TestOffline_ConcurrentImportsOfOneBundleInstallItOnce(t *testing.T) {
	h := newHarness(t)
	b := h.bundle(h.request(tamga.OfflineActivate))
	var (
		wg     sync.WaitGroup
		wins   atomic.Int32
		stales atomic.Int32
	)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := h.act.ImportBundle(b)
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, tamga.ErrOfflineNoPendingRequest):
				stales.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || stales.Load() != 7 {
		t.Fatalf("%d imports succeeded and %d found nothing pending, want 1 and 7", wins.Load(), stales.Load())
	}
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}
}

func TestOffline_AnyDamagedByteOfTheStoredRecordIsTamperingForEveryOperation(t *testing.T) {
	h := newHarness(t)
	h.install()
	blob, _, _ := h.backend.Load()
	for name, at := range map[string]int{"nonce": 3, "ciphertext": 20, "tag": len(blob) - 3} {
		h2 := newHarness(t)
		h2.install()
		flip(t, h2.backend, at)
		for op, call := range map[string]func() error{
			"status": func() error { _, e := h2.act.Status(); return e },
			"verify": func() error { _, e := h2.act.VerifyInstalled(); return e },
			"now":    func() error { _, e := h2.act.TrustedNow(); return e },
			"renew":  func() error { _, e := h2.act.CreateRequest(tamga.OfflineRenew, tamga.OfflineMachineInfo{}); return e },
		} {
			if err := call(); !errors.Is(err, tamga.ErrStateTampered) {
				t.Errorf("%s byte, %s: err = %v, want ErrStateTampered", name, op, err)
			}
		}
	}
	// A record cut short is the same thing.
	short := newHarness(t)
	short.install()
	data, _, _ := short.backend.Load()
	if err := short.backend.MemoryStateBackend.Store(data[:len(data)/2]); err != nil {
		t.Fatal(err)
	}
	if _, err := short.act.VerifyInstalled(); !errors.Is(err, tamga.ErrStateTampered) {
		t.Fatalf("truncated record: %v", err)
	}
}

func TestOffline_ActivationOverATamperedRecordStartsFromAnEmptyOne(t *testing.T) {
	h := newHarness(t)
	first := h.install()
	if _, err := h.act.CreateDeactivationReceipt(); err != nil {
		t.Fatal(err)
	}
	h.now.Store(t0 + 100)
	flip(t, h.backend, 20)
	// No other operation resets a damaged record by itself.
	if err := h.act.DiscardPending(); !errors.Is(err, tamga.ErrStateTampered) {
		t.Fatalf("DiscardPending over a damaged record = %v", err)
	}
	req := h.request(tamga.OfflineActivate)
	// The record is new: the revoked list is gone (documented as a mark reset),
	// so the deactivated bundle is no longer refused as revoked.
	_, err := h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) { s.Claims.ID = first.Bundle.JTI }))
	if errors.Is(err, tamga.ErrOfflineBundleRevoked) {
		t.Fatal("the revoked list survived a reset record")
	}
	if list, _ := h.act.PendingReceipts(); len(list) != 0 {
		t.Fatal("the receipts survived a reset record")
	}
}

func TestOffline_TamperedRecoveryAlsoResetsTheInProcessTimeMark(t *testing.T) {
	h := newHarness(t)
	h.install(longLived)
	h.now.Store(t0 + 5000)
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}
	// The same process: the clock is wound back past the tolerance while the
	// record is damaged, then the customer re-activates.
	h.now.Store(t0 + 100)
	flip(t, h.backend, 20)
	req := h.request(tamga.OfflineActivate)
	if now, err := h.act.TrustedNow(); err != nil || now != t0+100 {
		t.Fatalf("after the reset, trusted now = %d, %v; the old in-process mark must be gone", now, err)
	}
	if _, err := h.act.ImportBundle(h.bundle(req)); err != nil {
		t.Fatalf("a bundle for the new request: %v", err)
	}
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatalf("verifying right after recovery: %v", err)
	}
}

// A6b: a directory at the state path is damage the SDK reports and never
// "repairs" by deleting someone's directory.
func TestOffline_ADirectoryAtTheStatePathIsReportedAndNeverDeletedEvenByRecovery(t *testing.T) {
	dir := t.TempDir()
	keep := filepath.Join(dir, "offline-state-go-v1.bin")
	if err := os.MkdirAll(filepath.Join(keep, "precious"), 0o700); err != nil {
		t.Fatal(err)
	}
	fb, err := tamga.NewFileStateBackend(dir)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(c *tamga.OfflineConfig) { c.State = fb })

	_, err = h.act.Status()
	wantErr(t, err, tamga.ErrStateTampered)
	_, err = h.act.VerifyInstalled()
	wantErr(t, err, tamga.ErrStateTampered)

	// The A1 recovery path: the activation starts from an empty record, tries to
	// store it, and fails naming the path and the remedy.
	_, err = h.act.CreateRequest(tamga.OfflineActivate, tamga.OfflineMachineInfo{})
	if err == nil || !strings.Contains(err.Error(), keep) || !strings.Contains(err.Error(), "remove it") {
		t.Fatalf("recovery over a directory: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(keep, "precious")); statErr != nil {
		t.Fatalf("the SDK deleted or changed the directory: %v", statErr)
	}
	// Once the owner removes it, the same call works.
	if err = os.RemoveAll(keep); err != nil {
		t.Fatal(err)
	}
	if _, err = h.act.CreateRequest(tamga.OfflineActivate, tamga.OfflineMachineInfo{}); err != nil {
		t.Fatalf("after removing the directory: %v", err)
	}
}

func TestFileStateBackend_ExistingDirectoryModeIsTheCallersToKeep(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are not meaningful on Windows")
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o750); err != nil { // not the 0700 the backend would create
		t.Fatal(err)
	}
	before, _ := os.Stat(dir)
	fb, _ := tamga.NewFileStateBackend(dir)
	if err := fb.Store([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(dir); info.Mode().Perm() != before.Mode().Perm() {
		t.Fatalf("an existing directory was re-chmodded from %v to %v", before.Mode().Perm(), info.Mode().Perm())
	}
}
