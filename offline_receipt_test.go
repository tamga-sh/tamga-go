package tamga_test

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	tamga "github.com/tamga-sh/tamga-go"
	"github.com/tamga-sh/tamga-go/tamgatest"
)

// asMachine makes a bundle answer for another machine, so its install does not
// void the receipts of the machines installed before it.
func asMachine(id string) func(*tamgatest.OfflineBundleSpec) {
	return func(s *tamgatest.OfflineBundleSpec) { s.MachineID = id }
}

func TestOffline_DeactivationReceipt(t *testing.T) {
	h := newHarness(t, func(c *tamga.OfflineConfig) { c.PageBaseURL = "https://c.example" })
	installed := h.install()
	receipt, err := h.act.CreateDeactivationReceipt()
	if err != nil {
		t.Fatal(err)
	}
	payload := decodeRequest(t, receipt.Text)
	if payload["kind"] != "deactivate" || payload["license_id"] != installed.Bundle.LicenseID ||
		payload["machine_id"] != installed.Bundle.MachineID || receipt.URL == "" {
		t.Fatalf("receipt payload = %v", payload)
	}
	if st, _ := h.act.Status(); st.State != tamga.OfflineTombstoned || !st.ReceiptOutstanding || st.PendingKind != "" {
		t.Fatalf("status = %+v", st)
	}
	_, err = h.act.VerifyInstalled()
	wantErr(t, err, tamga.ErrStateMissing)
	_, err = h.act.CreateRequest(tamga.OfflineRenew, tamga.OfflineMachineInfo{})
	wantErr(t, err, tamga.ErrStateMissing)
}

func TestOffline_TheReceiptIsDurableAndClearedOnlyOnRequest(t *testing.T) {
	h := newHarness(t)
	first := h.install()
	r1, err := h.act.CreateDeactivationReceipt()
	if err != nil {
		t.Fatal(err)
	}
	// With nothing installed, asking again shows the same receipt.
	h.now.Store(t0 + 77)
	again, err := h.act.CreateDeactivationReceipt()
	if err != nil || again.Text != r1.Text {
		t.Fatalf("a second receipt call with nothing installed must re-show the receipt: %v", err)
	}
	list, err := h.other().PendingReceipts()
	if err != nil || len(list) != 1 || list[0].Request.Text != r1.Text || list[0].JTI != first.Bundle.JTI ||
		list[0].LicenseID != first.Bundle.LicenseID || list[0].MachineID != first.Bundle.MachineID {
		t.Fatalf("PendingReceipts after restart = %+v, %v", list, err)
	}
	// A new activation of another machine neither clears nor replaces the receipt.
	if _, err = h.act.ImportBundle(h.bundle(h.request(tamga.OfflineActivate), asMachine(otherMachineID))); err != nil {
		t.Fatal(err)
	}
	if st, _ := h.act.Status(); !st.ReceiptOutstanding || st.State != tamga.OfflineInstalled {
		t.Fatalf("status after re-activation = %+v", st)
	}
	if err = h.act.ClearDeactivationReceipt("no-such-jti"); err != nil {
		t.Fatalf("clearing an unknown jti must be a no-op: %v", err)
	}
	if list, _ = h.act.PendingReceipts(); len(list) != 1 {
		t.Fatalf("an unknown jti cleared something: %+v", list)
	}
	if err = h.act.ClearDeactivationReceipt(first.Bundle.JTI); err != nil {
		t.Fatal(err)
	}
	if list, _ = h.act.PendingReceipts(); len(list) != 0 {
		t.Fatalf("receipt still listed after Clear: %+v", list)
	}
	if st, _ := h.act.Status(); st.ReceiptOutstanding {
		t.Fatal("the receipt is still outstanding after Clear")
	}
}

// The exact sequence of the review: the second deactivation must release the
// second bundle, not hand back the first receipt and leave bundle two installed.
func TestOffline_DeactivateActivateDeactivateYieldsTwoReceiptsAndNothingInstalled(t *testing.T) {
	h := newHarness(t)
	b1 := h.install()
	r1, err := h.act.CreateDeactivationReceipt()
	if err != nil {
		t.Fatal(err)
	}
	h.now.Store(t0 + 10)
	b2 := h.install(asMachine(otherMachineID), func(s *tamgatest.OfflineBundleSpec) {
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+10, 0), ExpiresAt: time.Unix(t0+9000, 0)}
	})
	if b1.Bundle.JTI == b2.Bundle.JTI {
		t.Fatal("test setup: the two bundles must differ")
	}
	h.now.Store(t0 + 20)
	r2, err := h.act.CreateDeactivationReceipt()
	if err != nil {
		t.Fatal(err)
	}
	if r2.Text == r1.Text {
		t.Fatal("the second deactivation returned the first receipt")
	}
	_, err = h.act.VerifyInstalled()
	wantErr(t, err, tamga.ErrStateMissing)
	list, err := h.act.PendingReceipts()
	if err != nil || len(list) != 2 || list[0].Request.Text != r1.Text || list[1].Request.Text != r2.Text ||
		list[0].JTI != b1.Bundle.JTI || list[1].JTI != b2.Bundle.JTI {
		t.Fatalf("receipts = %+v, %v", list, err)
	}
	// With nothing installed the most recent receipt is re-shown.
	again, err := h.act.CreateDeactivationReceipt()
	if err != nil || again.Text != r2.Text {
		t.Fatalf("re-show = %v", err)
	}
	// Clearing one leaves the other.
	if err = h.act.ClearDeactivationReceipt(b1.Bundle.JTI); err != nil {
		t.Fatal(err)
	}
	if list, _ = h.act.PendingReceipts(); len(list) != 1 || list[0].JTI != b2.Bundle.JTI {
		t.Fatalf("after clearing the first = %+v", list)
	}
}

func TestOffline_TheSeventeenthReceiptIsRefusedAndLeavesTheBundleInstalled(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 16; i++ {
		h.now.Store(t0 + int64(i)*10)
		h.install(asMachine(fmt.Sprintf("01936f3e-0000-7000-8000-%012x", 0xf000+i)), func(s *tamgatest.OfflineBundleSpec) {
			s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+int64(i)*10, 0), ExpiresAt: time.Unix(t0+100_000, 0)}
		})
		if _, err := h.act.CreateDeactivationReceipt(); err != nil {
			t.Fatalf("receipt %d: %v", i+1, err)
		}
	}
	h.now.Store(t0 + 500)
	installed := h.install(asMachine(otherMachineID), func(s *tamgatest.OfflineBundleSpec) {
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+500, 0), ExpiresAt: time.Unix(t0+100_000, 0)}
	})
	_, err := h.act.CreateDeactivationReceipt()
	wantErr(t, err, tamga.ErrOfflineReceiptLimit)
	if _, err = h.act.VerifyInstalled(); err != nil {
		t.Fatalf("a refused receipt must leave the bundle installed: %v", err)
	}
	list, _ := h.act.PendingReceipts()
	if len(list) != 16 {
		t.Fatalf("%d receipts", len(list))
	}
	if err = h.act.ClearDeactivationReceipt(list[0].JTI); err != nil {
		t.Fatal(err)
	}
	if _, err = h.act.CreateDeactivationReceipt(); err != nil {
		t.Fatalf("after clearing one the next deactivation must work: %v", err)
	}
	_ = installed
}

func TestOffline_ADeactivatedBundleIsRevokedNotNoPending(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	b := h.bundle(req)
	if _, err := h.act.ImportBundle(b); err != nil {
		t.Fatal(err)
	}
	if _, err := h.act.CreateDeactivationReceipt(); err != nil {
		t.Fatal(err)
	}
	_, err := h.act.ImportBundle(b)
	wantErr(t, err, tamga.ErrOfflineBundleRevoked)
}

func TestOffline_DeactivatingDropsAPendingRenewal(t *testing.T) {
	h := newHarness(t)
	h.install(longLived)
	h.request(tamga.OfflineRenew)
	if _, err := h.act.CreateDeactivationReceipt(); err != nil {
		t.Fatal(err)
	}
	_, err := h.act.PendingRequest()
	wantErr(t, err, tamga.ErrOfflineNoPendingRequest)
}

func TestOffline_TombstonedBundleCannotComeBack(t *testing.T) {
	h := newHarness(t)
	first := h.install()
	if _, err := h.act.CreateDeactivationReceipt(); err != nil {
		t.Fatal(err)
	}
	req := h.request(tamga.OfflineActivate)
	_, err := h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) { s.Claims.ID = first.Bundle.JTI }))
	wantErr(t, err, tamga.ErrOfflineBundleRevoked)
	if _, err := h.act.ImportBundle(h.bundle(req)); err != nil {
		t.Fatalf("a fresh activation after deactivation: %v", err)
	}
}

func TestOffline_ReceiptStoresBeforeItReturns(t *testing.T) {
	h := newHarness(t)
	h.install()
	h.backend.failSave = errors.New("disk full")
	if _, err := h.act.CreateDeactivationReceipt(); err == nil {
		t.Fatal("receipt returned although the state could not be stored")
	}
	h.backend.failSave = nil
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatalf("a failed receipt must leave the licence installed: %v", err)
	}
}

// A21: the server refuses a request older than 30 days, so a receipt that has
// waited a week is re-minted (fresh nonce and iat, same jti) whenever it is shown.
func TestOffline_AReceiptOlderThanAWeekIsReMintedWhenShown(t *testing.T) {
	const day = int64(24 * 3600)
	h := newHarness(t)
	installed := h.install()
	first, err := h.act.CreateDeactivationReceipt()
	if err != nil {
		t.Fatal(err)
	}

	h.now.Store(t0 + 6*day)
	list, err := h.act.PendingReceipts()
	if err != nil || len(list) != 1 || list[0].Request.Text != first.Text || list[0].Created != t0 {
		t.Fatalf("a six-day-old receipt must be shown unchanged: %+v, %v", list, err)
	}

	h.now.Store(t0 + 7*day + 1)
	list, err = h.act.PendingReceipts()
	if err != nil || len(list) != 1 {
		t.Fatalf("PendingReceipts = %+v, %v", list, err)
	}
	got := list[0]
	if got.Request.Text == first.Text || got.Created != t0+7*day+1 || got.JTI != installed.Bundle.JTI ||
		got.LicenseID != installed.Bundle.LicenseID || got.MachineID != installed.Bundle.MachineID {
		t.Fatalf("receipt was not re-minted correctly: %+v", got)
	}
	old, fresh := decodeRequest(t, first.Text), decodeRequest(t, got.Request.Text)
	if fresh["kind"] != "deactivate" || fresh["nonce"] == old["nonce"] || fresh["iat"] != float64(t0+7*day+1) ||
		fresh["license_id"] != old["license_id"] || fresh["machine_id"] != old["machine_id"] {
		t.Fatalf("payload old %v new %v", old, fresh)
	}
	// Stored, not re-minted per call: the same text comes back, also after a restart.
	again, err := h.other().PendingReceipts()
	if err != nil || len(again) != 1 || again[0].Request.Text != got.Request.Text || again[0].Created != got.Created {
		t.Fatalf("the re-minted receipt was not stored: %+v, %v", again, err)
	}

	// create_request(deactivate) with nothing installed shows the same fresh text.
	h.now.Store(t0 + 15*day)
	shown, err := h.act.CreateDeactivationReceipt()
	if err != nil || shown.Text == got.Request.Text || decodeRequest(t, shown.Text)["iat"] != float64(t0+15*day) {
		t.Fatalf("CreateDeactivationReceipt did not re-mint a stale receipt: %v", err)
	}
	if st, _ := h.act.Status(); !st.ReceiptOutstanding {
		t.Fatalf("status = %+v", st)
	}
}

// A26: a record that holds a bundle and its tombstone (a lost update restored
// the bundle) must not verify.
func TestOffline_AnInstalledBundleThatIsAlsoTombstonedIsRevokedOnEveryRead(t *testing.T) {
	h := newHarness(t)
	installed := h.install()
	tamga.RewriteOfflineState(t, h.act, func(m map[string]any) {
		m["tombstones"] = []any{installed.Bundle.JTI}
	})
	_, err := h.act.VerifyInstalled()
	wantErr(t, err, tamga.ErrOfflineBundleRevoked)
	_, err = h.act.Status()
	wantErr(t, err, tamga.ErrOfflineBundleRevoked)
}

// A28: a receipt created while the clock ran ahead is re-minted too.
func TestOffline_AFutureDatedReceiptIsReMintedWhenShown(t *testing.T) {
	h := newHarness(t)
	h.install()
	first, err := h.act.CreateDeactivationReceipt()
	if err != nil {
		t.Fatal(err)
	}
	tamga.RewriteOfflineState(t, h.act, func(m map[string]any) {
		m["receipts"].([]any)[0].(map[string]any)["created"] = t0 + 301
	})
	list, err := h.act.PendingReceipts()
	if err != nil || len(list) != 1 || list[0].Request.Text == first.Text || list[0].Created != t0 {
		t.Fatalf("a receipt 301 s ahead was not re-minted: %+v, %v", list, err)
	}
	// Within the allowance it stays as it is.
	tamga.RewriteOfflineState(t, h.act, func(m map[string]any) {
		m["receipts"].([]any)[0].(map[string]any)["created"] = t0 + 300
	})
	again, _ := h.act.PendingReceipts()
	if again[0].Request.Text != list[0].Request.Text || again[0].Created != t0+300 {
		t.Fatalf("a receipt 300 s ahead must be left alone: %+v", again)
	}
}

// A36: a re-mint never hides a receipt. If the record cannot be stored, the
// receipt is still listed, with its re-minted text.
func TestOffline_AReceiptIsStillListedWhenItsReMintCannotBeStored(t *testing.T) {
	const day = int64(24 * 3600)
	h := newHarness(t)
	h.install()
	first, err := h.act.CreateDeactivationReceipt()
	if err != nil {
		t.Fatal(err)
	}
	h.now.Store(t0 + 8*day)
	h.backend.failSave = errors.New("disk full")
	list, err := h.act.PendingReceipts()
	if err != nil || len(list) != 1 || list[0].Request.Text == first.Text || list[0].Created != t0+8*day {
		t.Fatalf("a stale receipt must be listed re-minted although it cannot be stored: %+v, %v", list, err)
	}
	shown, err := h.act.CreateDeactivationReceipt()
	if err != nil || shown.Text == first.Text {
		t.Fatalf("CreateDeactivationReceipt = %v, %v", shown, err)
	}
	h.backend.failSave = nil
	if list, err = h.act.PendingReceipts(); err != nil || len(list) != 1 || list[0].Created != t0+8*day {
		t.Fatalf("after the store recovered: %+v, %v", list, err)
	}
}

// A36: a receipt is re-minted against the trusted time, so a system clock set
// back does not make every stored receipt look future-dated and rewrite it on
// each call.
func TestOffline_AClockSetBackDoesNotReMintReceiptsOnEveryCall(t *testing.T) {
	const day = int64(24 * 3600)
	h := newHarness(t)
	h.install()
	if _, err := h.act.CreateDeactivationReceipt(); err != nil {
		t.Fatal(err)
	}
	h.now.Store(t0 + 8*day)
	list, err := h.act.PendingReceipts() // re-minted at t0+8d
	if err != nil || len(list) != 1 || list[0].Created != t0+8*day {
		t.Fatalf("PendingReceipts = %+v, %v", list, err)
	}
	h.now.Store(t0 + day) // the clock jumps back a week
	writes := h.backend.stores.Load()
	again, err := h.act.PendingReceipts()
	if err != nil || len(again) != 1 || again[0].Request.Text != list[0].Request.Text {
		t.Fatalf("a receipt must not be re-minted again: %+v, %v", again, err)
	}
	if h.backend.stores.Load() != writes {
		t.Fatal("PendingReceipts wrote the record again")
	}
}

// lockFailBackend is a memory store whose lock can be made unavailable, as on a
// read-only directory, after a lock timeout or on a file system without locks.
type lockFailBackend struct {
	lockErr error
	tamga.MemoryStateBackend
	stores atomic.Int32
}

func (b *lockFailBackend) Store(data []byte) error {
	b.stores.Add(1)
	return b.MemoryStateBackend.Store(data)
}

func (b *lockFailBackend) LockState() (func(), error) {
	if b.lockErr != nil {
		return nil, b.lockErr
	}
	return b.MemoryStateBackend.LockState()
}

// A36b: when the store cannot be locked, listing and re-showing receipts still
// work: they are re-minted in memory and nothing is persisted. Writing a new
// receipt needs the lock and reports its error.
func TestOffline_ReceiptsAreShownWhenTheStateLockCannotBeTaken(t *testing.T) {
	const day = int64(24 * 3600)
	lockErr := errors.New("tamga: lock offline state: read-only file system")
	be := &lockFailBackend{}
	h := newHarness(t, func(c *tamga.OfflineConfig) { c.State = be })
	h.install()
	first, err := h.act.CreateDeactivationReceipt()
	if err != nil {
		t.Fatal(err)
	}
	h.now.Store(t0 + 8*day) // the receipt is stale
	be.lockErr = lockErr
	stores := be.stores.Load()

	list, err := h.act.PendingReceipts()
	if err != nil || len(list) != 1 || list[0].Request.Text == first.Text || list[0].Created != t0+8*day {
		t.Fatalf("PendingReceipts without a lock = %+v, %v; want the receipt, re-minted", list, err)
	}
	shown, err := h.act.CreateDeactivationReceipt()
	if err != nil || shown.Text == first.Text {
		t.Fatalf("CreateDeactivationReceipt re-showing without a lock = %v, %v", shown, err)
	}
	if be.stores.Load() != stores {
		t.Fatal("something was persisted although the lock could not be taken")
	}
	be.lockErr = nil
	if st, _ := h.act.PendingReceipts(); len(st) != 1 || st[0].Created != t0+8*day {
		t.Fatalf("after the lock came back: %+v", st)
	}

	// Creating a receipt writes: with the lock unavailable it fails with that error.
	be2 := &lockFailBackend{}
	h2 := newHarness(t, func(c *tamga.OfflineConfig) { c.State = be2 })
	h2.install()
	be2.lockErr = lockErr
	if _, err := h2.act.CreateDeactivationReceipt(); !errors.Is(err, lockErr) {
		t.Fatalf("CreateDeactivationReceipt needing a write = %v, want the lock error", err)
	}
	if _, err := h2.act.VerifyInstalled(); err != nil {
		t.Fatalf("the licence must stay installed: %v", err)
	}
}

const otherMachineID = "01936f3e-0000-7000-8000-00000000e002"

// A receipt says "this device has disabled itself"; importing an activate bundle
// for the same machine makes that false, so the receipt must not stay
// submittable. A receipt of another machine is untouched.
func TestOffline_ImportingAnActivateBundleVoidsThatMachinesReceipts(t *testing.T) {
	h := newHarness(t)
	first := h.install()
	r1, err := h.act.CreateDeactivationReceipt()
	if err != nil {
		t.Fatal(err)
	}
	h.now.Store(t0 + 10)
	other := h.install(asMachine(otherMachineID))
	if _, err = h.act.CreateDeactivationReceipt(); err != nil {
		t.Fatal(err)
	}
	if list, _ := h.act.PendingReceipts(); len(list) != 2 {
		t.Fatalf("setup: want 2 receipts, got %+v", list)
	}
	h.now.Store(t0 + 20)
	if _, err = h.act.ImportBundle(h.bundle(h.request(tamga.OfflineActivate))); err != nil {
		t.Fatal(err)
	}
	list, err := h.act.PendingReceipts()
	if err != nil || len(list) != 1 || list[0].JTI != other.Bundle.JTI || list[0].MachineID != otherMachineID {
		t.Fatalf("receipts after re-activating machine %s = %+v, %v (R1 %s must be gone)", first.Bundle.MachineID, list, err, r1.Text)
	}
	if st, _ := h.act.Status(); !st.ReceiptOutstanding {
		t.Fatal("the other machine's receipt must stay outstanding")
	}
}

// The renew path shares the write. A renew import for a machine that still has
// a receipt on file (a record written before this rule) drops it too.
func TestOffline_ImportingARenewBundleVoidsThatMachinesReceipts(t *testing.T) {
	h := newHarness(t)
	installed := h.install(longLived)
	h.request(tamga.OfflineRenew)
	tamga.RewriteOfflineState(t, h.act, func(m map[string]any) {
		mk := func(jti, machine string) map[string]any {
			return map[string]any{"jti": jti, "text": "tor1.AA", "license_id": installed.Bundle.LicenseID, "machine_id": machine, "created": t0}
		}
		m["receipts"] = []any{mk("old-same", installed.Bundle.MachineID), mk("old-other", otherMachineID)}
	})
	h.now.Store(t0 + 60)
	req, err := h.act.PendingRequest()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = h.act.ImportBundle(h.bundle(req)); err != nil {
		t.Fatal(err)
	}
	list, err := h.act.PendingReceipts()
	if err != nil || len(list) != 1 || list[0].JTI != "old-other" {
		t.Fatalf("receipts after a renew import = %+v, %v", list, err)
	}
}
