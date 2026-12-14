package tamga_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/tamga-sh/tamga-go"
)

func fileBackendHarness(t *testing.T, dir string) *harness {
	t.Helper()
	fb, err := tamga.NewFileStateBackend(dir)
	if err != nil {
		t.Fatal(err)
	}
	return newHarness(t, func(c *tamga.OfflineConfig) { c.State = fb })
}

// A35: a call that changes nothing never creates the state directory or the
// lock file.
func TestOffline_CallsThatChangeNothingNeverCreateTheStateDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "not", "yet")
	h := fileBackendHarness(t, dir)
	if list, err := h.act.PendingReceipts(); err != nil || len(list) != 0 {
		t.Fatalf("PendingReceipts = %v, %v", list, err)
	}
	if err := h.act.DiscardPending(); err != nil {
		t.Fatalf("DiscardPending: %v", err)
	}
	if err := h.act.ClearDeactivationReceipt("nothing"); err != nil {
		t.Fatalf("ClearDeactivationReceipt: %v", err)
	}
	_, _ = h.act.Status()
	_, _ = h.act.VerifyInstalled()
	_, _ = h.act.TrustedNow()
	if _, err := os.Lstat(dir); err == nil {
		t.Fatal("a call that changes nothing created the state directory")
	}
}

// A35 and F2-GO-4: with a record in place, the same calls also work on a store
// that cannot be written, and leave no lock file behind.
func TestOffline_CallsThatChangeNothingWorkOnAReadOnlyStore(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory permissions do not make a store read-only here")
	}
	dir := filepath.Join(t.TempDir(), "state")
	h := fileBackendHarness(t, dir)
	h.install()
	if err := os.Remove(filepath.Join(dir, ".offline-state.lock")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // a directory: the test makes it read-only
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // a directory the test owns

	if list, err := h.act.PendingReceipts(); err != nil || len(list) != 0 {
		t.Fatalf("PendingReceipts = %v, %v", list, err)
	}
	if err := h.act.DiscardPending(); err != nil {
		t.Fatalf("DiscardPending: %v", err)
	}
	if err := h.act.ClearDeactivationReceipt("nothing"); err != nil {
		t.Fatalf("ClearDeactivationReceipt: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".offline-state.lock")); err == nil {
		t.Fatal("a lock file was created by a call that changes nothing")
	}
}

// A30b: an open() failure on a regular state file (a flaky FUSE or network
// mount) is a backend error, never STATE_TAMPERED: tampered triggers the
// activation recovery, which would overwrite the installed bundle and receipts.
func TestOffline_AnOpenFailureOnARegularStateFileIsNotTampered(t *testing.T) {
	for name, errno := range map[string]syscall.Errno{
		"ENXIO": syscall.ENXIO, "ENODEV": syscall.ENODEV, "EOPNOTSUPP": syscall.EOPNOTSUPP,
		"EIO": syscall.EIO, "ELOOP": syscall.ELOOP, "EMLINK": syscall.EMLINK,
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			fb, err := tamga.NewFileStateBackend(dir)
			if err != nil {
				t.Fatal(err)
			}
			h := newHarness(t, func(c *tamga.OfflineConfig) { c.State = fb })
			installed := h.install()

			tamga.FailStateOpen(fb, &os.PathError{Op: "open", Path: dir, Err: errno})
			if _, _, lerr := fb.Load(); lerr == nil || errors.Is(lerr, tamga.ErrStateTampered) {
				t.Fatalf("Load = %v, want a backend error that is not STATE_TAMPERED", lerr)
			}
			if _, serr := h.act.Status(); serr == nil || errors.Is(serr, tamga.ErrStateTampered) {
				t.Fatalf("Status = %v, want a backend error", serr)
			}
			if _, cerr := h.act.CreateRequest(tamga.OfflineActivate, tamga.OfflineMachineInfo{}); cerr == nil || errors.Is(cerr, tamga.ErrStateTampered) {
				t.Fatalf("CreateRequest(activate) = %v, want a backend error: the recovery must not run", cerr)
			}

			tamga.RestoreStateOpen(fb)
			v, err := h.act.VerifyInstalled()
			if err != nil || v.Bundle.JTI != installed.Bundle.JTI {
				t.Fatalf("the installed bundle was overwritten: %v, %v", v, err)
			}
		})
	}
}
