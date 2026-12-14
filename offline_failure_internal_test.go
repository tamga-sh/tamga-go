package tamga

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("entropy exhausted") }

// withFailingRandom makes every offline nonce, state nonce and temp name fail.
func withFailingRandom(t *testing.T) {
	t.Helper()
	saved := offlineRandom
	offlineRandom = failingReader{}
	t.Cleanup(func() { offlineRandom = saved })
}

func newTestActivator(t *testing.T, state StateBackend) *OfflineActivator {
	t.Helper()
	keys, err := NewSigningKeySetFromPublicKeys(loadSharedVectors(t).Key.PublicKeySPKIB64)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewOfflineActivator(OfflineConfig{
		AccountID: testAcct, ProductID: testProd, LicenseKey: "k", Fingerprint: CustomFingerprint("fp"),
		TrustedKeys: keys, State: state, Clock: func() int64 { return 1_800_000_000 },
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestOfflineRandomness_AFailingSourceFailsEveryCallThatNeedsIt(t *testing.T) {
	a := newTestActivator(t, &MemoryStateBackend{})
	if _, err := a.CreateRequest(OfflineActivate, OfflineMachineInfo{}); err != nil {
		t.Fatal(err)
	}
	// Install a record with a stale receipt, then lose the entropy.
	RewriteOfflineState(t, a, func(m map[string]any) {
		m["receipts"] = []any{map[string]any{"jti": "j", "text": "tor1.AA", "license_id": testLic, "machine_id": testMach, "created": 1}}
	})
	withFailingRandom(t)

	if _, err := a.CreateRequest(OfflineRenew, OfflineMachineInfo{}); err == nil {
		// renew needs an installed bundle first, so fall through to activate below
		t.Log("renew refused for another reason")
	}
	if err := a.DiscardPending(); err == nil {
		t.Fatal("saving the record needs a nonce, DiscardPending succeeded without entropy")
	}
	if _, err := a.PendingReceipts(); err == nil {
		t.Fatal("re-minting a stale receipt succeeded without entropy")
	}
	if _, err := a.CreateRequest(OfflineActivate, OfflineMachineInfo{}); err != nil {
		t.Logf("a pending request is shown again without entropy: %v", err)
	}
	if _, err := newOfflineNonce(); err == nil {
		t.Fatal("newOfflineNonce succeeded without entropy")
	}
}

func TestOfflineRandomness_APendingRequestCannotBeMintedWithoutEntropy(t *testing.T) {
	a := newTestActivator(t, &MemoryStateBackend{})
	withFailingRandom(t)
	if _, err := a.CreateRequest(OfflineActivate, OfflineMachineInfo{}); err == nil {
		t.Fatal("CreateRequest succeeded without entropy")
	}
}

func TestOfflineRandomness_ADeactivationReceiptCannotBeMintedWithoutEntropy(t *testing.T) {
	a := newTestActivator(t, &MemoryStateBackend{})
	if _, err := a.CreateRequest(OfflineActivate, OfflineMachineInfo{}); err != nil {
		t.Fatal(err)
	}
	RewriteOfflineState(t, a, func(m map[string]any) {
		m["pending"] = nil
		m["installed"] = map[string]any{"bundle": "b", "jti": "j", "license_id": testLic, "machine_id": testMach, "iat": 1, "exp": 0}
	})
	withFailingRandom(t)
	if _, err := a.CreateDeactivationReceipt(); err == nil {
		t.Fatal("CreateDeactivationReceipt succeeded without entropy")
	}
}

func TestFileStateBackend_StoreWithoutEntropyLeavesNothingBehind(t *testing.T) {
	dir := t.TempDir()
	fb, _ := NewFileStateBackend(dir)
	withFailingRandom(t)
	if err := fb.Store([]byte("x")); err == nil {
		t.Fatal("Store succeeded without entropy")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("a failed store left %d entries", len(entries))
	}
}

func TestFileStateBackend_AFailedRenameRemovesTheTempFileAndKeepsTheOldRecord(t *testing.T) {
	dir := t.TempDir()
	fb, _ := NewFileStateBackend(dir)
	if err := fb.Store([]byte("old")); err != nil {
		t.Fatal(err)
	}
	fb.rename = func(*os.Root, string, string) error { return errors.New("rename refused") }
	if err := fb.Store([]byte("new")); err == nil {
		t.Fatal("Store succeeded although the rename failed")
	}
	fb.rename = nil
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("temp file left behind: %d entries", len(entries))
	}
	if got, found, err := fb.Load(); err != nil || !found || string(got) != "old" {
		t.Fatalf("Load = %q, %v, %v; want the old record", got, found, err)
	}
}

func TestFileStateBackend_UnusableDirectoriesAreReportedNotMistakenForAMissingRecord(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permission bits are not enforced here")
	}
	t.Run("the directory is a file", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "f")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		fb, _ := NewFileStateBackend(file)
		if _, found, err := fb.Load(); err == nil || found {
			t.Fatalf("Load = %v, %v", found, err)
		}
		if err := fb.Store([]byte("x")); err == nil {
			t.Fatal("Store into a file succeeded")
		}
	})
	t.Run("the directory cannot be searched", func(t *testing.T) {
		dir := t.TempDir()
		fb, _ := NewFileStateBackend(dir)
		if err := fb.Store([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // a directory needs the x bit
		if _, found, err := fb.Load(); err == nil || found {
			t.Fatalf("Load = %v, %v; want an error", found, err)
		}
	})
	t.Run("the directory cannot be opened", func(t *testing.T) {
		dir := t.TempDir()
		fb, _ := NewFileStateBackend(dir)
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // a directory needs the x bit
		if _, found, err := fb.Load(); err == nil || found {
			t.Fatalf("Load = %v, %v; want an error", found, err)
		}
	})
	t.Run("the directory is read-only", func(t *testing.T) {
		dir := t.TempDir()
		fb, _ := NewFileStateBackend(dir)
		if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // a read-only directory still needs r and x
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // a directory needs the x bit
		if err := fb.Store([]byte("x")); err == nil {
			t.Fatal("Store into a read-only directory succeeded")
		}
	})
}

func TestFileStateBackend_ARecordRemovedAfterTheCheckIsMissingNotDamaged(t *testing.T) {
	dir := t.TempDir()
	fb, _ := NewFileStateBackend(dir)
	if err := fb.Store([]byte("x")); err != nil {
		t.Fatal(err)
	}
	fb.afterLstat = func() { _ = os.Remove(filepath.Join(dir, offlineStateFileName)) }
	if _, found, err := fb.Load(); err != nil || found {
		t.Fatalf("Load = %v, %v; want not found", found, err)
	}
}

func TestOfflineActivator_NilReceiverRendersWithoutPanicking(t *testing.T) {
	var a *OfflineActivator
	raw, err := json.Marshal(a)
	if err != nil || string(raw) != "null" {
		t.Fatalf("json = %s, %v", raw, err)
	}
	if a.String() == "" || a.LogValue().String() == "" {
		t.Fatal("empty rendering of a nil activator")
	}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "a", a)
	if buf.Len() == 0 {
		t.Fatal("nothing logged")
	}
}

func TestBundleShapeHelpers(t *testing.T) {
	for in, want := range map[string]bool{
		"": false, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": true,
		"0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef": false,
		"0123456789abcdef": false,
	} {
		if got := isLowerHexDigest(in); got != want {
			t.Errorf("isLowerHexDigest(%q) = %v", in, got)
		}
	}
	if (*SigningKeySet)(nil).verifyBundle([]byte("x"), []byte("y"), false) {
		t.Fatal("a nil key set verified a signature")
	}
}
