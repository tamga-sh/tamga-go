//go:build unix

package tamga

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A22: a FIFO at the state path must be refused without ever blocking Load,
// which runs under the activator's lock, however late it appears.
func TestFileStateBackend_ANamedPipeIsTamperedAndNeverBlocksLoad(t *testing.T) {
	for name, swapAfterCheck := range map[string]bool{"present at the check": false, "swapped in after the check": true} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			fb, _ := NewFileStateBackend(dir)
			path := filepath.Join(dir, offlineStateFileName)
			if err := fb.Store([]byte("state")); err != nil {
				t.Fatal(err)
			}
			mkfifo := func() {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := syscall.Mkfifo(path, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if swapAfterCheck {
				fb.afterLstat = mkfifo
			} else {
				mkfifo()
			}
			done := make(chan error, 1)
			go func() { _, _, err := fb.Load(); done <- err }()
			select {
			case err := <-done:
				if !errors.Is(err, ErrStateTampered) {
					t.Fatalf("Load = %v, want ErrStateTampered", err)
				}
			case <-time.After(5 * time.Second):
				// Release the blocked open so the goroutine does not outlive the test.
				if fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
					_ = syscall.Close(fd)
				}
				t.Fatal("Load blocked on a named pipe")
			}
		})
	}
}

// A30: a symlink at the state path is replaced by Store (rename over the link
// itself, never following it), so the A1 recovery works; a pipe, like a
// directory, is refused and never deleted.
func TestFileStateBackend_StoreReplacesASymlinkButRefusesAPipe(t *testing.T) {
	dir := t.TempDir()
	fb, _ := NewFileStateBackend(dir)
	path := filepath.Join(dir, offlineStateFileName)
	elsewhere := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(elsewhere, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := fb.Load(); !errors.Is(err, ErrStateTampered) {
		t.Fatalf("Load over a symlink = %v", err)
	}
	if err := fb.Store([]byte("fresh")); err != nil {
		t.Fatalf("Store over a symlink = %v, want the link replaced", err)
	}
	if got, found, err := fb.Load(); err != nil || !found || string(got) != "fresh" {
		t.Fatalf("Load after the replacement = %q, %v, %v", got, found, err)
	}
	victimRoot, rerr := os.OpenRoot(filepath.Dir(elsewhere))
	if rerr != nil {
		t.Fatal(rerr)
	}
	defer func() { _ = victimRoot.Close() }()
	if victim, _ := victimRoot.ReadFile("victim"); string(victim) != "untouched" {
		t.Fatalf("Store followed the link and wrote through it: %q", victim)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	err := fb.Store([]byte("x"))
	if err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("Store over a pipe = %v, want an error naming %s", err, path)
	}
	if info, serr := os.Lstat(path); serr != nil || info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("the pipe was deleted or replaced: %v", serr)
	}
}

func TestOfflineActivator_RecoversFromASymlinkAtTheStatePath(t *testing.T) {
	dir := t.TempDir()
	fb, _ := NewFileStateBackend(dir)
	if err := os.Symlink(filepath.Join(t.TempDir(), "nowhere"), filepath.Join(dir, offlineStateFileName)); err != nil {
		t.Fatal(err)
	}
	a := newTestActivator(t, fb)
	if _, err := a.Status(); !errors.Is(err, ErrStateTampered) {
		t.Fatalf("Status = %v", err)
	}
	if _, err := a.CreateRequest(OfflineActivate, OfflineMachineInfo{}); err != nil {
		t.Fatalf("the A1 recovery over a symlink failed: %v", err)
	}
	if st, err := a.Status(); err != nil || st.State != OfflinePending {
		t.Fatalf("Status after recovery = %+v, %v", st, err)
	}
}
