//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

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

// A35: the lock file is never followed through a symlink (the target is not
// created, truncated or locked) and a pipe in its place is refused without
// blocking.
func TestFileStateBackend_LockStateRefusesASymlinkOrAPipeAsTheLockFile(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		victim := filepath.Join(t.TempDir(), "victim")
		if err := os.WriteFile(victim, []byte("precious"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, filepath.Join(dir, stateLockFileName)); err != nil {
			t.Fatal(err)
		}
		fb, _ := NewFileStateBackend(dir)
		if unlock, err := fb.LockState(); err == nil {
			unlock()
			t.Fatal("LockState followed a symlink")
		}
		got, _ := os.ReadFile(victim) //nolint:gosec // a path the test made
		if string(got) != "precious" {
			t.Fatalf("the symlink's target was changed: %q", got)
		}
	})
	t.Run("a symlink to a missing target creates nothing", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(t.TempDir(), "never")
		if err := os.Symlink(target, filepath.Join(dir, stateLockFileName)); err != nil {
			t.Fatal(err)
		}
		fb, _ := NewFileStateBackend(dir)
		if unlock, err := fb.LockState(); err == nil {
			unlock()
			t.Fatal("LockState followed a dangling symlink")
		}
		if _, err := os.Lstat(target); err == nil {
			t.Fatal("the symlink's target was created")
		}
	})
	t.Run("pipe", func(t *testing.T) {
		dir := t.TempDir()
		if err := syscall.Mkfifo(filepath.Join(dir, stateLockFileName), 0o600); err != nil {
			t.Fatal(err)
		}
		fb, _ := NewFileStateBackend(dir)
		done := make(chan error, 1)
		go func() {
			unlock, err := fb.LockState()
			if err == nil {
				unlock()
			}
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("LockState accepted a pipe as the lock file")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("LockState blocked on a named pipe")
		}
	})
	t.Run("a new lock file is private", func(t *testing.T) {
		dir := t.TempDir()
		fb, _ := NewFileStateBackend(dir)
		unlock, err := fb.LockState()
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		info, err := os.Lstat(filepath.Join(dir, stateLockFileName))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("lock file: %v, %v", info, err)
		}
	})
}
