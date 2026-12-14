//go:build unix

package tamga

import (
	"errors"
	"os"
	"path/filepath"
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
