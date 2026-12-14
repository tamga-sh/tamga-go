package tamga

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A35: a filesystem that cannot lock fails closed with a clear error; a lock
// that silently did nothing would lose updates.
func TestFileStateBackend_LockStateFailsClosedWhenTheFileSystemCannotLock(t *testing.T) {
	fb, _ := NewFileStateBackend(t.TempDir())
	old := stateLockTry
	t.Cleanup(func() { stateLockTry = old })
	stateLockTry = func(*os.File) (bool, error) { return false, errors.New("no locks available") }
	unlock, err := fb.LockState()
	if err == nil {
		unlock()
		t.Fatal("LockState succeeded although the file system cannot lock")
	}
	if !strings.Contains(err.Error(), "no locks available") || !strings.Contains(err.Error(), "file system") {
		t.Fatalf("error = %v, want the cause and a hint about the file system", err)
	}
}

// A35: the wait for the lock is bounded.
func TestFileStateBackend_LockStateGivesUpAfterTheTimeout(t *testing.T) {
	dir := t.TempDir()
	holder, _ := NewFileStateBackend(dir)
	waiter, _ := NewFileStateBackend(dir)
	unlock, err := holder.LockState()
	if err != nil {
		t.Fatal(err)
	}
	released := false
	defer func() {
		if !released {
			unlock()
		}
	}()
	if !lockExcludesAnotherHandle(t, dir) {
		t.Skip("this platform has no file lock")
	}
	oldT, oldP := stateLockTimeout, stateLockPoll
	t.Cleanup(func() { stateLockTimeout, stateLockPoll = oldT, oldP })
	stateLockTimeout, stateLockPoll = 100*time.Millisecond, time.Millisecond

	start := time.Now()
	u2, err := waiter.LockState()
	if err == nil {
		u2()
		t.Fatal("a second LockState succeeded while the first was held")
	}
	if !strings.Contains(err.Error(), "held the lock") {
		t.Fatalf("error = %v", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("LockState waited %s, want about 100ms", took)
	}
	unlock()
	released = true
	u3, err := waiter.LockState()
	if err != nil {
		t.Fatalf("LockState after the holder released: %v", err)
	}
	u3()
}

// lockExcludesAnotherHandle reports whether a lock held on the directory's
// lock file keeps a second open of it out (false on platforms without locks).
func lockExcludesAnotherHandle(t *testing.T, dir string) bool {
	t.Helper()
	file, err := openLockFile(filepath.Join(dir, stateLockFileName))
	if err != nil || file == nil {
		return false
	}
	defer func() { _ = file.Close() }()
	locked, err := tryLockFile(file)
	if locked {
		unlockFile(file)
	}
	return err == nil && !locked
}
