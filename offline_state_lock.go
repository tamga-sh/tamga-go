package tamga

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// StateLocker is the optional interface of a StateBackend that can exclude
// other activators sharing the same store. OfflineActivator holds the lock
// from the re-load to the store of every read-modify-write, so two processes
// (or two activators) never overwrite each other's update.
//
// The lock is not reentrant, and it is held while the activator calls Load and
// Store: neither may take it again. A backend that wraps another one (a
// decorator adding encryption, say) must forward LockState to it, or the
// wrapper silently loses the protection. A custom Store must be atomic (the
// old record or the new one after a crash), because other processes read the
// record without the lock.
//
// FileStateBackend locks a sibling file with flock (Linux, the BSDs, macOS,
// illumos) or LockFileEx (Windows); on other platforms its LockState excludes
// nothing, and one activator at a time is the rule. MemoryStateBackend uses a
// mutex. A backend without StateLocker is as safe as one activator at a time.
type StateLocker interface {
	// LockState blocks until it holds the exclusive lock and returns the
	// function that releases it. It gives up with an error rather than
	// waiting forever.
	LockState() (unlock func(), err error)
}

const stateLockFileName = ".offline-state.lock"

// Test seams: the bounded wait and the platform's lock attempt.
var (
	stateLockTimeout = 10 * time.Second
	stateLockPoll    = 5 * time.Millisecond
	stateLockTry     = tryLockFile
)

// LockState implements StateLocker with a lock file next to the record. The
// file is created (0600) with the state directory when a call that writes
// needs it, never followed through a symlink, and must be a regular file. A
// wait of more than ten seconds fails; so does a file system that cannot lock
// (a network share without lock support, for instance): failing closed is
// the point, a lock that silently does nothing would lose updates.
func (f *FileStateBackend) LockState() (func(), error) {
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		return nil, fmt.Errorf("tamga: offline state directory: %w", err)
	}
	lockName := stateLockFileName
	if f.name != "" {
		lockName = "." + f.name + ".lock"
	}
	file, err := openLockFile(filepath.Join(f.dir, lockName))
	if err != nil {
		return nil, fmt.Errorf("tamga: lock offline state: %w", err)
	}
	deadline := time.Now().Add(stateLockTimeout)
	for {
		locked, err := stateLockTry(file)
		if err != nil {
			closeLockFile(file)
			return nil, fmt.Errorf("tamga: lock offline state: %w (this file system may not support file locks: use a local directory)", err)
		}
		if locked {
			break
		}
		if !time.Now().Before(deadline) {
			closeLockFile(file)
			return nil, fmt.Errorf("tamga: lock offline state: another process held the lock for more than %s", stateLockTimeout)
		}
		time.Sleep(stateLockPoll)
	}
	return func() {
		unlockFile(file)
		closeLockFile(file)
	}, nil
}

func closeLockFile(file *os.File) {
	if file != nil {
		_ = file.Close()
	}
}

var errLockFileNotRegular = errors.New("the lock file is not a regular file; remove it and try again")

// LockState implements StateLocker.
func (m *MemoryStateBackend) LockState() (func(), error) {
	m.lock.Lock()
	return m.lock.Unlock, nil
}
