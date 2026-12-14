package tamga

import (
	"fmt"
	"os"
	"path/filepath"
)

// StateLocker is the optional interface of a StateBackend that can exclude
// other activators sharing the same store. OfflineActivator holds the lock
// from the re-load to the store of every read-modify-write, so two processes
// (or two activators) never overwrite each other's update. FileStateBackend
// locks a sibling file with flock or LockFileEx; MemoryStateBackend uses a
// mutex. A backend without it is as safe as one activator at a time.
type StateLocker interface {
	// LockState blocks until it holds the exclusive lock and returns the
	// function that releases it.
	LockState() (unlock func(), err error)
}

const stateLockFileName = ".offline-state.lock"

// LockState implements StateLocker with a lock file next to the record.
func (f *FileStateBackend) LockState() (func(), error) {
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		return nil, fmt.Errorf("tamga: offline state directory: %w", err)
	}
	file, err := os.OpenFile(filepath.Join(f.dir, stateLockFileName), os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // fixed name below the backend's own directory
	if err != nil {
		return nil, fmt.Errorf("tamga: lock offline state: %w", err)
	}
	if err := lockFileExclusive(file); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("tamga: lock offline state: %w", err)
	}
	return func() {
		unlockFile(file)
		_ = file.Close()
	}, nil
}

// LockState implements StateLocker.
func (m *MemoryStateBackend) LockState() (func(), error) {
	m.lock.Lock()
	return m.lock.Unlock, nil
}
