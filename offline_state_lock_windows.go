//go:build windows

package tamga

import (
	"os"

	"golang.org/x/sys/windows"
)

// lockFileExclusive takes a LockFileEx lock on the first byte of file; it
// blocks until it is granted and is released when the process dies.
func lockFileExclusive(file *os.File) error {
	return windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, new(windows.Overlapped))
}

func unlockFile(file *os.File) {
	_ = windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, new(windows.Overlapped))
}
