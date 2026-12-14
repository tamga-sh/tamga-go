//go:build unix

package tamga

import (
	"errors"
	"os"
	"syscall"
)

// lockFileExclusive takes an flock on file, which is held until the file is
// closed or unlockFile runs, and is released by the kernel if the process dies.
func lockFileExclusive(file *os.File) error {
	for {
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX) //nolint:gosec // a file descriptor fits an int
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

func unlockFile(file *os.File) {
	_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN) //nolint:gosec // a file descriptor fits an int
}
