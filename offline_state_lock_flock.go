//go:build darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd

package tamga

import (
	"errors"
	"os"
	"syscall"
)

// openLockFile opens (creating it 0600) the lock file without following a
// symlink at the final component and without blocking on a pipe, then checks
// that it is a regular file.
func openLockFile(path string) (*os.File, error) {
	var fd int
	for {
		var err error
		fd, err = syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o600)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if isSymlinkOpenError(err) {
			return nil, errLockFileNotRegular
		}
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: path, Err: err}
		}
		break
	}
	file := os.NewFile(uintptr(fd), path) //nolint:gosec // fd is a valid descriptor just returned by open
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		if err != nil {
			return nil, err
		}
		return nil, errLockFileNotRegular
	}
	return file, nil
}

// tryLockFile takes an flock without waiting. The lock is released when the
// file is closed or the process dies.
func tryLockFile(file *os.File) (bool, error) {
	for {
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) //nolint:gosec // a file descriptor fits an int
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EWOULDBLOCK):
			return false, nil
		default:
			return false, err
		}
	}
}

func unlockFile(file *os.File) {
	_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN) //nolint:gosec // a file descriptor fits an int
}
