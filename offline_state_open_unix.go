//go:build unix

package tamga

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// openStateFile opens the state file read-only without following a symlink at
// the final component and without blocking on a named pipe. (os.Root resolves
// a final symlink itself and ignores O_NOFOLLOW, hence the direct open; the
// directory is the caller's own and is followed like os.OpenRoot follows it.)
func openStateFile(dir string, _ *os.Root, name string) (*os.File, error) {
	path := filepath.Join(dir, name)
	var fd int
	for {
		var err error
		fd, err = syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err == nil {
			break
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// isSymlinkOpenError reports that O_NOFOLLOW refused a symbolic link.
func isSymlinkOpenError(err error) bool {
	return errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK)
}
