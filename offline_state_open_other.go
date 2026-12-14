//go:build !unix

package tamga

import "os"

// openStateFile opens the state file through the root. Where the platform has
// no no-follow open, a symlink or directory is refused by the Lstat before
// this, and the handle is checked for a regular file after it.
func openStateFile(_ string, root *os.Root, name string) (*os.File, error) {
	return root.Open(name)
}

func isSymlinkOpenError(error) bool { return false }
