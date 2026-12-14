//go:build !unix && !windows

package tamga

import "os"

// Platforms without a file lock fall back to the in-process rule: one activator
// at a time.
func lockFileExclusive(*os.File) error { return nil }

func unlockFile(*os.File) {}
