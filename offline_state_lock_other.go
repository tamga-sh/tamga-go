//go:build !(darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd) && !windows

package tamga

import "os"

// Platforms without a usable file lock (solaris, aix, wasm, plan9, ...) keep
// the in-process rule: one activator at a time. There is no lock file.
func openLockFile(string) (*os.File, error) { return nil, nil }

func tryLockFile(*os.File) (bool, error) { return true, nil }

func unlockFile(*os.File) {}
