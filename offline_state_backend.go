package tamga

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The name carries the SDK, so two SDKs on one host never share (and misparse)
// each other's record; the key derivation and AAD are the same in every SDK.
const offlineStateFileName = "offline-state-go-v1.bin"

// StateBackend stores the one sealed offline-state record of an
// (account, product). The record is opaque, already encrypted and
// authenticated bytes: a backend only has to keep them and give them back.
//
// The default is FileStateBackend. An application can plug the operating
// system's keychain (or any store) in by implementing this interface; a store
// that the user cannot copy or restore from a backup closes the "restore an
// older state file" gap that a plain file leaves open.
//
// Calls on one OfflineActivator are serialised. Two processes (or two
// activators) sharing one store are coordinated only if the backend also
// implements StateLocker, which FileStateBackend and MemoryStateBackend do.
type StateBackend interface {
	// Load returns the stored record. found is false, with a nil error, when
	// nothing has been stored yet.
	Load() (data []byte, found bool, err error)
	// Store replaces the record. It must be atomic: after a crash a later Load
	// returns the old record or the new one, never a mixture.
	Store(data []byte) error
}

// MemoryStateBackend keeps the record in memory only. It is for tests and for
// examples; a real application loses its trusted-time mark with the process.
// The zero value is ready to use and safe for concurrent use.
type MemoryStateBackend struct {
	data  []byte
	mu    sync.Mutex
	lock  sync.Mutex // LockState
	found bool
}

// Load implements StateBackend.
func (m *MemoryStateBackend) Load() ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.found {
		return nil, false, nil
	}
	return append([]byte(nil), m.data...), true, nil
}

// Store implements StateBackend.
func (m *MemoryStateBackend) Store(data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data, m.found = append([]byte(nil), data...), true
	return nil
}

// maxOfflineStateFileBytes caps what Load reads: a sealed record is a few KB, so
// anything larger is not one, and an unbounded read of a file an attacker can
// replace would be a memory bomb.
const maxOfflineStateFileBytes = 2 << 20

const (
	// staleTempAge is how old a leftover temp file of this backend must be
	// before Store removes it, so a write in flight in another process is safe.
	staleTempAge = time.Minute
	// renameAttempts and renameRetryDelay bound the retry of a rename that
	// Windows refuses while a virus scanner or indexer holds the target.
	renameAttempts   = 5
	renameRetryDelay = 50 * time.Millisecond

	tempFilePrefix = ".state-"
	tempFileSuffix = ".tmp"
)

// FileStateBackend keeps the record in one file in a directory it owns. A
// write goes to a temporary file in the same directory, is synced, and is
// renamed over the record, so an interrupted write leaves the previous record
// intact; leftover temporary files of an interrupted write are removed by the
// next Store. The file mode is 0600 and a directory it creates is 0700 (Unix;
// Windows applies the directory's ACL); a directory that already exists is
// never re-chmodded, its mode is the caller's. A directory or other
// non-regular entry at the state path is damage (ErrStateTampered on Load) that
// the backend never deletes: Store names the path and asks for its removal. A
// symbolic link there is also ErrStateTampered on Load, but Store replaces the
// link itself, which is how the recovery from it works. Reads refuse a symbolic
// link, a file that is not regular and anything over 2 MiB.
type FileStateBackend struct {
	// syncDir flushes the directory after the rename; nil means syncDirectory.
	// A field so a test can make it fail.
	syncDir func(*os.Root) error
	// rename moves the temp file over the record; nil means os.Root.Rename. A
	// field so a test can make it fail.
	rename func(root *os.Root, from, to string) error
	// open opens the state file; nil means openStateFile. A field so a test can
	// make it fail.
	open func(dir string, root *os.Root, name string) (*os.File, error)
	// afterLstat runs between Load's Lstat and its open; a test swaps the file there.
	afterLstat func()
	dir        string
	// name is the record file inside dir; "" means offlineStateFileName.
	name string
}

func (f *FileStateBackend) fileName() string {
	if f.name == "" {
		return offlineStateFileName
	}
	return f.name
}

// NewFileStateBackend returns a backend that stores its record in dir. It
// touches nothing on disk: the directory is created (0700) by the first Store.
func NewFileStateBackend(dir string) (*FileStateBackend, error) {
	if dir == "" {
		return nil, offlineConfigErr("the state directory is empty")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, offlineConfigErr("the state directory cannot be made absolute: %v", err)
	}
	return &FileStateBackend{dir: abs}, nil
}

// Load implements StateBackend.
func (f *FileStateBackend) Load() ([]byte, bool, error) {
	root, err := os.OpenRoot(f.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("tamga: read offline state: %w", err)
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(f.fileName())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("tamga: read offline state: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%w: the state file is not a regular file", ErrStateTampered)
	}
	if f.afterLstat != nil {
		f.afterLstat()
	}
	// The Lstat above is only a first filter. What decides is the handle: it
	// is opened without following a symlink or blocking on a pipe, and must be
	// a regular file. It is never compared with the Lstat result: a concurrent
	// Store renames a new record over the old one, which is legitimate, and an
	// inode number can be reused.
	open := f.open
	if open == nil {
		open = openStateFile
	}
	file, err := open(f.dir, root, f.fileName())
	if err != nil {
		// An open errno says "tampered" only when a fresh Lstat confirms the
		// entry is no regular file any more. A regular file that fails to open
		// (a flaky FUSE or network mount: ENXIO, ENODEV, EOPNOTSUPP, EIO, even a
		// spurious ELOOP) is a backend error: tampered triggers the activation
		// recovery, which overwrites the installed bundle and the receipts.
		if isSymlinkOpenError(err) {
			if again, lerr := root.Lstat(f.fileName()); lerr == nil && !again.Mode().IsRegular() {
				return nil, false, fmt.Errorf("%w: the state file is a symbolic link", ErrStateTampered)
			}
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("tamga: read offline state: %w", err)
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil {
		return nil, false, fmt.Errorf("tamga: read offline state: %w", err)
	}
	if !opened.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%w: the state file is not a regular file", ErrStateTampered)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxOfflineStateFileBytes+1))
	if err != nil {
		return nil, false, fmt.Errorf("tamga: read offline state: %w", err)
	}
	if len(data) > maxOfflineStateFileBytes {
		return nil, false, fmt.Errorf("%w: the state file is larger than %d bytes", ErrStateTampered, maxOfflineStateFileBytes)
	}
	return data, true, nil
}

// Store implements StateBackend. Once the rename has landed the record is
// stored: the directory sync after it is best effort and its failure is not an
// error, because reporting a write that did happen as failed would make the
// caller retry or roll back something that is already durable on every
// journalling filesystem.
func (f *FileStateBackend) Store(data []byte) error {
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		return fmt.Errorf("tamga: offline state directory: %w", err)
	}
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		return fmt.Errorf("tamga: write offline state: %w", err)
	}
	defer func() { _ = root.Close() }()
	// A symlink is replaced (the rename below swaps the link itself, it never
	// follows it); a directory, pipe, socket or device is damage that is never
	// deleted, so the caller is asked to remove it.
	if info, lerr := root.Lstat(f.fileName()); lerr == nil && !info.Mode().IsRegular() && info.Mode()&fs.ModeSymlink == 0 {
		return fmt.Errorf("tamga: write offline state: %s is not a regular file; remove it and try again",
			filepath.Join(f.dir, f.fileName()))
	}
	sweepStaleTemps(root, time.Now())
	tmpName, err := writeTemp(root, data)
	if err != nil {
		return err
	}
	rename := f.rename
	if rename == nil {
		rename = (*os.Root).Rename
	}
	err = retryRename(func() error { return rename(root, tmpName, f.fileName()) }, runtime.GOOS, time.Sleep)
	if err != nil {
		_ = root.Remove(tmpName)
		return fmt.Errorf("tamga: write offline state: %w", err)
	}
	sync := f.syncDir
	if sync == nil {
		sync = syncDirectory
	}
	_ = sync(root) // best effort by contract, see above
	return nil
}

// writeTemp writes data to a new 0600 temp file in root and syncs it.
func writeTemp(root *os.Root, data []byte) (name string, err error) {
	var suffix [8]byte
	if _, err = io.ReadFull(offlineRandom, suffix[:]); err != nil {
		return "", fmt.Errorf("tamga: write offline state: %w", err)
	}
	name = tempFilePrefix + hex.EncodeToString(suffix[:]) + tempFileSuffix
	tmp, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("tamga: write offline state: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = root.Remove(name)
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		return "", fmt.Errorf("tamga: write offline state: %w", err)
	}
	if err = tmp.Sync(); err != nil {
		return "", fmt.Errorf("tamga: write offline state: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return "", fmt.Errorf("tamga: write offline state: %w", err)
	}
	return name, nil
}

// sweepStaleTemps removes this backend's temp files that a crashed write left
// behind. Failures are ignored: a leftover is clutter, never a wrong record.
func sweepStaleTemps(root *os.Root, now time.Time) {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, tempFilePrefix) || !strings.HasSuffix(name, tempFileSuffix) {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || now.Sub(info.ModTime()) < staleTempAge {
			continue
		}
		_ = root.Remove(name)
	}
}

// retryRename runs rename, retrying a transient Windows failure up to
// renameAttempts times; other errors, and every error elsewhere, are final.
func retryRename(rename func() error, goos string, sleep func(time.Duration)) error {
	var err error
	for attempt := 0; attempt < renameAttempts; attempt++ {
		if err = rename(); err == nil || !isTransientRenameError(goos, err) {
			return err
		}
		if attempt < renameAttempts-1 {
			sleep(renameRetryDelay)
		}
	}
	return err
}

// Windows error codes that mean another process briefly holds the file.
const (
	winErrAccessDenied     syscall.Errno = 5
	winErrSharingViolation syscall.Errno = 32
)

func isTransientRenameError(goos string, err error) bool {
	return goos == "windows" && (errors.Is(err, winErrAccessDenied) || errors.Is(err, winErrSharingViolation))
}

// syncDirectory flushes the rename itself where a directory can be opened and
// synced; Windows cannot, and NTFS journals the rename.
func syncDirectory(root *os.Root) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// DefaultOfflineStateDir is where FileStateBackend keeps the record when the
// application names no directory: Linux $XDG_DATA_HOME/tamga/<account>/<product>
// (falling back to ~/.local/share), macOS ~/Library/Application Support/tamga/...,
// Windows %LOCALAPPDATA%\tamga\.... On iOS and Android there is no default and
// the application must pass a directory (for Android, the app's no-backup
// files directory, so a backup restore cannot bring an old record back).
func DefaultOfflineStateDir(accountID, productID string) (string, error) {
	return defaultOfflineStateDir(runtime.GOOS, os.Getenv, os.UserHomeDir, accountID, productID)
}

func defaultOfflineStateDir(goos string, getenv func(string) string, home func() (string, error), accountID, productID string) (string, error) {
	if !isCanonicalUUID(accountID) || !isCanonicalUUID(productID) {
		return "", offlineConfigErr("account and product ids must be canonical UUIDs")
	}
	sub := filepath.Join("tamga", accountID, productID)
	switch goos {
	case "ios", "android":
		return "", offlineConfigErr("%s has no default state directory: pass one", goos)
	case "windows":
		base := getenv("LOCALAPPDATA")
		if base == "" {
			return "", offlineConfigErr("LOCALAPPDATA is not set: pass a state directory")
		}
		return filepath.Join(base, sub), nil
	}
	if goos != "darwin" {
		if xdg := getenv("XDG_DATA_HOME"); filepath.IsAbs(xdg) {
			return filepath.Join(xdg, sub), nil
		}
	}
	h, err := home()
	if err != nil || h == "" {
		return "", offlineConfigErr("no home directory: pass a state directory")
	}
	if goos == "darwin" {
		return filepath.Join(h, "Library", "Application Support", sub), nil
	}
	return filepath.Join(h, ".local", "share", sub), nil
}
