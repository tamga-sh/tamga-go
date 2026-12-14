package tamga

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

const offlineStateFileName = "offline-state.bin"

// StateBackend stores the one sealed offline-state record of an
// (account, product). The record is opaque, already encrypted and
// authenticated bytes: a backend only has to keep them and give them back.
//
// The default is FileStateBackend. An application can plug the operating
// system's keychain (or any store) in by implementing this interface; a store
// that the user cannot copy or restore from a backup closes the "restore an
// older state file" gap that a plain file leaves open.
//
// Calls on one OfflineActivator are serialised, but two processes (or two
// activators) sharing one store are not coordinated.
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

// FileStateBackend keeps the record in one file in a directory it owns. A
// write goes to a temporary file in the same directory, is synced, and is
// renamed over the record, so an interrupted write leaves the previous record
// intact (a leftover temporary file is ignored). The file mode is 0600 and a
// directory it creates is 0700 (Unix; Windows applies the directory's ACL).
type FileStateBackend struct {
	dir string
}

// NewFileStateBackend returns a backend that stores its record in dir. It
// touches nothing on disk: the directory is created (0700) by the first Store.
func NewFileStateBackend(dir string) (*FileStateBackend, error) {
	if dir == "" {
		return nil, offlineConfigErr("the state directory is empty")
	}
	return &FileStateBackend{dir: dir}, nil
}

func (f *FileStateBackend) path() string { return filepath.Join(f.dir, offlineStateFileName) }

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
	data, err := root.ReadFile(offlineStateFileName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("tamga: read offline state: %w", err)
	}
	return data, true, nil
}

// Store implements StateBackend.
func (f *FileStateBackend) Store(data []byte) (err error) {
	if err = os.MkdirAll(f.dir, 0o700); err != nil {
		return fmt.Errorf("tamga: offline state directory: %w", err)
	}
	tmp, err := os.CreateTemp(f.dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("tamga: write offline state: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	// os.CreateTemp already creates the file 0600 on Unix; Chmod is not
	// supported on Windows, where the directory ACL applies instead.
	if runtime.GOOS != "windows" {
		if err = tmp.Chmod(0o600); err != nil {
			return fmt.Errorf("tamga: write offline state: %w", err)
		}
	}
	if _, err = tmp.Write(data); err != nil {
		return fmt.Errorf("tamga: write offline state: %w", err)
	}
	if err = tmp.Sync(); err != nil {
		return fmt.Errorf("tamga: write offline state: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("tamga: write offline state: %w", err)
	}
	if err = os.Rename(tmpName, f.path()); err != nil {
		return fmt.Errorf("tamga: write offline state: %w", err)
	}
	return syncDir(f.dir)
}

// syncDir flushes the rename itself on systems where a directory can be
// opened and synced; Windows cannot, and NTFS journals the rename.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("tamga: sync offline state directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	d, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("tamga: sync offline state directory: %w", err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("tamga: sync offline state directory: %w", err)
	}
	return nil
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
