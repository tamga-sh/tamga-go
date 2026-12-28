package tamga

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	// installationFingerprintScheme and installationFingerprintSource are what
	// the server records for this kind of fingerprint.
	installationFingerprintScheme = "tamga-install-v1"
	installationFingerprintSource = "installation-id"

	installationStateFileName = "installation-go-v1.bin"
	installationRecordKind    = "tamga-installation"
	installationRecordVersion = 1
)

// ErrInstallationState is returned when the stored installation record cannot
// be read as one. It is never overwritten: a new identity would take another
// seat, so the application decides whether to delete the record.
var ErrInstallationState = errors.New("tamga: invalid installation record")

// InstallationIdentity is a random id generated once per installation and kept
// in the application's own storage, for hosts whose hardware identifies nothing
// (containers, cloned virtual machines). It also keeps the latest heartbeat
// sequence, so a copy of the application's data carries both and the server can
// tell the copy from the original.
//
// It implements FingerprintInput, so it works with WithFingerprint,
// ActivateMachineWith and OfflineConfig. Goroutines of one process are
// serialised. The SDK does not hold the storage lock across a heartbeat, so
// processes that share the storage must run PingHeartbeatWithSequence under a
// cross-process lock of their own. Copies of the record are what clone
// detection reports.
type InstallationIdentity struct {
	state StateBackend
	// turn serialises sequenced heartbeats, so two goroutines never present the
	// same value and make one look stale. A channel so that waiting honours ctx.
	turn chan struct{}
	id   string
}

type installationRecord struct {
	Kind           string `json:"kind"`
	InstallationID string `json:"installation_id"`
	// MachineID is the machine Sequence belongs to: a value issued for one
	// machine means nothing to another.
	MachineID string `json:"machine_id,omitempty"`
	Sequence  string `json:"sequence,omitempty"`
	V         int    `json:"v"`
}

// NewInstallationStateBackend returns a FileStateBackend for an
// InstallationIdentity in dir. It uses its own file name, so it can share a
// directory with the offline activator's state. Do not give one
// NewFileStateBackend to both.
func NewInstallationStateBackend(dir string) (*FileStateBackend, error) {
	backend, err := NewFileStateBackend(dir)
	if err != nil {
		return nil, err
	}
	backend.name = installationStateFileName
	return backend, nil
}

// NewInstallationIdentity loads the identity from state, or generates one and
// stores it. state is the same interface the offline activator uses; a backend
// that also implements StateLocker (the built-in ones do) is locked so two
// processes starting at once agree on one id.
func NewInstallationIdentity(state StateBackend) (*InstallationIdentity, error) {
	if state == nil {
		return nil, fmt.Errorf("tamga: installation identity needs a StateBackend")
	}
	identity := &InstallationIdentity{state: state, turn: make(chan struct{}, 1)}
	err := identity.locked(func() error {
		record, found, err := identity.read()
		if err != nil {
			return err
		}
		if !found {
			id, err := newInstallationID(rand.Reader)
			if err != nil {
				return err
			}
			record = installationRecord{InstallationID: id}
			if err := identity.write(record); err != nil {
				return err
			}
		}
		identity.id = record.InstallationID
		return nil
	})
	if err != nil {
		return nil, err
	}
	return identity, nil
}

// ID returns the installation id, a lower-case version 4 UUID.
func (i *InstallationIdentity) ID() string { return i.id }

// Fingerprint returns the machine fingerprint derived from the id: the value to
// send as CreateMachineOptions.Fingerprint and Scope.Fingerprint.
func (i *InstallationIdentity) Fingerprint() string { return installationFingerprint(i.id) }

func (i *InstallationIdentity) fingerprintInput() (string, map[string]any) {
	return i.Fingerprint(), map[string]any{metadataFingerprintKey: map[string]any{
		"scheme": installationFingerprintScheme,
		"source": installationFingerprintSource,
	}}
}

func installationFingerprint(id string) string {
	sum := sha256.Sum256([]byte(installationFingerprintScheme + ":" + id))
	return hex.EncodeToString(sum[:])
}

func newInstallationID(random io.Reader) (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(random, b[:]); err != nil {
		return "", fmt.Errorf("tamga: generate installation id: %w", err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// locked runs fn holding the backend's lock, when it has one.
func (i *InstallationIdentity) locked(fn func() error) error {
	if locker, ok := i.state.(StateLocker); ok {
		unlock, err := locker.LockState()
		if err != nil {
			return err
		}
		defer unlock()
	}
	return fn()
}

func (i *InstallationIdentity) read() (installationRecord, bool, error) {
	blob, found, err := i.state.Load()
	if err != nil {
		return installationRecord{}, false, fmt.Errorf("tamga: load installation record: %w", err)
	}
	if !found {
		return installationRecord{}, false, nil
	}
	var record installationRecord
	if err := json.Unmarshal(blob, &record); err != nil ||
		record.Kind != installationRecordKind || record.V != installationRecordVersion ||
		!isCanonicalUUID(record.InstallationID) {
		return installationRecord{}, false, ErrInstallationState
	}
	// Another installation's record is not this one's to read or replace. The
	// id is empty only while NewInstallationIdentity is loading it.
	if i.id != "" && record.InstallationID != i.id {
		return installationRecord{}, false, ErrInstallationState
	}
	return record, true, nil
}

func (i *InstallationIdentity) write(record installationRecord) error {
	record.Kind, record.V = installationRecordKind, installationRecordVersion
	blob, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("tamga: encode installation record: %w", err)
	}
	if err := i.state.Store(blob); err != nil {
		return fmt.Errorf("tamga: store installation record: %w", err)
	}
	return nil
}

// sequenceFor returns the stored sequence for machineID, or nil.
func (i *InstallationIdentity) sequenceFor(machineID string) (*string, error) {
	var sequence *string
	err := i.locked(func() error {
		record, found, err := i.read()
		if err == nil && found && record.MachineID == machineID && record.Sequence != "" {
			sequence = &record.Sequence
		}
		return err
	})
	return sequence, err
}

func (i *InstallationIdentity) saveSequence(machineID, sequence string) error {
	return i.locked(func() error {
		record, found, err := i.read()
		if err != nil {
			return err
		}
		if !found {
			record = installationRecord{InstallationID: i.id}
		}
		record.MachineID, record.Sequence = machineID, sequence
		return i.write(record)
	})
}
