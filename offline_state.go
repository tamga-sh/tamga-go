package tamga

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	internalcrypto "github.com/tamga-sh/tamga-go/internal/crypto"
)

const (
	offlineStateVersion   = 1
	offlineStateAAD       = "tamga-offline-state/v1"
	offlineStateNonceSize = 12
	maxOfflineTombstones  = 16
	maxOfflineReceipts    = 16
	// pendingRequestMaxAge is how long a request waits for its bundle: the
	// server's own freshness window for a request.
	pendingRequestMaxAge = 30 * 24 * 3600
	// pendingIATSkewSeconds is how far before its request a bundle's iat may lie.
	pendingIATSkewSeconds = 300
	// pendingFutureSkewSeconds is how far ahead of now a request's creation
	// time may lie before the request is treated as expired.
	pendingFutureSkewSeconds = 300
)

// offlineState is the plaintext of the sealed record. Its layout is private to
// this SDK: other SDKs seal their own, and nothing reads it across languages.
type offlineState struct {
	Pending    *offlinePending   `json:"pending,omitempty"`
	Receipts   []offlineReceipt  `json:"receipts,omitempty"`
	Installed  *offlineInstalled `json:"installed,omitempty"`
	Tombstones []string          `json:"tombstones"`
	V          int               `json:"v"`
	HighWater  int64             `json:"high_water"`
	Writes     uint64            `json:"writes"`
}

// offlinePending is the activation or renewal request waiting for its answer.
// Digest is the lower-case hex SHA-256 of Text, the full request text, which is
// kept so the request can be shown again after a restart.
type offlinePending struct {
	Kind    OfflineRequestKind `json:"kind"`
	Nonce   string             `json:"nonce"`
	Digest  string             `json:"digest"`
	Text    string             `json:"text"`
	Created int64              `json:"created"`
}

// offlineReceipt is a deactivation request that still has to reach the server,
// keyed by the jti of the bundle it released. There is one per deactivation, up
// to maxOfflineReceipts, because replacing an undelivered receipt would strand
// its seat; each lives until the caller clears it.
type offlineReceipt struct {
	JTI       string `json:"jti"`
	Text      string `json:"text"`
	LicenseID string `json:"license_id"`
	MachineID string `json:"machine_id"`
	Created   int64  `json:"created"`
}

// offlineInstalled is the bundle in force, kept as the signed text so every
// start re-verifies it instead of trusting a stored verdict.
type offlineInstalled struct {
	Bundle    string `json:"bundle"`
	JTI       string `json:"jti"`
	LicenseID string `json:"license_id"`
	MachineID string `json:"machine_id"`
	IAT       int64  `json:"iat"`
	EXP       int64  `json:"exp"`
}

// livePending returns the pending request unless it has waited longer than the
// server accepts one for, or was created more than pendingFutureSkewSeconds
// after now (a request made while the clock ran ahead would otherwise never
// expire and every real bundle would fail the iat floor against it).
func (s offlineState) livePending(now int64) *offlinePending {
	if s.Pending == nil || now-s.Pending.Created > pendingRequestMaxAge ||
		s.Pending.Created-now > pendingFutureSkewSeconds {
		return nil
	}
	return s.Pending
}

func (s offlineState) withTombstone(jti string) offlineState {
	t := append(slices.Clone(s.Tombstones), jti)
	if len(t) > maxOfflineTombstones {
		t = t[len(t)-maxOfflineTombstones:]
	}
	s.Tombstones = t
	return s
}

func (s offlineState) hasTombstone(jti string) bool {
	for _, have := range s.Tombstones {
		if constantTimeEqual(have, jti) {
			return true
		}
	}
	return false
}

// offlineStateSealer seals and opens the record with AES-256-GCM under a key
// derived from the licence key, so the file is useless without it and cannot be
// edited, nor moved to another account, product or machine.
type offlineStateSealer struct {
	licenseKey  secretString
	accountID   string
	productID   string
	fingerprint string
}

func (z offlineStateSealer) key() ([32]byte, error) {
	return internalcrypto.DeriveOfflineStateKey(z.licenseKey.reveal(), z.accountID, z.productID, z.fingerprint)
}

func (z offlineStateSealer) seal(st offlineState) ([]byte, error) {
	plain, err := json.Marshal(st)
	if err != nil {
		return nil, fmt.Errorf("tamga: encode offline state: %w", err)
	}
	return z.sealBytes(plain)
}

// sealBytes returns nonce || ciphertext || tag with a fresh random nonce.
func (z offlineStateSealer) sealBytes(plain []byte) ([]byte, error) {
	key, err := z.key()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, offlineStateNonceSize)
	if _, randErr := io.ReadFull(offlineRandom, nonce); randErr != nil {
		return nil, fmt.Errorf("tamga: offline state nonce: %w", randErr)
	}
	sealed, err := internalcrypto.SealAESGCMWithAAD(key, nonce, plain, []byte(offlineStateAAD))
	if err != nil {
		return nil, err
	}
	return append(nonce, sealed...), nil
}

// open decrypts and strictly decodes a record. Every failure is ErrStateTampered:
// to the caller a damaged file and a forged one are the same thing.
func (z offlineStateSealer) open(blob []byte) (offlineState, error) {
	var zero offlineState
	if len(blob) < offlineStateNonceSize+16 {
		return zero, fmt.Errorf("%w: record too short", ErrStateTampered)
	}
	key, err := z.key()
	if err != nil {
		return zero, err
	}
	plain, openErr := internalcrypto.OpenAESGCMWithAAD(key, blob[:offlineStateNonceSize], blob[offlineStateNonceSize:], []byte(offlineStateAAD))
	if openErr != nil {
		return zero, fmt.Errorf("%w: the record does not open", ErrStateTampered)
	}
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	var st offlineState
	if decErr := dec.Decode(&st); decErr != nil {
		return zero, fmt.Errorf("%w: malformed record", ErrStateTampered)
	}
	if _, tokErr := dec.Token(); !errors.Is(tokErr, io.EOF) {
		return zero, fmt.Errorf("%w: trailing data in the record", ErrStateTampered)
	}
	if st.V != offlineStateVersion {
		return zero, fmt.Errorf("%w: unsupported record version %d", ErrStateTampered, st.V)
	}
	if len(st.Receipts) > maxOfflineReceipts {
		return zero, fmt.Errorf("%w: too many receipts", ErrStateTampered)
	}
	if p := st.Pending; p != nil && p.Kind != OfflineActivate && p.Kind != OfflineRenew {
		return zero, fmt.Errorf("%w: unknown pending kind", ErrStateTampered)
	}
	return st, nil
}
