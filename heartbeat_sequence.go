package tamga

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
)

// SequenceStatus is the server's judgement of a presented heartbeat sequence.
// An unknown value decodes unchanged.
type SequenceStatus string

// Sequence statuses. Only SequenceEnrolled and SequenceOK are unremarkable; see
// each.
const (
	// SequenceEnrolled: the first sequence issued for this machine.
	SequenceEnrolled SequenceStatus = "ENROLLED"
	// SequenceOK: the presented value was current.
	SequenceOK SequenceStatus = "OK"
	// SequenceDuplicate: the value before the current one was presented again,
	// normally because a reply was lost.
	SequenceDuplicate SequenceStatus = "DUPLICATE"
	// SequenceRegressed: an older value was presented (a restored backup or a
	// copy). From another process than the one that advanced the sequence it is
	// a conflict, which is what raises a clone suspicion.
	SequenceRegressed SequenceStatus = "REGRESSED"
	// SequenceUnknown: a value never issued for this machine.
	SequenceUnknown SequenceStatus = "UNKNOWN"
	// SequenceReset: no value was presented although the machine has one, for
	// instance after the storage was lost.
	SequenceReset SequenceStatus = "RESET"
)

// CloneStatus is MachineAttributes.CloneStatus.
type CloneStatus string

// Clone statuses.
const (
	CloneNone      CloneStatus = "NONE"
	CloneSuspected CloneStatus = "SUSPECTED"
	CloneConfirmed CloneStatus = "CONFIRMED"
)

// HeartbeatSequence is the meta of a sequenced heartbeat reply.
type HeartbeatSequence struct {
	Value  string         `json:"sequence"`
	Status SequenceStatus `json:"sequence_status"`
}

// OK reports whether the server found nothing to remark on.
func (s HeartbeatSequence) OK() bool {
	return s.Status == SequenceOK || s.Status == SequenceEnrolled
}

// ErrHeartbeatSequenceNotSaved is returned when the ping succeeded but the new
// sequence could not be stored. The Machine and HeartbeatSequence are returned
// too. The next ping presents the previous value, which the server answers with
// the same new one.
var ErrHeartbeatSequenceNotSaved = errors.New("tamga: heartbeat sequence was not saved")

// bootNonce identifies this process run to the server. It lives in memory only.
var bootNonce = sync.OnceValues(func() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("tamga: generate boot nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
})

// PingHeartbeatWithSequence is PingHeartbeat that also presents the stored
// heartbeat sequence and saves the one the server returns, before returning.
//
// With a nil identity it is exactly PingHeartbeat and the sequence is nil. The
// sequence is also nil when the server does not answer with one (an older
// server). Read Status: a value other than ENROLLED and OK is worth logging,
// and none of them is a reason to stop the heartbeat.
func (c *Client) PingHeartbeatWithSequence(ctx context.Context, machineID string, identity *InstallationIdentity) (*Machine, *HeartbeatSequence, error) {
	if identity == nil {
		machine, err := c.PingHeartbeat(ctx, machineID)
		return machine, nil, err
	}
	select {
	case identity.turn <- struct{}{}:
		defer func() { <-identity.turn }()
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}

	boot, err := bootNonce()
	if err != nil {
		return nil, nil, err
	}
	previous, err := identity.sequenceFor(machineID)
	if err != nil {
		return nil, nil, err
	}
	body := map[string]any{"meta": map[string]any{"sequence": previous, "boot": boot}}
	machine, sequence, err := decodeJSONAPIWithMeta[Machine, *HeartbeatSequence](ctx, c, "POST",
		fmt.Sprintf("/machines/%s/actions/ping-heartbeat", escapePathSegment(machineID)), body)
	if err != nil {
		return nil, nil, err
	}
	if sequence == nil || sequence.Value == "" {
		return &machine, nil, nil
	}
	if err := identity.saveSequence(machineID, sequence.Value); err != nil {
		return &machine, sequence, fmt.Errorf("%w: %w", ErrHeartbeatSequenceNotSaved, err)
	}
	return &machine, sequence, nil
}

// WithHeartbeatSequence makes the scheduler send the heartbeat sequence kept by
// identity (see PingHeartbeatWithSequence). Without it the scheduler sends no
// body, as before. Observe the server's verdict with WithHeartbeatOnSequence.
func WithHeartbeatSequence(identity *InstallationIdentity) HeartbeatSchedulerOption {
	return func(s *HeartbeatScheduler) { s.identity = identity }
}

// WithHeartbeatOnSequence registers fn to receive every sequence reply, before
// WithHeartbeatOnTick's callback. Check HeartbeatSequence.OK.
func WithHeartbeatOnSequence(fn func(HeartbeatSequence)) HeartbeatSchedulerOption {
	return func(s *HeartbeatScheduler) { s.onSequence = fn }
}

func (s *HeartbeatScheduler) ping(ctx context.Context) (*Machine, error) {
	machine, sequence, err := s.client.PingHeartbeatWithSequence(ctx, s.machineID, s.identity)
	if sequence != nil && s.onSequence != nil {
		s.onSequence(*sequence)
	}
	return machine, err
}
