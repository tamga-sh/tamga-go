package tamga

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestInstallationFingerprint_SharedVector(t *testing.T) {
	got := installationFingerprint("2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00")
	const want = "2b573eac3c2c555872209a38c5f52d28c0d74ec4d040e8a855039484e0b4b186"
	if got != want {
		t.Fatalf("fingerprint = %s, want %s", got, want)
	}
}

func TestNewInstallationIdentity_GeneratesOnceAndPersists(t *testing.T) {
	state := &MemoryStateBackend{}
	first, err := NewInstallationIdentity(state)
	if err != nil {
		t.Fatalf("NewInstallationIdentity() error = %v", err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(first.ID()) {
		t.Fatalf("ID = %q is not a version 4 UUID", first.ID())
	}
	second, err := NewInstallationIdentity(state)
	if err != nil {
		t.Fatal(err)
	}
	if first.ID() != second.ID() || first.Fingerprint() != second.Fingerprint() {
		t.Fatalf("identity changed: %s then %s", first.ID(), second.ID())
	}
}

func TestNewInstallationIdentity_RefusesForeignRecord(t *testing.T) {
	state := &MemoryStateBackend{}
	if err := state.Store([]byte("sealed bytes of something else")); err != nil {
		t.Fatal(err)
	}
	if _, err := NewInstallationIdentity(state); !errors.Is(err, ErrInstallationState) {
		t.Fatalf("error = %v, want ErrInstallationState", err)
	}
	if got, _, _ := state.Load(); string(got) != "sealed bytes of something else" {
		t.Fatalf("record was overwritten: %q", got)
	}
	if _, err := NewInstallationIdentity(nil); err == nil {
		t.Fatal("nil backend accepted")
	}
}

func TestNewInstallationStateBackend_OwnFileBesideOfflineState(t *testing.T) {
	dir := t.TempDir()
	offline, err := NewFileStateBackend(dir)
	if err != nil {
		t.Fatal(err)
	}
	if serr := offline.Store([]byte("offline")); serr != nil {
		t.Fatal(serr)
	}
	backend, err := NewInstallationStateBackend(dir)
	if err != nil {
		t.Fatal(err)
	}
	first, err := NewInstallationIdentity(backend)
	if err != nil {
		t.Fatal(err)
	}
	again, err := NewInstallationIdentity(backend)
	if err != nil || again.ID() != first.ID() {
		t.Fatalf("reload = %v, %v", again, err)
	}
	if got, _ := fs.ReadFile(os.DirFS(dir), offlineStateFileName); string(got) != "offline" {
		t.Fatalf("offline record = %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, installationStateFileName)); err != nil {
		t.Fatalf("installation record: %v", err)
	}
}

func TestInstallationIdentity_ActivationStampsProvenance(t *testing.T) {
	var attrs map[string]any
	c, closeFn := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Data struct {
				Attributes map[string]any `json:"attributes"`
			} `json:"data"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		attrs = body.Data.Attributes
		_, _ = w.Write([]byte(`{"data":` + representativeMachineJSON + `}`))
	})
	defer closeFn()
	identity, err := NewInstallationIdentity(&MemoryStateBackend{})
	if err != nil {
		t.Fatal(err)
	}
	opts, err := CreateMachineOptions{LicenseID: "lic-id"}.WithFingerprint(identity)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateMachine(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if attrs["fingerprint"] != identity.Fingerprint() {
		t.Fatalf("fingerprint = %v", attrs["fingerprint"])
	}
	got, _ := json.Marshal(attrs["metadata"])
	if want := `{"fingerprint":{"scheme":"tamga-install-v1","source":"installation-id"}}`; string(got) != want {
		t.Fatalf("metadata = %s", got)
	}
}

type sequenceServer struct {
	bodies  []string
	replies []string
	mu      sync.Mutex
}

func (s *sequenceServer) handler(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bodies = append(s.bodies, string(raw))
	meta := ""
	if len(s.replies) > 0 {
		meta, s.replies = s.replies[0], s.replies[1:]
	}
	if meta != "" {
		meta = `,"meta":` + meta
	}
	_, _ = w.Write([]byte(`{"data":` + representativeMachineJSON + meta + `}`))
}

type sentMeta struct {
	Meta struct {
		Sequence *string `json:"sequence"`
		Boot     string  `json:"boot"`
	} `json:"meta"`
}

func (s *sequenceServer) sent(t *testing.T, i int) sentMeta {
	t.Helper()
	var m sentMeta
	if err := json.Unmarshal([]byte(s.bodies[i]), &m); err != nil {
		t.Fatalf("body %q: %v", s.bodies[i], err)
	}
	return m
}

func TestPingHeartbeatWithSequence_PersistsAndReplays(t *testing.T) {
	srv := &sequenceServer{replies: []string{
		`{"sequence":"s1","sequence_status":"ENROLLED"}`,
		`{"sequence":"s2","sequence_status":"REGRESSED"}`,
		`{"sequence":"s3","sequence_status":"OK"}`,
	}}
	c, closeFn := newTestClient(t, srv.handler)
	defer closeFn()
	state := &MemoryStateBackend{}
	identity, err := NewInstallationIdentity(state)
	if err != nil {
		t.Fatal(err)
	}

	_, seq, err := c.PingHeartbeatWithSequence(context.Background(), "m1", identity)
	if err != nil || seq == nil || seq.Value != "s1" || !seq.OK() {
		t.Fatalf("first = %+v, %v", seq, err)
	}
	// A process restart reads the stored value.
	reloaded, err := NewInstallationIdentity(state)
	if err != nil {
		t.Fatal(err)
	}
	_, seq, err = c.PingHeartbeatWithSequence(context.Background(), "m1", reloaded)
	if err != nil || seq.Status != SequenceRegressed || seq.OK() {
		t.Fatalf("second = %+v, %v", seq, err)
	}
	// Another machine never receives m1's value.
	if _, _, err = c.PingHeartbeatWithSequence(context.Background(), "m2", reloaded); err != nil {
		t.Fatal(err)
	}

	first, second, other := srv.sent(t, 0), srv.sent(t, 1), srv.sent(t, 2)
	if first.Meta.Sequence != nil || !strings.Contains(srv.bodies[0], `"sequence":null`) {
		t.Fatalf("first body = %s", srv.bodies[0])
	}
	if second.Meta.Sequence == nil || *second.Meta.Sequence != "s1" || other.Meta.Sequence != nil {
		t.Fatalf("bodies = %v", srv.bodies)
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`).MatchString(first.Meta.Boot) || first.Meta.Boot != second.Meta.Boot {
		t.Fatalf("boot = %q / %q", first.Meta.Boot, second.Meta.Boot)
	}
	if blob, _, _ := state.Load(); strings.Contains(string(blob), first.Meta.Boot) {
		t.Fatalf("boot nonce was persisted: %s", blob)
	}
}

func TestPingHeartbeatWithSequence_NilIdentitySendsNoBody(t *testing.T) {
	srv := &sequenceServer{}
	c, closeFn := newTestClient(t, srv.handler)
	defer closeFn()
	machine, seq, err := c.PingHeartbeatWithSequence(context.Background(), "m1", nil)
	if err != nil || machine == nil || seq != nil {
		t.Fatalf("= %v, %v, %v", machine, seq, err)
	}
	if _, err := c.PingHeartbeat(context.Background(), "m1"); err != nil {
		t.Fatal(err)
	}
	if srv.bodies[0] != "" || srv.bodies[1] != "" {
		t.Fatalf("bodies = %q", srv.bodies)
	}
}

func TestPingHeartbeatWithSequence_ReplyWithoutSequenceKeepsStored(t *testing.T) {
	srv := &sequenceServer{replies: []string{`{"sequence":"s1","sequence_status":"ENROLLED"}`, ""}}
	c, closeFn := newTestClient(t, srv.handler)
	defer closeFn()
	identity, err := NewInstallationIdentity(&MemoryStateBackend{})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, _, perr := c.PingHeartbeatWithSequence(context.Background(), "m1", identity); perr != nil {
			t.Fatal(perr)
		}
	}
	stored, err := identity.sequenceFor("m1")
	if err != nil || stored == nil || *stored != "s1" {
		t.Fatalf("stored = %v, %v", stored, err)
	}
}

type failingStore struct {
	MemoryStateBackend
	fail bool
}

func (f *failingStore) Store(b []byte) error {
	if f.fail {
		return errors.New("disk full")
	}
	return f.MemoryStateBackend.Store(b)
}

func TestPingHeartbeatWithSequence_StoreFailureIsReported(t *testing.T) {
	srv := &sequenceServer{replies: []string{`{"sequence":"s1","sequence_status":"ENROLLED"}`}}
	c, closeFn := newTestClient(t, srv.handler)
	defer closeFn()
	state := &failingStore{}
	identity, err := NewInstallationIdentity(state)
	if err != nil {
		t.Fatal(err)
	}
	state.fail = true
	machine, seq, err := c.PingHeartbeatWithSequence(context.Background(), "m1", identity)
	if !errors.Is(err, ErrHeartbeatSequenceNotSaved) || machine == nil || seq == nil {
		t.Fatalf("= %v, %v, %v", machine, seq, err)
	}
}

func TestHeartbeatScheduler_WithSequenceSurfacesStatus(t *testing.T) {
	srv := &sequenceServer{replies: []string{`{"sequence":"s1","sequence_status":"DUPLICATE"}`}}
	c, closeFn := newTestClient(t, srv.handler)
	defer closeFn()
	identity, err := NewInstallationIdentity(&MemoryStateBackend{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var got HeartbeatSequence
	s := NewHeartbeatScheduler(c, "m1", time.Second,
		WithHeartbeatSequence(identity),
		WithHeartbeatOnSequence(func(seq HeartbeatSequence) { got = seq }),
		WithHeartbeatOnTick(func(_ *Machine, err error) {
			if err != nil {
				t.Errorf("tick error = %v", err)
			}
			cancel()
		}))
	if err := s.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() = %v", err)
	}
	if got.Status != SequenceDuplicate || got.Value != "s1" {
		t.Fatalf("sequence = %+v", got)
	}
}

func TestMachineAttributes_DecodesCloneFields(t *testing.T) {
	var a MachineAttributes
	if err := json.Unmarshal([]byte(`{"clone_status":"CONFIRMED","clone_detected_at":"2026-01-01T00:00:00Z","sequence_duplicate_count":3,"fingerprint_strength":"INSTALLATION"}`), &a); err != nil {
		t.Fatal(err)
	}
	if a.CloneStatus != CloneConfirmed || a.SequenceDuplicateCount == nil || *a.SequenceDuplicateCount != 3 || a.CloneDetectedAt == nil || a.FingerprintStrength != FingerprintStrengthInstallation {
		t.Fatalf("%+v", a)
	}
}

var _ FingerprintInput = (*InstallationIdentity)(nil)

func TestPingHeartbeatWithSequence_WaitingHonoursContext(t *testing.T) {
	identity, err := NewInstallationIdentity(&MemoryStateBackend{})
	if err != nil {
		t.Fatalf("NewInstallationIdentity() error = %v", err)
	}
	identity.turn <- struct{}{} // another heartbeat is in flight
	c, err := New("acct-123", WithLicenseKey("lic-abc"))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, _, err = c.PingHeartbeatWithSequence(ctx, "mach-1", identity)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
}

func TestInstallationIdentity_RefusesAnotherInstallationsRecord(t *testing.T) {
	state := &MemoryStateBackend{}
	identity, err := NewInstallationIdentity(state)
	if err != nil {
		t.Fatalf("NewInstallationIdentity() error = %v", err)
	}
	other := &MemoryStateBackend{}
	if _, otherErr := NewInstallationIdentity(other); otherErr != nil {
		t.Fatalf("NewInstallationIdentity() error = %v", otherErr)
	}
	foreign, _, err := other.Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if err := state.Store(foreign); err != nil {
		t.Fatalf("Store() error = %v", err)
	}

	_, readErr := identity.sequenceFor("mach-1")
	saveErr := identity.saveSequence("mach-1", "seq-1")

	if !errors.Is(readErr, ErrInstallationState) || !errors.Is(saveErr, ErrInstallationState) {
		t.Fatalf("errors = %v, %v, want ErrInstallationState", readErr, saveErr)
	}
	if after, _, _ := state.Load(); !bytes.Equal(after, foreign) {
		t.Fatal("the other installation's record was overwritten")
	}
}

var errBackend = errors.New("backend unavailable")

// faultyState fails the operation whose flag is set.
type faultyState struct {
	MemoryStateBackend
	failLoad, failStore, failLock, forget bool
}

func (f *faultyState) Load() ([]byte, bool, error) {
	if f.failLoad {
		return nil, false, errBackend
	}
	if f.forget {
		return nil, false, nil
	}
	return f.MemoryStateBackend.Load()
}

func (f *faultyState) Store(b []byte) error {
	if f.failStore {
		return errBackend
	}
	return f.MemoryStateBackend.Store(b)
}

func (f *faultyState) LockState() (func(), error) {
	if f.failLock {
		return nil, errBackend
	}
	return func() {}, nil
}

func TestNewInstallationIdentity_BackendFailures(t *testing.T) {
	for name, state := range map[string]*faultyState{
		"lock":  {failLock: true},
		"load":  {failLoad: true},
		"store": {failStore: true},
	} {
		t.Run(name, func(t *testing.T) {
			identity, err := NewInstallationIdentity(state)

			if identity != nil || !errors.Is(err, errBackend) {
				t.Fatalf("identity = %v, error = %v, want the backend's error", identity, err)
			}
		})
	}
	if _, err := NewInstallationIdentity(nil); err == nil {
		t.Fatal("a nil backend was accepted")
	}
	if _, err := NewInstallationStateBackend(""); err == nil {
		t.Fatal("an empty state directory was accepted")
	}
	if _, err := newInstallationID(bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
		t.Fatalf("newInstallationID() error = %v, want the reader's error", err)
	}
}

func TestInstallationIdentity_SaveRestoresAVanishedRecord(t *testing.T) {
	state := &faultyState{}
	identity, err := NewInstallationIdentity(state)
	if err != nil {
		t.Fatalf("NewInstallationIdentity() error = %v", err)
	}
	state.forget = true
	if saveErr := identity.saveSequence("mach-1", "seq-1"); saveErr != nil {
		t.Fatalf("saveSequence() error = %v", saveErr)
	}
	state.forget = false

	reloaded, err := NewInstallationIdentity(state)
	if err != nil {
		t.Fatalf("NewInstallationIdentity() error = %v", err)
	}
	sequence, err := reloaded.sequenceFor("mach-1")

	if err != nil || reloaded.ID() != identity.ID() || sequence == nil || *sequence != "seq-1" {
		t.Fatalf("id = %s, sequence = %v, error = %v", reloaded.ID(), sequence, err)
	}
}

func TestPingHeartbeatWithSequence_Failures(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(server.Close)
	c, err := New("acct-123", WithBaseURL(server.URL), WithLicenseKey("lic-abc"))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	state := &faultyState{}
	identity, err := NewInstallationIdentity(state)
	if err != nil {
		t.Fatalf("NewInstallationIdentity() error = %v", err)
	}

	_, _, refused := c.PingHeartbeatWithSequence(context.Background(), "mach-1", identity)
	state.failLoad = true
	_, _, unreadable := c.PingHeartbeatWithSequence(context.Background(), "mach-1", identity)

	var apiErr *APIError
	if !errors.As(refused, &apiErr) {
		t.Fatalf("refused error = %v, want *APIError", refused)
	}
	if !errors.Is(unreadable, errBackend) || requests != 1 {
		t.Fatalf("error = %v after %d requests, want the backend's error and no second request", unreadable, requests)
	}
}
