package tamga

import (
	"encoding/json"
	"os"
	"testing"
)

// RewriteOfflineState opens the activator's stored record, lets edit change its
// JSON form, and stores the result re-sealed under the right key: what a holder
// of the licence key and fingerprint could do by hand.
func RewriteOfflineState(t *testing.T, a *OfflineActivator, edit func(map[string]any)) {
	t.Helper()
	blob, found, err := a.state.Load()
	if err != nil || !found {
		t.Fatalf("no stored state to rewrite: %v", err)
	}
	st, err := a.sealer.open(blob)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(st)
	var m map[string]any
	if err = json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	edit(m)
	plain, _ := json.Marshal(m)
	sealed, err := a.sealer.sealBytes(plain)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.state.Store(sealed); err != nil {
		t.Fatal(err)
	}
}

// FailStateOpen makes every open of the state file fail with err, as a flaky
// mount would, while the file itself stays a regular file on disk.
func FailStateOpen(fb *FileStateBackend, err error) {
	fb.open = func(string, *os.Root, string) (*os.File, error) { return nil, err }
}

// RestoreStateOpen puts the real open back.
func RestoreStateOpen(fb *FileStateBackend) { fb.open = nil }
