package tamga

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func testSealer() offlineStateSealer {
	return offlineStateSealer{licenseKey: "LK", accountID: testAcct, productID: testProd, fingerprint: "fp"}
}

func TestOfflineState_SealOpenRoundTrip(t *testing.T) {
	st := offlineState{
		V:          offlineStateVersion,
		Pending:    &offlinePending{Kind: OfflineActivate, Nonce: "n", Digest: "d", Created: 5},
		Installed:  &offlineInstalled{Bundle: "b", JTI: "j", IAT: 1, EXP: 2, LicenseID: testLic, MachineID: testMach},
		HighWater:  99,
		Tombstones: []string{"x"},
		Writes:     3,
	}
	blob, err := testSealer().seal(st)
	if err != nil {
		t.Fatal(err)
	}
	got, err := testSealer().open(blob)
	if err != nil {
		t.Fatal(err)
	}
	if got.HighWater != 99 || got.Installed.JTI != "j" || got.Pending.Digest != "d" || got.Writes != 3 {
		t.Fatalf("round trip = %+v", got)
	}
	if bytes.Contains(blob, []byte("pending")) || bytes.Contains(blob, []byte("high_water")) {
		t.Fatal("sealed blob leaks plaintext structure")
	}
}

func TestOfflineState_FreshNonceEveryWrite(t *testing.T) {
	st := offlineState{V: offlineStateVersion}
	a, _ := testSealer().seal(st)
	b, _ := testSealer().seal(st)
	if bytes.Equal(a[:12], b[:12]) || bytes.Equal(a, b) {
		t.Fatal("two seals share a nonce")
	}
}

func TestOfflineState_TamperIsDetected(t *testing.T) {
	blob, _ := testSealer().seal(offlineState{V: offlineStateVersion, HighWater: 7})
	for i := range blob {
		bad := bytes.Clone(blob)
		bad[i] ^= 0x01
		if _, err := testSealer().open(bad); !errors.Is(err, ErrStateTampered) {
			t.Fatalf("flipping byte %d: err = %v, want ErrStateTampered", i, err)
		}
	}
	if _, err := testSealer().open(blob[:5]); !errors.Is(err, ErrStateTampered) {
		t.Fatalf("truncated: %v", err)
	}
	if _, err := testSealer().open(nil); !errors.Is(err, ErrStateTampered) {
		t.Fatalf("empty: %v", err)
	}
}

func TestOfflineState_BoundToKeyAccountProductFingerprint(t *testing.T) {
	blob, _ := testSealer().seal(offlineState{V: offlineStateVersion})
	for name, mutate := range map[string]func(*offlineStateSealer){
		"licence key": func(s *offlineStateSealer) { s.licenseKey = "other" },
		"account":     func(s *offlineStateSealer) { s.accountID = testLic },
		"product":     func(s *offlineStateSealer) { s.productID = testLic },
		"fingerprint": func(s *offlineStateSealer) { s.fingerprint = "other" },
	} {
		s := testSealer()
		mutate(&s)
		if _, err := s.open(blob); !errors.Is(err, ErrStateTampered) {
			t.Errorf("%s: err = %v, want ErrStateTampered", name, err)
		}
	}
}

func TestOfflineState_RejectsAuthenticButMalformedRecords(t *testing.T) {
	s := testSealer()
	for name, st := range map[string]offlineState{
		"wrong version":        {V: 2},
		"pending kind":         {V: offlineStateVersion, Pending: &offlinePending{Kind: "bogus"}},
		"a deactivate pending": {V: offlineStateVersion, Pending: &offlinePending{Kind: OfflineDeactivate}},
	} {
		blob, err := s.seal(st)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.open(blob); !errors.Is(err, ErrStateTampered) {
			t.Errorf("%s: err = %v, want ErrStateTampered", name, err)
		}
	}
	// Valid ciphertext of non-JSON and of JSON with an unknown member.
	for name, plain := range map[string]string{"not json": "nope", "unknown member": `{"v":1,"extra":1}`, "trailing": `{"v":1} {}`} {
		blob, err := s.sealBytes([]byte(plain))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.open(blob); !errors.Is(err, ErrStateTampered) {
			t.Errorf("%s: err = %v, want ErrStateTampered", name, err)
		}
	}
}

func TestOfflineState_TombstonesKeepTheLast16(t *testing.T) {
	var st offlineState
	for i := 0; i < 20; i++ {
		st = st.withTombstone(string(rune('a' + i)))
	}
	if len(st.Tombstones) != 16 || st.Tombstones[0] != "e" || st.Tombstones[15] != "t" {
		t.Fatalf("tombstones = %v", st.Tombstones)
	}
	if !st.hasTombstone("t") || st.hasTombstone("a") {
		t.Fatal("hasTombstone is wrong")
	}
}

func TestMemoryStateBackend(t *testing.T) {
	var m MemoryStateBackend
	if _, found, err := m.Load(); found || err != nil {
		t.Fatalf("empty load = %v, %v", found, err)
	}
	data := []byte("abc")
	if err := m.Store(data); err != nil {
		t.Fatal(err)
	}
	data[0] = 'X'
	got, found, err := m.Load()
	if !found || err != nil || string(got) != "abc" {
		t.Fatalf("load = %q %v %v", got, found, err)
	}
	got[0] = 'Y'
	again, _, _ := m.Load()
	if string(again) != "abc" {
		t.Fatal("Load hands out the internal slice")
	}
}

func TestFileStateBackend_StoreLoadAtomicAndPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "b")
	fb, err := NewFileStateBackend(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, found, loadErr := fb.Load(); found || loadErr != nil {
		t.Fatalf("empty load = %v, %v", found, loadErr)
	}
	if err = fb.Store([]byte("one")); err != nil {
		t.Fatal(err)
	}
	if err = fb.Store([]byte("two")); err != nil {
		t.Fatal(err)
	}
	got, found, err := fb.Load()
	if err != nil || !found || string(got) != "two" {
		t.Fatalf("load = %q %v %v", got, found, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("directory holds %d entries, want only the record: %v", len(entries), entries)
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(filepath.Join(dir, offlineStateFileName))
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %v, want 0600", info.Mode().Perm())
		}
		dinfo, _ := os.Stat(dir)
		if dinfo.Mode().Perm() != 0o700 {
			t.Fatalf("dir mode = %v, want 0700", dinfo.Mode().Perm())
		}
	}
}

func TestFileStateBackend_LeftoverTempFileIsIgnored(t *testing.T) {
	dir := t.TempDir()
	fb, _ := NewFileStateBackend(dir)
	if err := fb.Store([]byte("good")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".state-12345.tmp"), []byte("half-written"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, _, _ := fb.Load()
	if string(got) != "good" {
		t.Fatalf("load = %q", got)
	}
	if err := fb.Store([]byte("next")); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := fb.Load(); string(got) != "next" {
		t.Fatalf("load after store = %q", got)
	}
}

func TestFileStateBackend_Errors(t *testing.T) {
	if _, err := NewFileStateBackend(""); !errors.Is(err, ErrOfflineConfig) {
		t.Fatalf("empty dir: %v", err)
	}
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	below, err := NewFileStateBackend(filepath.Join(file, "sub"))
	if err != nil {
		t.Fatalf("the constructor must not touch the disk: %v", err)
	}
	if err := below.Store([]byte("x")); err == nil {
		t.Fatal("a directory below a regular file was accepted by Store")
	}
	fb, _ := NewFileStateBackend(t.TempDir())
	if err := os.MkdirAll(fb.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(fb.dir, offlineStateFileName), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := fb.Load(); err == nil {
		t.Fatal("reading a directory as the record succeeded")
	}
	if err := fb.Store([]byte("x")); err == nil {
		t.Fatal("renaming a file over a directory succeeded")
	}
	if entries, _ := os.ReadDir(fb.dir); len(entries) != 1 {
		t.Fatalf("failed store left %d entries behind", len(entries))
	}
}

func TestDefaultOfflineStateDir_PerPlatform(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	// Absolute on the host that runs the test: on Windows "/xdg" has no drive,
	// so the function under test would (rightly) not treat it as absolute.
	abs := func(p string) string {
		a, err := filepath.Abs(p)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	homeDir, xdg := abs("/home/u"), abs("/xdg")
	home := func() (string, error) { return homeDir, nil }
	sub := filepath.Join("tamga", testAcct, testProd)
	cases := []struct {
		goos string
		env  map[string]string
		want string
	}{
		{"linux", map[string]string{"XDG_DATA_HOME": xdg}, filepath.Join(xdg, sub)},
		{"linux", nil, filepath.Join(homeDir, ".local", "share", sub)},
		{"linux", map[string]string{"XDG_DATA_HOME": "relative"}, filepath.Join(homeDir, ".local", "share", sub)},
		{"darwin", nil, filepath.Join(homeDir, "Library", "Application Support", sub)},
		{"windows", map[string]string{"LOCALAPPDATA": `C:\Users\u\AppData\Local`}, filepath.Join(`C:\Users\u\AppData\Local`, sub)},
	}
	for _, c := range cases {
		got, err := defaultOfflineStateDir(c.goos, env(c.env), home, testAcct, testProd)
		if err != nil || got != c.want {
			t.Errorf("%s %v: got %q, %v; want %q", c.goos, c.env, got, err, c.want)
		}
	}
	for _, goos := range []string{"ios", "android"} {
		if _, err := defaultOfflineStateDir(goos, env(nil), home, testAcct, testProd); !errors.Is(err, ErrOfflineConfig) {
			t.Errorf("%s: err = %v, want ErrOfflineConfig (no default directory)", goos, err)
		}
	}
	if _, err := defaultOfflineStateDir("windows", env(nil), home, testAcct, testProd); !errors.Is(err, ErrOfflineConfig) {
		t.Errorf("windows without LOCALAPPDATA: %v", err)
	}
	failHome := func() (string, error) { return "", errors.New("no home") }
	if _, err := defaultOfflineStateDir("linux", env(nil), failHome, testAcct, testProd); err == nil {
		t.Error("missing home was accepted")
	}
	for _, bad := range []string{"../x", "", strings.Repeat("a", 36)} {
		if _, err := defaultOfflineStateDir("linux", env(nil), home, bad, testProd); !errors.Is(err, ErrOfflineConfig) {
			t.Errorf("account %q accepted: %v", bad, err)
		}
	}
	if got, err := DefaultOfflineStateDir(testAcct, testProd); runtime.GOOS != "ios" && runtime.GOOS != "android" && (err != nil || !strings.HasSuffix(got, sub)) {
		t.Errorf("DefaultOfflineStateDir = %q, %v", got, err)
	}
}

func TestFileStateBackend_DirectoryIsCreatedLazilyByStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "x", "y")
	fb, err := NewFileStateBackend(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("constructor created the directory: %v", err)
	}
	if _, found, err := fb.Load(); found || err != nil {
		t.Fatalf("load from a missing directory = %v, %v", found, err)
	}
	if err := fb.Store([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if got, found, _ := fb.Load(); !found || string(got) != "a" {
		t.Fatalf("load = %q %v", got, found)
	}
}

func TestFileStateBackend_DirectoryIs0700AndFile0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are not meaningful on Windows")
	}
	dir := filepath.Join(t.TempDir(), "state")
	fb, _ := NewFileStateBackend(dir)
	if err := fb.Store([]byte("x")); err != nil {
		t.Fatal(err)
	}
	di, _ := os.Stat(dir)
	fi, _ := os.Stat(filepath.Join(dir, offlineStateFileName))
	if di.Mode().Perm() != 0o700 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("modes = %v / %v, want 0700 / 0600", di.Mode().Perm(), fi.Mode().Perm())
	}
}

func TestFileStateBackend_StoreSweepsOldLeftoversButNotFreshOnesOrStrangers(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, ".state-dead.tmp")
	fresh := filepath.Join(dir, ".state-live.tmp")
	stranger := filepath.Join(dir, "notes.tmp")
	for _, f := range []string{old, fresh, stranger} {
		if err := os.WriteFile(f, []byte("junk"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	fb, _ := NewFileStateBackend(dir)
	if err := fb.Store([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a stale leftover survived: %v", err)
	}
	for _, f := range []string{fresh, stranger} {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("%s must be left alone: %v", f, err)
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".state-") && e.Name() != ".state-live.tmp" {
			t.Fatalf("Store left its own temp file behind: %s", e.Name())
		}
	}
}

func TestFileStateBackend_LoadRefusesOversizeSymlinkAndNonRegular(t *testing.T) {
	big := t.TempDir()
	if err := os.WriteFile(filepath.Join(big, offlineStateFileName), make([]byte, maxOfflineStateFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	fb, _ := NewFileStateBackend(big)
	if _, _, err := fb.Load(); !errors.Is(err, ErrStateTampered) {
		t.Fatalf("oversize: %v", err)
	}
	exact := t.TempDir()
	if err := os.WriteFile(filepath.Join(exact, offlineStateFileName), make([]byte, maxOfflineStateFileBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	fb, _ = NewFileStateBackend(exact)
	if _, found, err := fb.Load(); err != nil || !found {
		t.Fatalf("a file exactly at the cap must load: %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	link := t.TempDir()
	target := filepath.Join(t.TempDir(), "real")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(link, offlineStateFileName)); err != nil {
		t.Fatal(err)
	}
	fb, _ = NewFileStateBackend(link)
	if _, _, err := fb.Load(); !errors.Is(err, ErrStateTampered) {
		t.Fatalf("a symlinked state file was followed: %v", err)
	}
	dirAsFile := t.TempDir()
	if err := os.Mkdir(filepath.Join(dirAsFile, offlineStateFileName), 0o700); err != nil {
		t.Fatal(err)
	}
	fb, _ = NewFileStateBackend(dirAsFile)
	if _, _, err := fb.Load(); !errors.Is(err, ErrStateTampered) {
		t.Fatalf("a directory in place of the state file: %v", err)
	}
}

func TestFileStateBackend_StoreSucceedsWhenOnlyTheDirectorySyncFails(t *testing.T) {
	fb, _ := NewFileStateBackend(t.TempDir())
	fb.syncDir = func(*os.Root) error { return errors.New("fsync on a directory: not supported") }
	if err := fb.Store([]byte("x")); err != nil {
		t.Fatalf("a rename that landed was reported as a failed write: %v", err)
	}
	if got, found, _ := fb.Load(); !found || string(got) != "x" {
		t.Fatalf("load = %q, %v", got, found)
	}
}

func TestRetryRename(t *testing.T) {
	denied := &os.LinkError{Op: "rename", Err: syscall.Errno(5)}
	for _, tc := range []struct {
		err       error
		name      string
		goos      string
		failures  int
		wantCalls int
		wantErr   bool
	}{
		{denied, "windows transient then ok", "windows", 2, 3, false},
		{&os.LinkError{Op: "rename", Err: syscall.Errno(32)}, "windows sharing violation", "windows", 1, 2, false},
		{denied, "windows gives up after five", "windows", 99, 5, true},
		{denied, "linux never retries", "linux", 99, 1, true},
		{errors.New("disk full"), "windows other error is final", "windows", 99, 1, true},
	} {
		calls, sleeps := 0, 0
		err := retryRename(func() error {
			calls++
			if calls <= tc.failures {
				return tc.err
			}
			return nil
		}, tc.goos, func(d time.Duration) {
			sleeps++
			if d != 50*time.Millisecond {
				t.Errorf("%s: delay %v", tc.name, d)
			}
		})
		if calls != tc.wantCalls || (err != nil) != tc.wantErr {
			t.Errorf("%s: calls=%d err=%v, want calls=%d err=%v", tc.name, calls, err, tc.wantCalls, tc.wantErr)
		}
		if tc.wantErr && tc.goos == "windows" && tc.wantCalls == 5 && sleeps != 4 {
			t.Errorf("%s: slept %d times", tc.name, sleeps)
		}
	}
}

func TestOfflineStateSealer_NeverPrintsItsKeyMaterial(t *testing.T) {
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(verb, testSealer()); strings.Contains(got, "LK") || strings.Contains(got, "fp") {
			t.Errorf("%s prints key material: %s", verb, got)
		}
	}
}

func TestOfflineState_TamperIsDetectedInEveryRegionAndEveryTruncation(t *testing.T) {
	blob, err := testSealer().seal(offlineState{V: offlineStateVersion, HighWater: 7})
	if err != nil {
		t.Fatal(err)
	}
	const tagSize = 16
	regions := map[string][2]int{
		"nonce":      {0, offlineStateNonceSize},
		"ciphertext": {offlineStateNonceSize, len(blob) - tagSize},
		"tag":        {len(blob) - tagSize, len(blob)},
	}
	for name, r := range regions {
		if r[1] <= r[0] {
			t.Fatalf("region %s is empty in a %d byte record", name, len(blob))
		}
		for i := r[0]; i < r[1]; i++ {
			for _, mask := range []byte{0x01, 0x80, 0xff} {
				bad := bytes.Clone(blob)
				bad[i] ^= mask
				if _, err := testSealer().open(bad); !errors.Is(err, ErrStateTampered) {
					t.Fatalf("%s byte %d ^ %#x: err = %v, want ErrStateTampered", name, i, mask, err)
				}
			}
		}
	}
	for n := 0; n < len(blob); n++ {
		if _, err := testSealer().open(blob[:n]); !errors.Is(err, ErrStateTampered) {
			t.Fatalf("a record cut to %d of %d bytes: err = %v", n, len(blob), err)
		}
	}
	if _, err := testSealer().open(append(bytes.Clone(blob), 0)); !errors.Is(err, ErrStateTampered) {
		t.Fatalf("a record with a byte appended: %v", err)
	}
	if got, err := testSealer().open(blob); err != nil || got.HighWater != 7 {
		t.Fatalf("the untouched record must still open: %v", err)
	}
}

func TestSecretString_RendersRedactedEverywhere(t *testing.T) {
	type holder struct {
		Key secretString
		N   int
	}
	h := holder{Key: "super-secret", N: 7}
	var buf bytes.Buffer
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		fmt.Fprintf(&buf, verb, h)
		fmt.Fprintf(&buf, verb, h.Key)
		fmt.Fprintf(&buf, verb, &h)
	}
	raw, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	buf.Write(raw)
	text, _ := h.Key.MarshalText()
	buf.Write(text)
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "k", h.Key, "h", h)
	if strings.Contains(buf.String(), "super-secret") || strings.Contains(buf.String(), "7365637265") {
		t.Fatalf("the secret leaked: %s", buf.String())
	}
	if h.Key.reveal() != "super-secret" {
		t.Fatal("reveal must return the value")
	}
	if got := fmt.Sprintf("%+v", testSealer()); strings.Contains(got, "LK") || !strings.Contains(got, "REDACTED") {
		t.Fatalf("sealer = %s", got)
	}
}

func TestFileStateBackend_LoadRefusesASymlinkSwappedInAfterTheCheck(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	dir := t.TempDir()
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("not the state"), 0o600); err != nil {
		t.Fatal(err)
	}
	fb, _ := NewFileStateBackend(dir)
	if err := fb.Store([]byte("state")); err != nil {
		t.Fatal(err)
	}
	fb.afterLstat = func() {
		path := filepath.Join(dir, offlineStateFileName)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("other", path); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := fb.Load(); !errors.Is(err, ErrStateTampered) {
		t.Fatalf("a symlink swapped in after the Lstat was followed: %v", err)
	}
}

// A22: a concurrent Store renames a new record over the old one. That is the
// normal write path, not tampering, and must never reach the A1 recovery. It
// runs on every OS, Windows included.
func TestFileStateBackend_ALegitimateRenameOverBetweenCheckAndOpenIsNotTampering(t *testing.T) {
	dir := t.TempDir()
	fb, _ := NewFileStateBackend(dir)
	if err := fb.Store([]byte("state")); err != nil {
		t.Fatal(err)
	}
	fb.afterLstat = func() {
		if err := fb.Store([]byte("replaced")); err != nil {
			t.Fatal(err)
		}
	}
	got, found, err := fb.Load()
	if err != nil || !found || string(got) != "replaced" {
		t.Fatalf("Load = %q, %v, %v; want the new record", got, found, err)
	}
}

func TestFileStateBackend_ADirectoryAtTheStatePathIsTamperedOnLoadAndAClearErrorOnStore(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, offlineStateFileName), 0o700); err != nil {
		t.Fatal(err)
	}
	fb, _ := NewFileStateBackend(dir)
	if _, _, err := fb.Load(); !errors.Is(err, ErrStateTampered) {
		t.Fatalf("Load: %v", err)
	}
	err := fb.Store([]byte("x"))
	if err == nil || !strings.Contains(err.Error(), "not a regular file") || !strings.Contains(err.Error(), offlineStateFileName) {
		t.Fatalf("Store onto a directory: %v", err)
	}
	// Nothing was written next to it.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("Store left files behind: %v", entries)
	}
}

// A32: the directory is resolved at construction, so a later chdir cannot move
// the record.
func TestNewFileStateBackend_ResolvesARelativeDirectoryAtConstruction(t *testing.T) {
	base := t.TempDir()
	t.Chdir(base)
	fb, err := NewFileStateBackend("state")
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(fb.dir) {
		t.Fatalf("dir = %q, want an absolute path", fb.dir)
	}
	t.Chdir(t.TempDir())
	if err = fb.Store([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(base, "state", offlineStateFileName)); err != nil {
		t.Fatalf("the record is not where the directory was resolved: %v", err)
	}
}

// A43: each SDK names its own default file, so two SDKs sharing a host,
// account and product never open each other's differently-shaped record. The
// name is part of the cross-SDK contract; do not shorten or "tidy" it.
func TestFileStateBackend_DefaultFileNameIsPinnedToThisSDK(t *testing.T) {
	const want = "offline-state-go-v1.bin"
	if offlineStateFileName != want {
		t.Fatalf("default state file name = %q, want %q", offlineStateFileName, want)
	}
	dir := t.TempDir()
	fb, err := NewFileStateBackend(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = fb.Store([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(dir, want)); err != nil {
		t.Fatalf("Store did not write %s: %v", want, err)
	}
	if _, err = os.Stat(filepath.Join(dir, "offline-state.bin")); err == nil {
		t.Fatal("the old shared name must not be written")
	}
}
