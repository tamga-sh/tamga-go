package tamga

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The cases in this file come from testdata/hardware-vectors, the shared
// tamga-hw-v1 vector set copied byte for byte from the contract's vectors/
// folder (see PROVENANCE.md there). They were produced by an independent
// program, never by this SDK, and every test iterates the files rather than
// naming cases inline.

const vectorDir = "testdata/hardware-vectors"

// readVector reads one file below the vector folder; os.Root keeps a name
// from leaving it.
func readVector(t testing.TB, name string) []byte {
	t.Helper()
	root, err := os.OpenRoot(vectorDir)
	if err != nil {
		t.Fatalf("open %s: %v", vectorDir, err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return raw
}

func loadVectors(t testing.TB, name string, into any) {
	t.Helper()
	if err := json.Unmarshal(readVector(t, name), into); err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
}

// vecResult is {"value": ...} or {"reason": ...}.
type vecResult struct {
	Value  *string `json:"value"`
	Reason *string `json:"reason"`
}

func (v vecResult) String() string {
	if v.Value != nil {
		return "value " + *v.Value
	}
	if v.Reason != nil {
		return "reason " + *v.Reason
	}
	return "empty"
}

func checkResult(t *testing.T, gotValue string, gotFail readFailure, want vecResult) {
	t.Helper()
	switch {
	case want.Value != nil:
		if gotFail.reason != "" || gotValue != *want.Value {
			t.Errorf("got (%q, reason %q), want value %q", gotValue, gotFail.reason, *want.Value)
		}
	case want.Reason != nil:
		if gotFail.reason != Reason(*want.Reason) || gotValue != "" {
			t.Errorf("got (%q, reason %q), want reason %q", gotValue, gotFail.reason, *want.Reason)
		}
	default:
		t.Fatal("vector has neither value nor reason")
	}
}

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

type smbiosExpect struct {
	SystemUUID   vecResult `json:"system_uuid"`
	SystemSerial vecResult `json:"system_serial"`
	BoardSerial  vecResult `json:"board_serial"`
}

func checkSMBIOS(t *testing.T, got smbiosResult, want smbiosExpect) {
	t.Helper()
	for name, c := range map[string]struct {
		want vecResult
		got  smbiosField
	}{
		"system_uuid":   {got: got.systemUUID, want: want.SystemUUID},
		"system_serial": {got: got.systemSerial, want: want.SystemSerial},
		"board_serial":  {got: got.boardSerial, want: want.BoardSerial},
	} {
		t.Run(name, func(t *testing.T) { checkResult(t, c.got.value, c.got.fail, c.want) })
	}
}

func TestVectorsSMBIOS(t *testing.T) {
	var f struct {
		Cases []struct {
			Expect   smbiosExpect `json:"expect"`
			Name     string       `json:"name"`
			TableHex string       `json:"table_hex"`
			Version  [2]int       `json:"version"`
		} `json:"cases"`
	}
	loadVectors(t, "smbios.json", &f)
	if len(f.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			checkSMBIOS(t, parseSMBIOS(mustHex(t, c.TableHex), c.Version[0], c.Version[1]), c.Expect)
		})
	}
}

func TestVectorsSMBIOSRaw(t *testing.T) {
	var f struct {
		Cases []struct {
			Expect smbiosExpect `json:"expect"`
			Name   string       `json:"name"`
			RawHex string       `json:"raw_hex"`
		} `json:"cases"`
	}
	loadVectors(t, "smbios-raw.json", &f)
	if len(f.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) { checkSMBIOS(t, parseRawSMBIOS(mustHex(t, c.RawHex)), c.Expect) })
	}
}

func TestVectorsUdev(t *testing.T) {
	var f struct {
		Cases []struct {
			Expect  vecResult `json:"expect"`
			Text    *string   `json:"text"`
			TextHex *string   `json:"text_hex"`
			Name    string    `json:"name"`
		} `json:"cases"`
	}
	loadVectors(t, "linux-udev.json", &f)
	if len(f.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			var text []byte
			switch {
			case c.Text != nil:
				text = []byte(*c.Text)
			case c.TextHex != nil:
				text = mustHex(t, *c.TextHex)
			default:
				t.Fatal("no text")
			}
			value, reason := parseUdevSerial(text)
			checkResult(t, value, readFailure{reason: reason}, c.Expect)
		})
	}
}

func TestVectorsPlaceholders(t *testing.T) {
	var f struct {
		Lists struct {
			UUIDs   []string `json:"uuids"`
			Strings []string `json:"strings"`
		} `json:"lists"`
		Cases []struct {
			Name   string `json:"name"`
			Value  string `json:"value"`
			Expect string `json:"expect"`
		} `json:"cases"`
	}
	loadVectors(t, "placeholders.json", &f)
	if !slices.Equal(f.Lists.UUIDs, placeholderUUIDs) || !slices.Equal(f.Lists.Strings, placeholderStrings) {
		t.Error("the SDK's placeholder tables differ from the canonical lists in the vectors")
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			if got := isPlaceholder(c.Value); got != (c.Expect == "placeholder") {
				t.Errorf("isPlaceholder(%q) = %v, want %s", c.Value, got, c.Expect)
			}
		})
	}
}

func TestVectorsNormalise(t *testing.T) {
	var f struct {
		Cases []struct {
			Expect   vecResult `json:"expect"`
			InputHex *string   `json:"input_hex"`
			Name     string    `json:"name"`
			Kind     string    `json:"kind"`
			Input    string    `json:"input"`
			Version  []int     `json:"version"`
		} `json:"cases"`
	}
	loadVectors(t, "normalise.json", &f)
	if len(f.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			input := []byte(c.Input)
			if c.InputHex != nil {
				input = mustHex(t, *c.InputHex)
			}
			var value string
			var ok bool
			switch c.Kind {
			case "uuid-bytes":
				if len(c.Version) != 2 {
					t.Fatal("uuid-bytes needs a version")
				}
				value, ok = uuidFromSMBIOSBytes(mustHex(t, c.Input), c.Version[0], c.Version[1])
			case "mac-bytes":
				value, ok = macFromBytes(mustHex(t, c.Input))
			case "serial-bytes", "serial":
				value, ok = normaliseSerial(input)
			case "machine-id-bytes", "machine-id":
				value, ok = normaliseMachineID(input)
			case "uuid-text":
				value, ok = normaliseUUID(input)
			case "mac-text":
				value, ok = normaliseMAC(input)
			default:
				t.Fatalf("unknown kind %q", c.Kind)
			}
			f := readFailure{}
			if !ok {
				f = fail(ReasonMissing)
				value = ""
			}
			checkResult(t, value, f, c.Expect)
		})
	}
}

// mockReader answers Detect from the finished results of a vector case and
// fails the test on a read the case did not list.
type mockReader struct {
	t       *testing.T
	results map[string]vecResult
	reads   int
	windows bool
}

func (m *mockReader) lookup(key string) (string, readFailure) {
	m.reads++
	r, ok := m.results[key]
	if !ok {
		m.t.Errorf("reader %q was read but the case does not list it", key)
		return "", fail(ReasonIOError)
	}
	if r.Value != nil {
		return *r.Value, readFailure{}
	}
	return "", fail(Reason(*r.Reason))
}

func (m *mockReader) read(src Source) (string, readFailure) {
	if m.windows && src == SourceSMBIOSSerial {
		return firstUsable(
			func() (string, readFailure) { return m.lookup("smbios-system-serial") },
			func() (string, readFailure) { return m.lookup("smbios-board-serial") })
	}
	return m.lookup(string(src))
}

type detectExpect struct {
	Fingerprint string `json:"fingerprint"`
	Source      string `json:"source"`
	Strength    string `json:"strength"`
	Error       string `json:"error"`
	Reason      string `json:"reason"`
	Reasons     []struct {
		Source string `json:"source"`
		Reason string `json:"reason"`
	} `json:"reasons"`
	Reads int `json:"reads"`
}

func checkDetect(t *testing.T, fp HardwareFingerprint, err error, want detectExpect) {
	t.Helper()
	switch want.Error {
	case "":
		if err != nil {
			t.Fatalf("Detect() error = %v", err)
		}
		if fp.Value() != want.Fingerprint || string(fp.Source()) != want.Source || string(fp.Strength()) != want.Strength {
			t.Errorf("got %v value %s, want %s %s %s", fp, fp.Value(), want.Fingerprint, want.Source, want.Strength)
		}
	case "invalid-namespace":
		if !errors.Is(err, ErrInvalidNamespace) {
			t.Errorf("err = %v, want ErrInvalidNamespace", err)
		}
	case "invalid-options":
		if !errors.Is(err, ErrInvalidDetectOptions) {
			t.Errorf("err = %v, want ErrInvalidDetectOptions", err)
		}
	case "no-usable-source":
		var none *NoUsableSourceError
		if !errors.As(err, &none) {
			t.Fatalf("err = %v, want *NoUsableSourceError", err)
		}
		var got, wantList []string
		for _, f := range none.Tried {
			got = append(got, string(f.Source)+":"+string(f.Reason))
		}
		for _, r := range want.Reasons {
			wantList = append(wantList, r.Source+":"+r.Reason)
		}
		if !slices.Equal(got, wantList) {
			t.Errorf("tried %v, want %v", got, wantList)
		}
		if want.Reason != "" && string(none.Reason) != want.Reason {
			t.Errorf("Reason = %q, want %q", none.Reason, want.Reason)
		}
		if want.Reason == "" && none.Reason != "" {
			t.Errorf("Reason = %q, want none", none.Reason)
		}
	default:
		t.Fatalf("unknown expectation %q", want.Error)
	}
}

func buildDetector(ns string, platform string, sources []string, allowOS bool, rd hardwareReader) Detector {
	spec := specFor(platform)
	if platform == "" {
		spec.implemented = allSources
	}
	d := NewDetector(ns)
	d.reader, d.order, d.implemented, d.noOSID = rd, spec.order, spec.implemented, spec.noOSID
	d = d.AllowOSInstallIDs(allowOS)
	if sources != nil {
		pinned := make([]Source, len(sources))
		for i, s := range sources {
			pinned[i] = Source(s)
		}
		d = d.WithSources(pinned...)
	}
	return d
}

func TestVectorsDetector(t *testing.T) {
	var f struct {
		Cases []struct {
			Name      string               `json:"name"`
			Platform  string               `json:"platform"`
			Namespace string               `json:"namespace"`
			Sources   []string             `json:"sources"`
			Readers   map[string]vecResult `json:"readers"`
			Expect    detectExpect         `json:"expect"`
			AllowOS   bool                 `json:"allow_os_install_ids"`
		} `json:"cases"`
	}
	loadVectors(t, "detector.json", &f)
	if len(f.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			rd := &mockReader{t: t, results: c.Readers, windows: c.Platform == "windows"}
			fp, err := buildDetector(c.Namespace, c.Platform, c.Sources, c.AllowOS, rd).Detect()
			checkDetect(t, fp, err, c.Expect)
			if c.Expect.Error == "invalid-namespace" || c.Expect.Error == "invalid-options" {
				if rd.reads != 0 {
					t.Errorf("%d read(s) before the validation error, want %d", rd.reads, c.Expect.Reads)
				}
			}
		})
	}
}

func TestVectorsHardwareFingerprint(t *testing.T) {
	var f struct {
		Vectors []struct {
			Name        string `json:"name"`
			Namespace   string `json:"namespace"`
			Source      string `json:"source"`
			Strength    string `json:"strength"`
			Value       string `json:"value"`
			Canonical   string `json:"canonical"`
			Fingerprint string `json:"fingerprint"`
		} `json:"vectors"`
		Invalid []struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
			Source    string `json:"source"`
			Value     string `json:"value"`
			Expect    string `json:"expect"`
		} `json:"invalid_namespaces"`
	}
	loadVectors(t, "hardware-fingerprint.json", &f)
	if len(f.Vectors) == 0 || len(f.Invalid) == 0 {
		t.Fatal("no cases")
	}
	for _, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			rd := &mockReader{t: t, results: map[string]vecResult{v.Source: {Value: &v.Value}}}
			fp, err := buildDetector(v.Namespace, "", []string{v.Source}, v.Source == "os-machine-id", rd).Detect()
			if err != nil {
				t.Fatalf("Detect() error = %v", err)
			}
			if fp.Value() != v.Fingerprint || string(fp.Strength()) != v.Strength {
				t.Errorf("got %s/%s, want %s/%s", fp.Value(), fp.Strength(), v.Fingerprint, v.Strength)
			}
			canonical, err := fingerprintCanonicalForm([]FingerprintComponent{
				{Label: "scheme", Value: HardwareFingerprintScheme}, {Label: "ns", Value: v.Namespace},
				{Label: "source", Value: v.Source}, {Label: "value", Value: v.Value},
			})
			if err != nil {
				t.Fatal(err)
			}
			if want := strings.ReplaceAll(v.Canonical, "<US>", "\x1f"); canonical != want {
				t.Errorf("canonical string differs:\n got %q\nwant %q", canonical, want)
			}
		})
	}
	for _, v := range f.Invalid {
		t.Run(v.Name, func(t *testing.T) {
			rd := &mockReader{t: t, results: map[string]vecResult{}}
			fp, err := buildDetector(v.Namespace, "", []string{v.Source}, false, rd).Detect()
			if !errors.Is(err, ErrInvalidNamespace) || fp.Value() != "" || rd.reads != 0 {
				t.Errorf("fp %v err %v reads %d, want invalid-namespace and no read", fp, err, rd.reads)
			}
		})
	}
}

func TestVectorsMetadata(t *testing.T) {
	var f struct {
		Cases []struct {
			Name  string `json:"name"`
			Input struct {
				Kind     string `json:"kind"`
				Source   string `json:"source"`
				Strength string `json:"strength"`
				Value    string `json:"value"`
			} `json:"input"`
			CallerMetadata map[string]any `json:"caller_metadata"`
			Expect         struct {
				Metadata map[string]any `json:"metadata"`
				Error    string         `json:"error"`
			} `json:"expect"`
		} `json:"cases"`
	}
	loadVectors(t, "metadata.json", &f)
	if len(f.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			client, bodies, requests := capturingClient(t)
			opts := CreateMachineOptions{LicenseID: "lic", Metadata: c.CallerMetadata}
			var err error
			switch c.Input.Kind {
			case "detected":
				fp := HardwareFingerprint{value: strings.Repeat("d", 64), source: Source(c.Input.Source), strength: Strength(c.Input.Strength)}
				if opts, err = opts.WithFingerprint(fp); err != nil {
					break
				}
				_, err = client.CreateMachine(t.Context(), opts)
			case "custom":
				opts.Fingerprint = c.Input.Value
				_, err = client.CreateMachine(t.Context(), opts)
			default:
				t.Fatalf("unknown input kind %q", c.Input.Kind)
			}
			if c.Expect.Error == "reserved-key" {
				if !errors.Is(err, ErrReservedMetadataKey) || *requests != 0 {
					t.Errorf("err = %v, requests = %d, want ErrReservedMetadataKey and no request", err, *requests)
				}
				return
			}
			if err != nil {
				t.Fatalf("error = %v", err)
			}
			got := sentMetadata(t, (*bodies)[0])
			if !reflect.DeepEqual(got, c.Expect.Metadata) {
				t.Errorf("metadata = %v, want %v", got, c.Expect.Metadata)
			}
			if c.Input.Kind == "custom" {
				if raw, _ := json.Marshal(got); bytes.Contains(raw, []byte(c.Input.Value)) && c.Input.Value != "" {
					t.Errorf("the custom fingerprint string appears in the metadata: %s", raw)
				}
			}
		})
	}
}

func TestVectorsWindowsBuffers(t *testing.T) {
	var f struct {
		Descriptors []struct {
			Expect    vecResult `json:"expect"`
			Name      string    `json:"name"`
			BufferHex string    `json:"buffer_hex"`
		} `json:"storage_descriptors"`
		Extents []struct {
			Expect struct {
				DiskNumber *uint32 `json:"disk_number"`
				Reason     *string `json:"reason"`
			} `json:"expect"`
			Name      string `json:"name"`
			BufferHex string `json:"buffer_hex"`
		} `json:"disk_extents"`
		Adapters []struct {
			Expect   vecResult `json:"expect"`
			Name     string    `json:"name"`
			Adapters []struct {
				AdapterName string `json:"adapter_name"`
				AddressHex  string `json:"physical_address_hex"`
				IfType      uint32 `json:"if_type"`
			} `json:"adapters"`
		} `json:"adapters"`
	}
	loadVectors(t, "windows-buffers.json", &f)
	if len(f.Descriptors) == 0 || len(f.Extents) == 0 || len(f.Adapters) == 0 {
		t.Fatal("missing sections")
	}
	for _, c := range f.Descriptors {
		t.Run("descriptor/"+c.Name, func(t *testing.T) {
			value, fl := parseStorageDescriptor(mustHex(t, c.BufferHex))
			checkResult(t, value, fl, c.Expect)
		})
	}
	for _, c := range f.Extents {
		t.Run("extents/"+c.Name, func(t *testing.T) {
			n, ok := lowestDiskNumber(mustHex(t, c.BufferHex))
			switch {
			case c.Expect.DiskNumber != nil:
				if !ok || n != *c.Expect.DiskNumber {
					t.Errorf("got (%d, %v), want %d", n, ok, *c.Expect.DiskNumber)
				}
			default:
				if ok {
					t.Errorf("got disk %d, want missing", n)
				}
			}
		})
	}
	for _, c := range f.Adapters {
		t.Run("adapters/"+c.Name, func(t *testing.T) {
			list := make([]adapterInfo, len(c.Adapters))
			for i, a := range c.Adapters {
				list[i] = adapterInfo{name: a.AdapterName, ifType: a.IfType, mac: mustHex(t, a.AddressHex)}
			}
			value, fl := selectAdapterMAC(list)
			checkResult(t, value, fl, c.Expect)
		})
	}
}

// linuxTree is one manifest of linux-tree/*.json: a fake root, per-source
// expectations and Detector runs against it.
type linuxTree struct {
	Name     string               `json:"name"`
	Files    map[string]string    `json:"files"`
	FilesHex map[string]string    `json:"files_hex"`
	Symlinks map[string]string    `json:"symlinks"`
	Expect   map[string]vecResult `json:"expect"`
	Dirs     []string             `json:"dirs"`
	Detect   []struct {
		Name      string       `json:"name"`
		Namespace string       `json:"namespace"`
		Sources   []string     `json:"sources"`
		Expect    detectExpect `json:"expect"`
		AllowOS   bool         `json:"allow_os_install_ids"`
	} `json:"detect"`
}

func (tr linuxTree) materialise(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	abs := func(rel string) string { return filepath.Join(root, filepath.FromSlash(rel)) }
	mk := func(rel string) {
		if err := os.MkdirAll(filepath.Dir(abs(rel)), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range tr.Dirs {
		if err := os.MkdirAll(abs(d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	for rel, content := range tr.Files {
		mk(rel)
		if err := os.WriteFile(abs(rel), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for rel, content := range tr.FilesHex {
		mk(rel)
		if err := os.WriteFile(abs(rel), mustHex(t, content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for rel, target := range tr.Symlinks {
		mk(rel)
		if err := os.Symlink(target, abs(rel)); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestVectorsLinuxTrees(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the trees need symlinks and ':' in file names; the Linux reader is not used on Windows")
	}
	manifests, err := filepath.Glob(filepath.Join(vectorDir, "linux-tree", "*.json"))
	if err != nil || len(manifests) == 0 {
		t.Fatalf("no linux-tree manifests (%v)", err)
	}
	for _, path := range manifests {
		var tr linuxTree
		if err := json.Unmarshal(readVector(t, "linux-tree/"+filepath.Base(path)), &tr); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		t.Run(tr.Name, func(t *testing.T) {
			root := tr.materialise(t)
			reader := newSysfsReader(sysfsRootsUnder(root))
			for label, want := range tr.Expect {
				t.Run(label, func(t *testing.T) {
					value, f := reader.read(Source(label))
					checkResult(t, value, f, want)
				})
			}
			for _, d := range tr.Detect {
				t.Run("detect/"+d.Name, func(t *testing.T) {
					fp, err := buildDetector(d.Namespace, "linux", d.Sources, d.AllowOS, reader).Detect()
					checkDetect(t, fp, err, d.Expect)
				})
			}
		})
	}
}

// TestLinuxReaderNeverLeaksRawValues runs the real Linux reader over trees
// that hold recognisable serials and formats every result and error every
// way; none of the raw values may appear.
func TestLinuxReaderNeverLeaksRawValues(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the trees need symlinks and ':' in file names")
	}
	secrets := map[string][]string{
		"disk-nvme-udev-wins":           {"UDEV-SERIAL", "SYSFS-SERIAL"},
		"detect-all-sources-present":    {"DISK-SERIAL", "52:54:00:12:34:56", "6a1b2c3d4e5f60718293a4b5c6d7e8f9"},
		"disk-lvm-over-partition":       {"LVM-DISK-1"},
		"detect-placeholder-machine-id": {"00000000000000000000000000000000"},
	}
	for name, values := range secrets {
		var tr linuxTree
		if err := json.Unmarshal(readVector(t, "linux-tree/"+name+".json"), &tr); err != nil {
			t.Fatal(err)
		}
		root := tr.materialise(t)
		reader := newSysfsReader(sysfsRootsUnder(root))
		d := buildDetector("3f2b8c1e-9d4a-4e6f-a1b2-c3d4e5f60718", "linux", nil, true, reader)
		fp, derr := d.Detect()
		_, noneErr := d.WithSources(SourceSMBIOSSystemUUID, SourceSMBIOSSerial).Detect()
		for _, v := range []any{fp, &fp, derr, noneErr} {
			if v == nil {
				continue
			}
			out := formatEveryWay(v)
			for _, secret := range values {
				if strings.Contains(out, secret) {
					t.Errorf("%s: formatted output contains the raw value %q:\n%s", name, secret, out)
				}
			}
		}
	}
}
