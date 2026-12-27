package tamga

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type artifactServer struct {
	checksum any // string or nil
	filesize any // int or nil
	auth     string
	encoding string
	missing  string // path suffix answered with 404
	body     []byte
	storage  int // requests that reached storage
	stall    bool
}

func (s *artifactServer) start(t *testing.T) *Client {
	t.Helper()
	release := make(chan struct{})
	var base string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.missing != "" && strings.HasSuffix(r.URL.Path, s.missing) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.URL.Path {
		case "/v1/accounts/acct-123/artifacts/art-1":
			checksum, filesize := "null", "null"
			if v, ok := s.checksum.(string); ok {
				checksum = fmt.Sprintf("%q", v)
			}
			if v, ok := s.filesize.(int); ok {
				filesize = fmt.Sprint(v)
			}
			_, _ = fmt.Fprintf(w, `{"data":{"id":"art-1","type":"artifacts","attributes":{"filename":"a.bin","checksum":%s,"filesize":%s}}}`, checksum, filesize)
		case "/v1/accounts/acct-123/artifacts/art-1/actions/download":
			_, _ = fmt.Fprintf(w, `{"data":{"id":"art-1","type":"artifacts","attributes":{"redirectUrl":%q}}}`, base+"/storage/a.bin")
		case "/storage/a.bin":
			s.storage++
			s.auth = r.Header.Get("Authorization")
			s.encoding = r.Header.Get("Accept-Encoding")
			_, _ = w.Write(s.body)
			if s.stall {
				w.(http.Flusher).Flush()
				select {
				case <-release:
				case <-r.Context().Done():
				}
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	base = server.URL
	t.Cleanup(func() { close(release); server.Close() })
	c, err := New("acct-123", WithBaseURL(server.URL), WithLicenseKey("lic-abc"))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return c
}

func assertDirEntries(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if fmt.Sprint(names) != fmt.Sprint(want) {
		t.Fatalf("directory holds %v, want %v", names, want)
	}
}

func TestDownloadArtifactFile_VerifiesEveryEncoding(t *testing.T) {
	payload := []byte("the artifact bytes")
	s256, s384, s512 := sha256.Sum256(payload), sha512.Sum384(payload), sha512.Sum512(payload)
	for name, checksum := range map[string]string{
		"sha256 hex":             hex.EncodeToString(s256[:]),
		"sha384 hex":             hex.EncodeToString(s384[:]),
		"sha512 base64":          base64.StdEncoding.EncodeToString(s512[:]),
		"sha256 unpadded base64": base64.RawStdEncoding.EncodeToString(s256[:]),
	} {
		t.Run(name, func(t *testing.T) {
			srv := &artifactServer{checksum: checksum, filesize: len(payload), body: payload}
			c := srv.start(t)
			dir := t.TempDir()
			path := filepath.Join(dir, "a.bin")
			if _, err := c.DownloadArtifactFile(context.Background(), "art-1", path, DownloadArtifactOptions{}); err != nil {
				t.Fatalf("DownloadArtifactFile() error = %v", err)
			}
			got, err := fs.ReadFile(os.DirFS(dir), "a.bin")
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("file = %q, %v", got, err)
			}
			assertDirEntries(t, dir, "a.bin")
			if srv.auth != "" {
				t.Fatalf("storage received Authorization %q", srv.auth)
			}
			if srv.encoding != "identity" {
				t.Fatalf("Accept-Encoding = %q", srv.encoding)
			}
		})
	}
}

func TestDownloadArtifactFile_MismatchRemovesPartialAndKeepsOldFile(t *testing.T) {
	payload := []byte("the artifact bytes")
	sum := sha256.Sum256(payload)
	good := hex.EncodeToString(sum[:])
	tests := []struct {
		name  string
		field string
		srv   artifactServer
	}{
		{name: "checksum", field: "checksum", srv: artifactServer{checksum: good, filesize: len(payload), body: []byte("the artifact byteZ")}},
		{name: "too short", field: "filesize", srv: artifactServer{checksum: good, filesize: len(payload) + 1, body: payload}},
		{name: "too long", field: "filesize", srv: artifactServer{checksum: good, filesize: len(payload) - 1, body: payload}},
		{name: "no size still checks the digest", field: "checksum", srv: artifactServer{checksum: good, body: []byte("other")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := tt.srv.start(t)
			dir := t.TempDir()
			path := filepath.Join(dir, "a.bin")
			if err := os.WriteFile(path, []byte("previous"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := c.DownloadArtifactFile(context.Background(), "art-1", path, DownloadArtifactOptions{})
			var integrity *ArtifactIntegrityError
			if !errors.Is(err, ErrArtifactIntegrity) || !errors.As(err, &integrity) || integrity.Field != tt.field {
				t.Fatalf("error = %v, want %s integrity error", err, tt.field)
			}
			if got, _ := fs.ReadFile(os.DirFS(dir), "a.bin"); string(got) != "previous" {
				t.Fatalf("destination = %q, want it untouched", got)
			}
			assertDirEntries(t, dir, "a.bin")
		})
	}
}

func TestDownloadArtifactTo_RefusesUnverifiableBeforeDownloading(t *testing.T) {
	for name, checksum := range map[string]any{
		"missing": nil, "empty": "", "md5 length": "d41d8cd98f00b204e9800998ecf8427e", "garbage": "not a digest!",
	} {
		t.Run(name, func(t *testing.T) {
			srv := &artifactServer{checksum: checksum, body: []byte("x")}
			c := srv.start(t)
			var out bytes.Buffer
			_, err := c.DownloadArtifactTo(context.Background(), "art-1", &out, DownloadArtifactOptions{})
			if !errors.Is(err, ErrArtifactNotVerifiable) {
				t.Fatalf("error = %v, want ErrArtifactNotVerifiable", err)
			}
			if srv.storage != 0 || out.Len() != 0 {
				t.Fatalf("storage hit %d times, wrote %d bytes", srv.storage, out.Len())
			}
		})
	}
}

func TestDownloadArtifactFile_IdleTimeoutRemovesPartial(t *testing.T) {
	previous := downloadIdleTimeout
	downloadIdleTimeout = 100 * time.Millisecond
	t.Cleanup(func() { downloadIdleTimeout = previous })
	sum := sha256.Sum256([]byte("whole"))
	srv := &artifactServer{checksum: hex.EncodeToString(sum[:]), body: []byte("wh"), stall: true}
	c := srv.start(t)
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := c.DownloadArtifactFile(ctx, "art-1", filepath.Join(dir, "a.bin"), DownloadArtifactOptions{})
	if err == nil || ctx.Err() != nil {
		t.Fatalf("error = %v, ctx = %v; want the idle timeout to fire", err, ctx.Err())
	}
	assertDirEntries(t, dir)
}

func TestDownloadArtifact_DoesNotFollowStorageRedirect(t *testing.T) {
	followed := 0
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed++ }))
	t.Cleanup(target.Close)
	var base string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/storage" {
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
			return
		}
		_, _ = fmt.Fprintf(w, `{"data":{"id":"art-1","type":"artifacts","attributes":{"redirectUrl":%q}}}`, base+"/storage")
	}))
	base = server.URL
	t.Cleanup(server.Close)
	c, err := New("acct-123", WithBaseURL(server.URL), WithLicenseKey("lic-abc"))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	body, err := c.DownloadArtifact(context.Background(), "art-1", DownloadArtifactOptions{})

	if err == nil {
		_ = body.Close()
		t.Fatal("DownloadArtifact() followed a redirect")
	}
	if followed != 0 {
		t.Fatalf("redirect target was requested %d times", followed)
	}
}

func TestDownloadArtifactTo_MaxBytes(t *testing.T) {
	payload := []byte("0123456789")
	sum := sha256.Sum256(payload)
	for _, tc := range []struct {
		filesize any
		name     string
		limit    int64
		tooLarge bool
		fetched  int
	}{
		{name: "published size over the limit", filesize: len(payload), limit: 9, tooLarge: true},
		{name: "unpublished size over the limit", limit: 9, tooLarge: true, fetched: 1},
		{name: "exactly the limit", limit: 10, fetched: 1},
		{name: "no limit", fetched: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &artifactServer{checksum: hex.EncodeToString(sum[:]), filesize: tc.filesize, body: payload}
			c := s.start(t)
			var out bytes.Buffer

			_, err := c.DownloadArtifactTo(context.Background(), "art-1", &out, DownloadArtifactOptions{MaxBytes: tc.limit})

			if got := errors.Is(err, ErrArtifactTooLarge); got != tc.tooLarge || (!tc.tooLarge && err != nil) {
				t.Fatalf("error = %v, tooLarge want %v", err, tc.tooLarge)
			}
			if tc.limit > 0 && int64(out.Len()) > tc.limit {
				t.Fatalf("wrote %d bytes past the limit %d", out.Len(), tc.limit)
			}
			if s.storage != tc.fetched {
				t.Fatalf("storage requests = %d, want %d", s.storage, tc.fetched)
			}
		})
	}
}

func TestDownloadArtifact_VerifiedFailurePaths(t *testing.T) {
	payload := []byte("the artifact bytes")
	sum := sha256.Sum256(payload)
	checksum := hex.EncodeToString(sum[:])
	for _, tc := range []struct {
		name     string
		missing  string
		maxBytes int64
	}{
		{name: "negative size limit", maxBytes: -1},
		{name: "artifact not found", missing: "/artifacts/art-1"},
		{name: "no download URL", missing: "/actions/download"},
		{name: "storage refuses", missing: "/storage/a.bin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &artifactServer{checksum: checksum, body: payload, missing: tc.missing}
			c := s.start(t)
			var out bytes.Buffer

			_, err := c.DownloadArtifactTo(context.Background(), "art-1", &out, DownloadArtifactOptions{MaxBytes: tc.maxBytes})

			if err == nil || out.Len() != 0 {
				t.Fatalf("error = %v with %d bytes written, want an error and nothing written", err, out.Len())
			}
		})
	}
}

func TestDownloadArtifactFile_UnusableDestination(t *testing.T) {
	payload := []byte("the artifact bytes")
	sum := sha256.Sum256(payload)
	s := &artifactServer{checksum: hex.EncodeToString(sum[:]), body: payload}
	c := s.start(t)
	dir := t.TempDir()
	occupied := filepath.Join(dir, "occupied")
	if err := os.MkdirAll(filepath.Join(occupied, "child"), 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	_, missingDirErr := c.DownloadArtifactFile(context.Background(), "art-1", filepath.Join(dir, "absent", "a.bin"), DownloadArtifactOptions{})
	_, renameErr := c.DownloadArtifactFile(context.Background(), "art-1", occupied, DownloadArtifactOptions{})

	if !errors.Is(missingDirErr, fs.ErrNotExist) {
		t.Fatalf("missing directory error = %v", missingDirErr)
	}
	if renameErr == nil {
		t.Fatal("downloading over a non-empty directory succeeded")
	}
	assertDirEntries(t, dir, "occupied")
}

func TestArtifactIntegrityError_Message(t *testing.T) {
	err := &ArtifactIntegrityError{ArtifactID: "art-1", Field: "filesize", Want: "2", Got: "3"}

	want := ErrArtifactIntegrity.Error() + ": artifact art-1: filesize is 3, expected 2"
	if err.Error() != want {
		t.Fatalf("Error() = %q, want %q", err.Error(), want)
	}
}
