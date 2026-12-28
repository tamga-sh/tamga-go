package tamga

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ErrArtifactIntegrity matches (errors.Is) a download whose bytes do not agree
// with the artifact's checksum or size. errors.As gives the
// *ArtifactIntegrityError with the details.
var ErrArtifactIntegrity = errors.New("tamga: downloaded artifact does not match its metadata")

// ErrArtifactNotVerifiable is returned, before anything is downloaded, when the
// artifact carries no checksum this SDK can check: none at all, or one that is
// not a SHA-256, SHA-384 or SHA-512 digest in hex or base64.
var ErrArtifactNotVerifiable = errors.New("tamga: artifact has no usable checksum")

// ErrArtifactTooLarge is returned when an artifact exceeds
// DownloadArtifactOptions.MaxBytes.
var ErrArtifactTooLarge = errors.New("tamga: artifact exceeds the size limit")

// ArtifactIntegrityError reports how a downloaded artifact disagreed with its
// metadata. Field is "checksum" or "filesize".
type ArtifactIntegrityError struct {
	ArtifactID string
	Field      string
	Want       string
	Got        string
}

// Error implements error.
func (e *ArtifactIntegrityError) Error() string {
	return fmt.Sprintf("%s: artifact %s: %s is %s, expected %s", ErrArtifactIntegrity, e.ArtifactID, e.Field, e.Got, e.Want)
}

// Is makes errors.Is(err, ErrArtifactIntegrity) true.
func (e *ArtifactIntegrityError) Is(target error) bool { return target == ErrArtifactIntegrity }

// downloadIdleTimeout bounds how long a verified download may receive nothing.
// A variable only so a test can shorten it.
var downloadIdleTimeout = DefaultTimeout

// DownloadArtifactTo streams an artifact into w and verifies it against the
// artifact's checksum and size before returning success.
//
// The bytes reach w before they can be verified. On any error, and on
// ErrArtifactIntegrity in particular, discard everything written to w and never
// execute or install it. DownloadArtifactFile does that for a file.
//
// With the SDK's own HTTP client the transfer has no overall deadline, only an
// idle one (DefaultTimeout without a byte); bound the whole call with ctx. A
// client supplied through WithHTTPClient keeps its own Timeout.
func (c *Client) DownloadArtifactTo(ctx context.Context, artifactID string, w io.Writer, opts DownloadArtifactOptions) (*Artifact, error) {
	if opts.MaxBytes < 0 {
		return nil, fmt.Errorf("tamga: DownloadArtifactOptions.MaxBytes must not be negative")
	}
	artifact, err := c.GetArtifact(ctx, artifactID)
	if err != nil {
		return nil, err
	}
	if size := artifact.Attributes.Filesize; opts.MaxBytes > 0 && size != nil && *size > opts.MaxBytes {
		return nil, fmt.Errorf("%w: %d bytes published, limit %d", ErrArtifactTooLarge, *size, opts.MaxBytes)
	}
	expected, err := parseArtifactChecksum(artifact.Attributes.Checksum)
	if err != nil {
		return nil, err
	}
	rawURL, err := c.ArtifactDownloadURL(ctx, artifactID, opts)
	if err != nil {
		return nil, err
	}
	if err := c.verifiedCopy(ctx, w, rawURL, artifactID, artifact.Attributes.Filesize, opts.MaxBytes, expected); err != nil {
		return nil, err
	}
	return artifact, nil
}

// DownloadArtifactFile downloads an artifact to path and verifies it. The bytes
// go to a temporary file in the same directory, which replaces path only after
// the checksum and size match; on any failure it is removed and whatever was at
// path before stays untouched. The file mode is 0600: set the mode the
// application needs after a successful return.
func (c *Client) DownloadArtifactFile(ctx context.Context, artifactID, path string, opts DownloadArtifactOptions) (result *Artifact, err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".part-*")
	if err != nil {
		return nil, fmt.Errorf("tamga: create download file: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	artifact, err := c.DownloadArtifactTo(ctx, artifactID, tmp, opts)
	if err != nil {
		return nil, err
	}
	if err = tmp.Sync(); err != nil {
		return nil, fmt.Errorf("tamga: write download file: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return nil, fmt.Errorf("tamga: write download file: %w", err)
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return nil, fmt.Errorf("tamga: move download into place: %w", err)
	}
	return artifact, nil
}

type artifactChecksum struct {
	newHash func() hash.Hash
	digest  []byte
}

// parseArtifactChecksum reads the checksum the way the server does: the
// algorithm follows from the digest length, the encoding from the characters.
func parseArtifactChecksum(checksum *string) (artifactChecksum, error) {
	if checksum == nil || *checksum == "" {
		return artifactChecksum{}, fmt.Errorf("%w: the artifact has none", ErrArtifactNotVerifiable)
	}
	digest, err := hex.DecodeString(*checksum)
	if err != nil {
		digest, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(*checksum, "="))
	}
	if err == nil {
		switch len(digest) {
		case sha256.Size:
			return artifactChecksum{newHash: sha256.New, digest: digest}, nil
		case sha512.Size384:
			return artifactChecksum{newHash: sha512.New384, digest: digest}, nil
		case sha512.Size:
			return artifactChecksum{newHash: sha512.New, digest: digest}, nil
		}
	}
	return artifactChecksum{}, fmt.Errorf("%w: unrecognized checksum format", ErrArtifactNotVerifiable)
}

func (c *Client) verifiedCopy(ctx context.Context, w io.Writer, rawURL, artifactID string, size *int64, maxBytes int64, want artifactChecksum) error {
	hc := c.httpClient
	if hc == c.builtinHTTP {
		unbounded := *hc
		unbounded.Timeout = 0
		hc = &unbounded
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	idle := time.AfterFunc(downloadIdleTimeout, func() {
		cancel(fmt.Errorf("tamga: artifact download received nothing for %s", downloadIdleTimeout))
	})
	defer idle.Stop()

	// identity: a transparently decompressed body would not be the bytes the
	// checksum was taken over.
	body, err := fetchFromStorage(ctx, hc, rawURL, http.Header{"Accept-Encoding": {"identity"}})
	if err != nil {
		return downloadFailure(ctx, err)
	}
	defer func() { _ = body.Close() }()

	var src io.Reader = &idleReader{r: body, timer: idle}
	if size != nil && *size >= 0 {
		// One byte past the announced size is enough to know it is too long.
		src = io.LimitReader(src, *size+1)
	}
	if maxBytes > 0 && size == nil {
		src = io.LimitReader(src, maxBytes)
	}
	sum := want.newHash()
	n, err := io.Copy(io.MultiWriter(w, sum), src)
	if err != nil {
		return downloadFailure(ctx, fmt.Errorf("tamga: download artifact: %w", err))
	}
	if maxBytes > 0 && size == nil && n == maxBytes {
		// The limit was reached; one more byte tells a fitting file from a longer one.
		var extra [1]byte
		if m, _ := io.ReadFull(body, extra[:]); m > 0 {
			return fmt.Errorf("%w: more than %d bytes", ErrArtifactTooLarge, maxBytes)
		}
	}
	if size != nil && n != *size {
		return &ArtifactIntegrityError{ArtifactID: artifactID, Field: "filesize", Want: strconv.FormatInt(*size, 10), Got: strconv.FormatInt(n, 10)}
	}
	if got := sum.Sum(nil); subtle.ConstantTimeCompare(got, want.digest) != 1 {
		return &ArtifactIntegrityError{ArtifactID: artifactID, Field: "checksum", Want: hex.EncodeToString(want.digest), Got: hex.EncodeToString(got)}
	}
	return nil
}

// downloadFailure prefers the idle-timeout cause over the bare "context
// canceled" it produces.
func downloadFailure(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
		return fmt.Errorf("%w: %w", cause, err)
	}
	return err
}

type idleReader struct {
	r     io.Reader
	timer *time.Timer
}

func (r *idleReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		r.timer.Reset(downloadIdleTimeout)
	}
	return n, err
}
