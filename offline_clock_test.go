package tamga_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	tamga "github.com/tamga-sh/tamga-go"
	"github.com/tamga-sh/tamga-go/tamgatest"
)

func TestOffline_ClockRollback(t *testing.T) {
	h := newHarness(t)
	h.install()
	h.now.Store(t0 + 1000)
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}
	h.now.Store(t0 + 1000 - 300)
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatalf("exactly at the tolerance: %v", err)
	}
	h.now.Store(t0 + 1000 - 301)
	_, err := h.act.VerifyInstalled()
	wantErr(t, err, tamga.ErrClockRollback)
	_, err = h.act.TrustedNow()
	wantErr(t, err, tamga.ErrClockRollback)
	// Inside the tolerance the trusted time never goes backwards.
	h.now.Store(t0 + 1000 - 100)
	if n, nowErr := h.act.TrustedNow(); nowErr != nil || n != t0+1000 {
		t.Fatalf("TrustedNow = %d, %v; want %d", n, nowErr, t0+1000)
	}
	// A fresh process sees the same mark.
	_, err = h.other().VerifyInstalled()
	if err != nil {
		t.Fatalf("a new process inside the tolerance: %v", err)
	}
	h.now.Store(t0 + 1000 - 301)
	_, err = h.other().VerifyInstalled()
	wantErr(t, err, tamga.ErrClockRollback)
	if _, err := h.other().ImportBundle("x"); !errors.Is(err, tamga.ErrOfflineBundleInvalid) {
		t.Fatalf("import of garbage: %v", err)
	}
}

func TestOffline_ImportRecoversFromAStuckClockRollback(t *testing.T) {
	h := newHarness(t)
	h.install(longLived)
	h.now.Store(t0 + 5000)
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}
	// The system clock was once set far forward and is correct again.
	h.now.Store(t0 + 100)
	_, err := h.act.VerifyInstalled()
	wantErr(t, err, tamga.ErrClockRollback)

	req := h.request(tamga.OfflineRenew)
	renewal := h.bundle(req, func(s *tamgatest.OfflineBundleSpec) {
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+150, 0), ExpiresAt: time.Unix(t0+9000, 0)}
	})
	if _, err := h.act.ImportBundle(renewal); err != nil {
		t.Fatalf("an import must not be blocked by the stored time mark: %v", err)
	}
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatalf("after the import the device verifies again: %v", err)
	}
	if now, err := h.act.TrustedNow(); err != nil || now != t0+150 {
		t.Fatalf("trusted now = %d, %v; the mark must have been set to max(system, iat) = %d", now, err, t0+150)
	}
}

func TestOffline_ImportRefusesABundleIssuedAheadOfTheSystemClock(t *testing.T) {
	h := newHarness(t)
	req := h.request(tamga.OfflineActivate)
	_, err := h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) {
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+61, 0), ExpiresAt: time.Unix(t0+9000, 0)}
	}))
	wantErr(t, err, tamga.ErrFileNotYetValid)
}

func TestOffline_VerifyInstalledRefusesABundleIssuedAheadOfTrustedTime(t *testing.T) {
	h := newHarness(t)
	h.now.Store(t0 + 1000)
	req := h.request(tamga.OfflineActivate)
	if _, err := h.act.ImportBundle(h.bundle(req, func(s *tamgatest.OfflineBundleSpec) {
		// Only the bundle's own iat is late: the files inside predate it, so the
		// files' own validity check cannot be what rejects it.
		files := tamgatest.Claims{IssuedAt: time.Unix(t0, 0), ExpiresAt: time.Unix(t0+9000, 0)}
		s.Claims = tamgatest.Claims{IssuedAt: time.Unix(t0+1000, 0), ExpiresAt: time.Unix(t0+9000, 0)}
		s.License.Claims, s.Machine.Claims = files, files
	})); err != nil {
		t.Fatal(err)
	}
	// A record whose time mark was edited to zero while the clock reads earlier
	// than the bundle's iat: only the iat check can notice that.
	tamga.RewriteOfflineState(t, h.act, func(m map[string]any) { m["high_water"] = float64(0) })
	h.now.Store(t0 + 100)
	_, err := h.other().VerifyInstalled()
	wantErr(t, err, tamga.ErrFileNotYetValid)
}

func TestOffline_RollbackToleranceField(t *testing.T) {
	for _, tc := range []struct {
		tol    time.Duration
		behind int64
		ok     bool
	}{{60 * time.Second, 60, true}, {60 * time.Second, 61, false}, {3600 * time.Second, 3600, true}, {3600 * time.Second, 3601, false}, {0, 300, true}, {0, 301, false}} {
		h := newHarness(t, func(c *tamga.OfflineConfig) { c.RollbackTolerance = tc.tol })
		h.install(longLived)
		h.now.Store(t0 + 10_000)
		if _, err := h.act.VerifyInstalled(); err != nil {
			t.Fatal(err)
		}
		h.now.Store(t0 + 10_000 - tc.behind)
		_, err := h.act.VerifyInstalled()
		if tc.ok == errors.Is(err, tamga.ErrClockRollback) {
			t.Errorf("tolerance %s, %d s behind: err = %v", tc.tol, tc.behind, err)
		}
	}
	for _, bad := range []time.Duration{-1, time.Second, 59 * time.Second, 3601 * time.Second} {
		cfg := newHarness(t).cfg
		cfg.RollbackTolerance = bad
		if _, err := tamga.NewOfflineActivator(cfg); !errors.Is(err, tamga.ErrOfflineConfig) {
			t.Errorf("tolerance %s accepted: %v", bad, err)
		}
	}
}

func TestOffline_HighWaterIsWrittenAtMostOncePerMinute(t *testing.T) {
	h := newHarness(t)
	h.install()
	base := h.backend.stores.Load()
	for i := int64(1); i <= 59; i++ {
		h.now.Store(t0 + i)
		if _, err := h.act.VerifyInstalled(); err != nil {
			t.Fatal(err)
		}
	}
	if got := h.backend.stores.Load(); got != base {
		t.Fatalf("%d writes inside 59 s, want none", got-base)
	}
	h.now.Store(t0 + 60)
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}
	if got := h.backend.stores.Load(); got != base+1 {
		t.Fatalf("writes after 60 s = %d, want 1", got-base)
	}
	// The mark held in memory still protects between writes.
	h.now.Store(t0 + 60 + 50)
	if _, err := h.act.VerifyInstalled(); err != nil {
		t.Fatal(err)
	}
	h.now.Store(t0 + 60 + 50 - 301)
	_, err := h.act.VerifyInstalled()
	wantErr(t, err, tamga.ErrClockRollback)
}

func TestOffline_FailedHighWaterWriteFailsClosed(t *testing.T) {
	h := newHarness(t)
	h.install()
	h.now.Store(t0 + 600)
	h.backend.failSave = errors.New("read-only file system")
	if _, err := h.act.VerifyInstalled(); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("err = %v", err)
	}
}
