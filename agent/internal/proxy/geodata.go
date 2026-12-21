package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	geodataMaxRetries    = 3
	geodataRefreshMaxAge = 7 * 24 * time.Hour
	geodataRefreshCheck  = 12 * time.Hour
	geodataMaxFileBytes  = 64 * 1024 * 1024 // 64 MiB safety cap
)

// GeoManager handles streaming Geodata (.srs / .dat) downloads with exponential backoff retry,
// strict SHA256 verification, atomic replace, and periodic 12h refresh of files older than 7 days.
type GeoManager struct {
	dir        string
	httpClient *http.Client
	logger     *slog.Logger

	mu     sync.RWMutex
	assets []wsproto.GeoAssetRef
}

// NewGeoManager constructs a GeoManager storing files in dir.
func NewGeoManager(dir string, logger *slog.Logger) *GeoManager {
	if logger == nil {
		logger = slog.Default()
	}
	return &GeoManager{
		dir: dir,
		httpClient: &http.Client{
			Timeout: 60 * time.Second,
		},
		logger: logger,
	}
}

// LocalPath returns the canonical filesystem path for a GeoAssetRef inside geodata dir.
func (g *GeoManager) LocalPath(ref wsproto.GeoAssetRef) string {
	switch ref.Kind {
	case "geosite_dat":
		return filepath.Join(g.dir, "geosite.dat")
	case "geoip_dat":
		return filepath.Join(g.dir, "geoip.dat")
	case "geosite_srs":
		return filepath.Join(g.dir, "srs", "geosite", sanitizeCode(ref.Code)+".srs")
	case "geoip_srs":
		return filepath.Join(g.dir, "srs", "geoip", sanitizeCode(ref.Code)+".srs")
	default:
		return filepath.Join(g.dir, sanitizeCode(ref.Kind)+"-"+sanitizeCode(ref.Code)+".bin")
	}
}

func sanitizeCode(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.ReplaceAll(s, "/", "_")
	s = strings.ReplaceAll(s, "..", "_")
	if s == "" {
		return "default"
	}
	return s
}

// SyncAssets ensures all referenced GeoAssets exist locally and match their expected SHA256.
func (g *GeoManager) SyncAssets(ctx context.Context, refs []wsproto.GeoAssetRef) error {
	g.mu.Lock()
	g.assets = append([]wsproto.GeoAssetRef(nil), refs...)
	g.mu.Unlock()

	for _, ref := range refs {
		if ref.URL == "" {
			continue
		}
		dest := g.LocalPath(ref)
		if ref.SHA256 != "" && fileMatchesSHA256(dest, ref.SHA256) {
			continue
		}
		if err := g.downloadWithRetry(ctx, ref.URL, dest, ref.SHA256); err != nil {
			return fmt.Errorf("sync geodata %s/%s: %w", ref.Kind, ref.Code, err)
		}
	}
	return nil
}

// StartRefreshLoop refreshes local geodata files older than 7 days every 12 hours.
func (g *GeoManager) StartRefreshLoop(ctx context.Context) {
	ticker := time.NewTicker(geodataRefreshCheck)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				g.RefreshStale(ctx)
			}
		}
	}()
}

// RefreshStale re-downloads any tracked geodata file whose mtime is older than 7 days.
func (g *GeoManager) RefreshStale(ctx context.Context) {
	g.mu.RLock()
	refs := append([]wsproto.GeoAssetRef(nil), g.assets...)
	g.mu.RUnlock()

	for _, ref := range refs {
		if ref.URL == "" {
			continue
		}
		dest := g.LocalPath(ref)
		st, err := os.Stat(dest)
		if err == nil && time.Since(st.ModTime()) < geodataRefreshMaxAge {
			continue
		}
		if err := g.downloadWithRetry(ctx, ref.URL, dest, ref.SHA256); err != nil {
			g.logger.Warn("geodata stale refresh failed", "kind", ref.Kind, "code", ref.Code, "err", err)
		}
	}
}

func (g *GeoManager) downloadWithRetry(ctx context.Context, url, dest, expectedSHA256 string) error {
	var lastErr error
	backoff := 500 * time.Millisecond
	for attempt := 0; attempt < geodataMaxRetries; attempt++ {
		if err := g.streamDownloadAndReplace(ctx, url, dest, expectedSHA256); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if attempt < geodataMaxRetries-1 {
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			backoff *= 2
		}
	}
	return lastErr
}

func (g *GeoManager) streamDownloadAndReplace(ctx context.Context, url, dest, expectedSHA256 string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := g.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d from %s", resp.StatusCode, url)
	}

	if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".geo-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, geodataMaxFileBytes+1)
	n, err := io.Copy(io.MultiWriter(tmp, hasher), limited)
	if err != nil {
		_ = tmp.Close()
		return err
	}
	if n > geodataMaxFileBytes {
		_ = tmp.Close()
		return fmt.Errorf("geodata file exceeds %d byte safety limit", geodataMaxFileBytes)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	gotHex := hex.EncodeToString(hasher.Sum(nil))
	wantHex := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if wantHex != "" && gotHex != wantHex {
		return fmt.Errorf("sha256 mismatch: got %s want %s", gotHex, wantHex)
	}

	if err := os.Rename(tmpName, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func fileMatchesSHA256(path, expectedHex string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	return strings.EqualFold(hex.EncodeToString(h.Sum(nil)), strings.TrimSpace(expectedHex))
}
