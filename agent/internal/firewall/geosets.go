package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/georule"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// GeoSetData stores deduplicated IPv4 and IPv6 CIDR/interval elements for one geodata IP rule-set.
type GeoSetData struct {
	V4 []string
	V6 []string
}

// CollectReferencedGeoCodes returns the sorted unique list of geodata IP codes referenced by enabled rules.
func CollectReferencedGeoCodes(p wsproto.FirewallApplyPayload) []string {
	seen := make(map[string]struct{})
	for _, r := range p.Rules {
		if !r.Enabled {
			continue
		}
		if (r.SourceKind == "geoip" || r.SourceKind == "geoip_not") && strings.TrimSpace(r.SourceRef) != "" {
			seen[strings.ToLower(strings.TrimSpace(r.SourceRef))] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for code := range seen {
		out = append(out, code)
	}
	sort.Strings(out)
	return out
}

// PayloadUsesGeoIP reports whether any enabled rule in p relies on a dynamic GeoIP set.
func PayloadUsesGeoIP(p wsproto.FirewallApplyPayload) bool {
	return len(CollectReferencedGeoCodes(p)) > 0
}

// loadGeoSets resolves all GeoIP codes referenced by p using local geodata cache
// (<geodataDir>/srs/geoip/<code>.srs), downloading missing or outdated assets from p.GeoAssets.
// If remote download fails but a previously cached local .srs file exists, the cached file is preserved.
func loadGeoSets(ctx context.Context, geodataDir string, p wsproto.FirewallApplyPayload, httpClient *http.Client) (map[string]GeoSetData, error) {
	codes := CollectReferencedGeoCodes(p)
	if len(codes) == 0 {
		return nil, nil
	}
	assetByCode := make(map[string]wsproto.GeoAssetRef, len(p.GeoAssets))
	for _, a := range p.GeoAssets {
		if a.Kind == "geoip_srs" && strings.TrimSpace(a.Code) != "" {
			assetByCode[strings.ToLower(strings.TrimSpace(a.Code))] = a
		}
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 45 * time.Second}
	}

	result := make(map[string]GeoSetData, len(codes))
	for _, code := range codes {
		dest := filepath.Join(geodataDir, "srs", "geoip", sanitizeFileCode(code)+".srs")
		ref, hasRef := assetByCode[code]

		needDownload := false
		if _, err := os.Stat(dest); err != nil {
			needDownload = true
		} else if hasRef && strings.TrimSpace(ref.SHA256) != "" && !localFileMatchesSHA(dest, ref.SHA256) {
			needDownload = true
		}

		if needDownload && hasRef && strings.TrimSpace(ref.URL) != "" {
			if err := downloadSRSAsset(ctx, httpClient, ref.URL, dest, ref.SHA256); err != nil {
				// Graceful fallback: keep existing cached file if present so temporary CDN outage never drops firewall.
				if _, statErr := os.Stat(dest); statErr != nil {
					return nil, fmt.Errorf("download geoip/%s.srs: %w", code, err)
				}
			}
		}

		raw, err := os.ReadFile(dest)
		if err != nil {
			return nil, fmt.Errorf("read local geoip/%s.srs: %w", code, err)
		}
		v4, v6, err := georule.ExtractSRSIPSet(raw)
		if err != nil {
			return nil, fmt.Errorf("parse geoip/%s.srs: %w", code, err)
		}
		result[code] = GeoSetData{V4: v4, V6: v6}
	}
	return result, nil
}

func sanitizeFileCode(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.ReplaceAll(s, "/", "_")
	s = strings.ReplaceAll(s, "..", "_")
	if s == "" {
		return "default"
	}
	return s
}

func localFileMatchesSHA(path, expectedHex string) bool {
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

func downloadSRSAsset(ctx context.Context, client *http.Client, url, dest, expectedSHA string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".fw-geo-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	dataLen, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, 32*1024*1024+1))
	if err != nil {
		_ = tmp.Close()
		return err
	}
	if dataLen > 32*1024*1024 {
		_ = tmp.Close()
		return fmt.Errorf("srs file exceeds 32MiB limit")
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if want := strings.TrimSpace(expectedSHA); want != "" {
		if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, want) {
			return fmt.Errorf("sha256 mismatch: got %s want %s", got, want)
		}
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}
