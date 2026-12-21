package nodemgt

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/georule"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	settingKeyGeoConfig   = "geodata_config"
	settingKeyGeoManifest = "geodata_manifest"
)

// GeoDataConfig stores the single-source geo-rules repository settings (Spec Section 2.6.B).
type GeoDataConfig struct {
	OwnerRepo            string `json:"owner_repo"`
	Branch               string `json:"branch"`
	PathPrefix           string `json:"path_prefix"`
	MirrorBaseURL        string `json:"mirror_base_url"`
	RefreshIntervalHours int    `json:"refresh_interval_hours"`
}

// GeoManifest represents the compiled geo-rules manifest.json with strict_parity validation.
type GeoManifest struct {
	Version       string                `json:"version"`
	ContentSHA256 string                `json:"content_sha256"`
	StrictParity  bool                  `json:"strict_parity"`
	BuiltAt       string                `json:"built_at"`
	Assets        []wsproto.GeoAssetRef `json:"assets"`
}

// GeoCatalogResponse combines built-in catalog entries with the synced manifest status.
type GeoCatalogResponse struct {
	Geosites []georule.CatalogEntry `json:"geosites"`
	GeoIPs   []georule.CatalogEntry `json:"geoips"`
	Config   GeoDataConfig          `json:"config"`
	Manifest *GeoManifest           `json:"manifest,omitempty"`
}

func defaultGeoDataConfig() GeoDataConfig {
	return GeoDataConfig{
		OwnerRepo:            "lite-plus/geo-rules",
		Branch:               "release",
		PathPrefix:           "",
		MirrorBaseURL:        "https://cdn.jsdelivr.net/gh/{repo}@{branch}/{path}",
		RefreshIntervalHours: 24,
	}
}

// GetGeoDataConfig loads the geo-rules configuration from system_settings.
func (s *Service) GetGeoDataConfig(ctx context.Context) (GeoDataConfig, error) {
	cfg := defaultGeoDataConfig()
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, settingKeyGeoConfig).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	_ = json.Unmarshal([]byte(raw), &cfg)
	if cfg.Branch == "" {
		cfg.Branch = "release"
	}
	return cfg, nil
}

// UpdateGeoDataConfig validates and saves geo-rules repository settings.
func (s *Service) UpdateGeoDataConfig(ctx context.Context, in GeoDataConfig) (GeoDataConfig, error) {
	in.OwnerRepo = strings.TrimSpace(in.OwnerRepo)
	if in.OwnerRepo == "" || !strings.Contains(in.OwnerRepo, "/") {
		return GeoDataConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, "owner_repo must be in 'owner/repo' format").
			WithField("owner_repo")
	}
	in.Branch = strings.TrimSpace(in.Branch)
	if in.Branch == "" {
		in.Branch = "release"
	}
	in.PathPrefix = strings.Trim(strings.TrimSpace(in.PathPrefix), "/")
	in.MirrorBaseURL = strings.TrimSpace(in.MirrorBaseURL)
	if in.MirrorBaseURL == "" {
		in.MirrorBaseURL = "https://cdn.jsdelivr.net/gh/{repo}@{branch}/{path}"
	}
	if in.RefreshIntervalHours < 0 || in.RefreshIntervalHours > 720 {
		return GeoDataConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, "refresh_interval_hours must be 0..720").
			WithField("refresh_interval_hours")
	}

	raw, _ := json.Marshal(in)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO system_settings(key, value, updated_at) VALUES(?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
	`, settingKeyGeoConfig, string(raw), db.FormatUTC(s.now()))
	if err != nil {
		return GeoDataConfig{}, err
	}
	return in, nil
}

// BuildGeoAssetURL expands {repo}, {branch}, and {path} placeholders in MirrorBaseURL.
func (cfg GeoDataConfig) BuildGeoAssetURL(relPath string) string {
	fullPath := strings.TrimLeft(relPath, "/")
	if cfg.PathPrefix != "" {
		fullPath = strings.Trim(cfg.PathPrefix, "/") + "/" + fullPath
	}
	u := cfg.MirrorBaseURL
	u = strings.ReplaceAll(u, "{repo}", cfg.OwnerRepo)
	u = strings.ReplaceAll(u, "{branch}", cfg.Branch)
	u = strings.ReplaceAll(u, "{path}", fullPath)
	return u
}

// GetGeoManifest loads the latest synced manifest.json from system_settings.
func (s *Service) GetGeoManifest(ctx context.Context) (*GeoManifest, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, settingKeyGeoManifest).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m GeoManifest
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// SyncGeoManifest fetches manifest.json from the configured geo-rules source.
// When content_sha256 changes, it clears the local .srs cache and pushes refreshed snapshots to nodes using geo routes.
func (s *Service) SyncGeoManifest(ctx context.Context) (*GeoManifest, bool, error) {
	cfg, err := s.GetGeoDataConfig(ctx)
	if err != nil {
		return nil, false, err
	}
	manifestURL := cfg.BuildGeoAssetURL("manifest.json")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("fetch geo manifest %s: %w", manifestURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("fetch geo manifest returned status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, false, err
	}

	var manifest GeoManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		return nil, false, fmt.Errorf("decode geo manifest: %w", err)
	}
	// Resolve relative URLs in manifest assets against MirrorBaseURL.
	for i := range manifest.Assets {
		if !strings.HasPrefix(manifest.Assets[i].URL, "http://") && !strings.HasPrefix(manifest.Assets[i].URL, "https://") {
			manifest.Assets[i].URL = cfg.BuildGeoAssetURL(manifest.Assets[i].URL)
		}
	}

	prev, _ := s.GetGeoManifest(ctx)
	changed := prev == nil || prev.ContentSHA256 != manifest.ContentSHA256 || prev.Version != manifest.Version

	raw, _ := json.Marshal(manifest)
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO system_settings(key, value, updated_at) VALUES(?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
	`, settingKeyGeoManifest, string(raw), db.FormatUTC(s.now()))
	if err != nil {
		return nil, false, err
	}

	if changed {
		s.ClearSRSCache()
		// Push updated snapshots to nodes that have active geo routes.
		rows, rerr := s.db.QueryContext(ctx, `
			SELECT DISTINCT rn.node_uuid
			FROM route_nodes rn
			JOIN routes r ON r.id = rn.route_id
			WHERE r.enabled = 1 AND (r.domains_json LIKE '%geosite:%' OR r.ips_json LIKE '%geoip:%')
		`)
		if rerr == nil {
			var nodeIDs []string
			for rows.Next() {
				var nid string
				if rows.Scan(&nid) == nil {
					nodeIDs = append(nodeIDs, nid)
				}
			}
			_ = rows.Close()
			for _, nid := range nodeIDs {
				_ = s.PushNodeSnapshot(ctx, nid)
			}
		}
	}
	return &manifest, changed, nil
}

// IsGeoRepoConfigured reports whether a geo-rules repository has been explicitly saved in system_settings.
func (s *Service) IsGeoRepoConfigured(ctx context.Context) bool {
	var raw string
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, settingKeyGeoConfig).Scan(&raw); err != nil {
		return false
	}
	var cfg GeoDataConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return false
	}
	return strings.TrimSpace(cfg.OwnerRepo) != "" && strings.Contains(cfg.OwnerRepo, "/")
}

// StartGeoManifestScheduler periodically syncs geo-rules manifest.json every 30 minutes when a repo is configured.
func (s *Service) StartGeoManifestScheduler(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(30 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if s.IsGeoRepoConfigured(ctx) {
					_, _, _ = s.SyncGeoManifest(ctx)
				}
			}
		}
	}()
}

// GetGeoCatalog returns the authoritative built-in geosite/geoip catalog + current config/manifest.
func (s *Service) GetGeoCatalog(ctx context.Context) (GeoCatalogResponse, error) {
	cfg, err := s.GetGeoDataConfig(ctx)
	if err != nil {
		return GeoCatalogResponse{}, err
	}
	manifest, _ := s.GetGeoManifest(ctx)
	return GeoCatalogResponse{
		Geosites: georule.BuiltinGeosites,
		GeoIPs:   georule.BuiltinGeoIPs,
		Config:   cfg,
		Manifest: manifest,
	}, nil
}

// ExportShadowrocketRules generates Shadowrocket RULE-SET / DOMAIN-SET config snippets from geo-rules.
func (s *Service) ExportShadowrocketRules(ctx context.Context, kind string) (string, error) {
	cfg, err := s.GetGeoDataConfig(ctx)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.WriteString("# Lite-Plus Next · Shadowrocket Rule Export (geo-rules single source)\n")
	if strings.EqualFold(kind, "domainset") {
		for _, g := range georule.BuiltinGeosites {
			action := "PROXY"
			switch g.Category {
			case "cn", "local":
				action = "DIRECT"
			case "block":
				action = "REJECT"
			}
			sb.WriteString(fmt.Sprintf("DOMAIN-SET,%s,%s\n",
				cfg.BuildGeoAssetURL("shadowrocket/domainset/"+g.Code+".txt"), action))
		}
		return sb.String(), nil
	}
	for _, g := range georule.BuiltinGeosites {
		action := "PROXY"
		switch g.Category {
		case "cn", "local":
			action = "DIRECT"
		case "block":
			action = "REJECT"
		}
		sb.WriteString(fmt.Sprintf("RULE-SET,%s,%s\n",
			cfg.BuildGeoAssetURL("shadowrocket/geosite/"+g.Code+".list"), action))
	}
	for _, g := range georule.BuiltinGeoIPs {
		action := "DIRECT"
		if g.Code == "telegram" {
			action = "PROXY"
		}
		sb.WriteString(fmt.Sprintf("RULE-SET,%s,%s\n",
			cfg.BuildGeoAssetURL("shadowrocket/geoip/"+g.Code+".list"), action))
	}
	return sb.String(), nil
}

func (s *Service) findManifestAsset(ctx context.Context, kind, code string) (wsproto.GeoAssetRef, bool) {
	m, err := s.GetGeoManifest(ctx)
	if err != nil || m == nil {
		return wsproto.GeoAssetRef{}, false
	}
	for _, a := range m.Assets {
		if a.Kind == kind && strings.EqualFold(a.Code, code) {
			return a, true
		}
	}
	return wsproto.GeoAssetRef{}, false
}
