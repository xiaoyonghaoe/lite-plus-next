package nodemgt

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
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
	SchemaVersion int                    `json:"schema_version,omitempty"`
	Version       string                 `json:"version"`
	Ref           string                 `json:"ref,omitempty"`
	ContentSHA256 string                 `json:"content_sha256"`
	StrictParity  bool                   `json:"strict_parity"`
	BuiltAt       string                 `json:"built_at"`
	GeneratedAt   string                 `json:"generated_at,omitempty"`
	Assets        []wsproto.GeoAssetRef  `json:"assets"`
	Geosites      []georule.CatalogEntry `json:"geosites,omitempty"`
	GeoIPs        []georule.CatalogEntry `json:"geoips,omitempty"`
}

type rawGeoFileEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type rawGeoRuleEntry struct {
	Code  string           `json:"code"`
	Label string           `json:"label"`
	Group string           `json:"group"`
	Count int              `json:"count"`
	SRS   *rawGeoFileEntry `json:"srs"`
}

type rawGeoManifestV1 struct {
	SchemaVersion int                   `json:"schema_version"`
	Version       string                `json:"version"`
	Ref           string                `json:"ref"`
	ContentSHA256 string                `json:"content_sha256"`
	StrictParity  bool                  `json:"strict_parity"`
	BuiltAt       string                `json:"built_at"`
	GeneratedAt   string                `json:"generated_at"`
	Assets        []wsproto.GeoAssetRef `json:"assets"`
	Dat           struct {
		Geosite *rawGeoFileEntry `json:"geosite"`
		GeoIP   *rawGeoFileEntry `json:"geoip"`
	} `json:"dat"`
	MMDB struct {
		Country *rawGeoFileEntry `json:"country"`
	} `json:"mmdb"`
	Rules struct {
		Geosite []rawGeoRuleEntry `json:"geosite"`
		GeoIP   []rawGeoRuleEntry `json:"geoip"`
	} `json:"rules"`
}

// GeoCatalogResponse combines built-in catalog entries with the synced manifest status.
type GeoCatalogResponse struct {
	Geosites []georule.CatalogEntry `json:"geosites"`
	GeoIPs   []georule.CatalogEntry `json:"geoips"`
	Config   GeoDataConfig          `json:"config"`
	Manifest *GeoManifest           `json:"manifest,omitempty"`
}

// GeoRuleContentResponse returns paginated rule entries inside a single geosite/geoip rule-set.
type GeoRuleContentResponse struct {
	Kind       string         `json:"kind"`
	Code       string         `json:"code"`
	Token      string         `json:"token"`
	Source     string         `json:"source"`
	Version    string         `json:"version,omitempty"`
	Total      int            `json:"total"`
	Filtered   int            `json:"filtered"`
	Offset     int            `json:"offset"`
	Limit      int            `json:"limit"`
	TypeCounts map[string]int `json:"type_counts"`
	Items      []GeoRuleItem  `json:"items"`
}

func defaultGeoDataConfig() GeoDataConfig {
	return GeoDataConfig{
		OwnerRepo:            "xiaoyonghaoe/geo-rules",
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

func normalizeGeoOwnerRepo(raw string) string {
	s := strings.TrimSpace(raw)
	for _, pref := range []string{"https://github.com/", "http://github.com/", "github.com/"} {
		if strings.HasPrefix(strings.ToLower(s), pref) {
			s = s[len(pref):]
			break
		}
	}
	s = strings.Trim(s, "/")
	s = strings.TrimSuffix(s, ".git")
	parts := strings.Split(s, "/")
	if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
		return parts[0] + "/" + parts[1]
	}
	return s
}

// UpdateGeoDataConfig validates and saves geo-rules repository settings.
func (s *Service) UpdateGeoDataConfig(ctx context.Context, in GeoDataConfig) (GeoDataConfig, error) {
	in.OwnerRepo = normalizeGeoOwnerRepo(in.OwnerRepo)
	if in.OwnerRepo == "" || !strings.Contains(in.OwnerRepo, "/") {
		return GeoDataConfig{}, apierr.BadRequest(apierr.CodeValidationFailed, "owner_repo must be in 'owner/repo' format (e.g. xiaoyonghaoe/geo-rules)").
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
	return cfg.BuildGeoAssetURLForRef("", relPath)
}

// BuildGeoAssetURLForRef expands MirrorBaseURL, pinning {branch} to the immutable manifest ref
// (e.g. r-2026.12.24-2358) on jsDelivr / GitHub raw mirrors so cached asset SHA256s never drift
// when the mutable branch receives a newer daily build.
func (cfg GeoDataConfig) BuildGeoAssetURLForRef(ref, relPath string) string {
	fullPath := strings.TrimLeft(relPath, "/")
	if cfg.PathPrefix != "" {
		fullPath = strings.Trim(cfg.PathPrefix, "/") + "/" + fullPath
	}
	branchOrRef := cfg.Branch
	ref = strings.TrimSpace(ref)
	if ref != "" && (strings.Contains(cfg.MirrorBaseURL, "cdn.jsdelivr.net") || strings.Contains(cfg.MirrorBaseURL, "raw.githubusercontent.com")) {
		branchOrRef = ref
	}
	u := cfg.MirrorBaseURL
	u = strings.ReplaceAll(u, "{repo}", cfg.OwnerRepo)
	u = strings.ReplaceAll(u, "{branch}", branchOrRef)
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

	var rawManifest rawGeoManifestV1
	if err := json.Unmarshal(body, &rawManifest); err != nil {
		return nil, false, fmt.Errorf("decode geo manifest: %w", err)
	}
	builtAt := rawManifest.BuiltAt
	if builtAt == "" {
		builtAt = rawManifest.GeneratedAt
	}
	manifest := GeoManifest{
		SchemaVersion: rawManifest.SchemaVersion,
		Version:       rawManifest.Version,
		Ref:           rawManifest.Ref,
		ContentSHA256: rawManifest.ContentSHA256,
		StrictParity:  rawManifest.StrictParity,
		BuiltAt:       builtAt,
		GeneratedAt:   rawManifest.GeneratedAt,
		Assets:        rawManifest.Assets,
	}

	// Normalize schema_version 1 structured dat + rules.{geosite,geoip} into unified Assets & Catalog.
	if len(manifest.Assets) == 0 {
		if rawManifest.Dat.Geosite != nil && rawManifest.Dat.Geosite.Path != "" {
			manifest.Assets = append(manifest.Assets, wsproto.GeoAssetRef{
				Kind:   "geosite_dat",
				Code:   "geosite",
				URL:    cfg.BuildGeoAssetURLForRef(manifest.Ref, rawManifest.Dat.Geosite.Path),
				SHA256: rawManifest.Dat.Geosite.SHA256,
			})
		}
		if rawManifest.Dat.GeoIP != nil && rawManifest.Dat.GeoIP.Path != "" {
			manifest.Assets = append(manifest.Assets, wsproto.GeoAssetRef{
				Kind:   "geoip_dat",
				Code:   "geoip",
				URL:    cfg.BuildGeoAssetURLForRef(manifest.Ref, rawManifest.Dat.GeoIP.Path),
				SHA256: rawManifest.Dat.GeoIP.SHA256,
			})
		}
		if rawManifest.MMDB.Country != nil && rawManifest.MMDB.Country.Path != "" {
			manifest.Assets = append(manifest.Assets, wsproto.GeoAssetRef{
				Kind:   "country_mmdb",
				Code:   "country",
				URL:    cfg.BuildGeoAssetURLForRef(manifest.Ref, rawManifest.MMDB.Country.Path),
				SHA256: rawManifest.MMDB.Country.SHA256,
			})
		}
		for _, r := range rawManifest.Rules.Geosite {
			if r.Code == "" {
				continue
			}
			manifest.Geosites = append(manifest.Geosites, georule.CatalogEntry{
				Type:        "geosite",
				Code:        r.Code,
				Category:    mapGeoGroupToCategory(r.Group),
				Description: r.Label,
			})
			if r.SRS != nil && r.SRS.Path != "" {
				manifest.Assets = append(manifest.Assets, wsproto.GeoAssetRef{
					Kind:   "geosite_srs",
					Code:   r.Code,
					URL:    cfg.BuildGeoAssetURLForRef(manifest.Ref, r.SRS.Path),
					SHA256: r.SRS.SHA256,
				})
			}
		}
		for _, r := range rawManifest.Rules.GeoIP {
			if r.Code == "" {
				continue
			}
			manifest.GeoIPs = append(manifest.GeoIPs, georule.CatalogEntry{
				Type:        "geoip",
				Code:        r.Code,
				Category:    mapGeoGroupToCategory(r.Group),
				Description: r.Label,
			})
			if r.SRS != nil && r.SRS.Path != "" {
				manifest.Assets = append(manifest.Assets, wsproto.GeoAssetRef{
					Kind:   "geoip_srs",
					Code:   r.Code,
					URL:    cfg.BuildGeoAssetURLForRef(manifest.Ref, r.SRS.Path),
					SHA256: r.SRS.SHA256,
				})
			}
		}
	}

	// Resolve any remaining relative URLs in manifest assets against MirrorBaseURL.
	for i := range manifest.Assets {
		if !strings.HasPrefix(manifest.Assets[i].URL, "http://") && !strings.HasPrefix(manifest.Assets[i].URL, "https://") {
			manifest.Assets[i].URL = cfg.BuildGeoAssetURLForRef(manifest.Ref, manifest.Assets[i].URL)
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
		// Refresh local Country.mmdb if present in manifest.
		for _, a := range manifest.Assets {
			if a.Kind == "country_mmdb" && a.URL != "" {
				_ = s.syncCountryMMDB(ctx, a.URL, a.SHA256)
				break
			}
		}
		// Push updated snapshots to nodes that have active geo routes (legacy routes OR RouteGroups).
		nodeSet := make(map[string]struct{})
		if rows, rerr := s.db.QueryContext(ctx, `
			SELECT DISTINCT rn.node_uuid
			FROM route_nodes rn
			JOIN routes r ON r.id = rn.route_id
			WHERE r.enabled = 1 AND (r.domains_json LIKE '%geosite:%' OR r.ips_json LIKE '%geoip:%')
			UNION
			SELECT DISTINCT i.node_uuid
			FROM route_group_bindings b
			JOIN inbounds i ON i.id = b.inbound_id
			JOIN routes r ON r.group_id = b.group_id
			WHERE r.enabled = 1 AND i.node_uuid IS NOT NULL AND i.node_uuid != ''
			  AND (r.domains_json LIKE '%geosite:%' OR r.ips_json LIKE '%geoip:%')
		`); rerr == nil {
			for rows.Next() {
				var nid string
				if rows.Scan(&nid) == nil && nid != "" {
					nodeSet[nid] = struct{}{}
				}
			}
			_ = rows.Close()
		}
		for nid := range nodeSet {
			_ = s.PushNodeSnapshot(ctx, nid)
		}
		// Push updated firewall rulesets to nodes using dynamic GeoIP firewall sets.
		if fwRows, fwErr := s.db.QueryContext(ctx, `
			SELECT DISTINCT node_uuid FROM firewall_rules
			WHERE enabled = 1 AND source_kind IN ('geoip', 'geoip_not')
		`); fwErr == nil {
			var fwNodes []string
			for fwRows.Next() {
				var nid string
				if fwRows.Scan(&nid) == nil && nid != "" {
					fwNodes = append(fwNodes, nid)
				}
			}
			_ = fwRows.Close()
			for _, nid := range fwNodes {
				_ = s.pushFirewallApply(ctx, nid)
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

// StartGeoManifestScheduler periodically syncs geo-rules manifest.json (including the default repo)
// shortly after boot and every 30 minutes thereafter.
func (s *Service) StartGeoManifestScheduler(ctx context.Context) {
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
			if cfg, err := s.GetGeoDataConfig(ctx); err == nil && strings.TrimSpace(cfg.OwnerRepo) != "" {
				_, _, _ = s.SyncGeoManifest(ctx)
			}
		}
		ticker := time.NewTicker(30 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if cfg, err := s.GetGeoDataConfig(ctx); err == nil && strings.TrimSpace(cfg.OwnerRepo) != "" {
					_, _, _ = s.SyncGeoManifest(ctx)
				}
			}
		}
	}()
}

func mapGeoGroupToCategory(group string) string {
	g := strings.TrimSpace(group)
	switch {
	case strings.Contains(g, "直连") || strings.Contains(strings.ToLower(g), "local"):
		return "local"
	case strings.Contains(g, "国内") || strings.EqualFold(g, "cn"):
		return "cn"
	case strings.Contains(g, "拦截") || strings.Contains(g, "广告") || strings.EqualFold(g, "block"):
		return "block"
	case strings.Contains(strings.ToUpper(g), "AI"):
		return "ai"
	case strings.Contains(g, "媒体") || strings.Contains(g, "流媒体"):
		return "media"
	case strings.Contains(g, "金融") || strings.Contains(g, "加密"):
		return "crypto"
	default:
		if g == "" {
			return "proxy"
		}
		return g
	}
}

// GetGeoCatalog returns the synced manifest catalog (falling back to built-in geosite/geoip catalog) + current config/manifest.
func (s *Service) GetGeoCatalog(ctx context.Context) (GeoCatalogResponse, error) {
	cfg, err := s.GetGeoDataConfig(ctx)
	if err != nil {
		return GeoCatalogResponse{}, err
	}
	manifest, _ := s.GetGeoManifest(ctx)
	geosites := georule.BuiltinGeosites
	geoips := georule.BuiltinGeoIPs
	if manifest != nil && len(manifest.Geosites) > 0 {
		geosites = manifest.Geosites
	}
	if manifest != nil && len(manifest.GeoIPs) > 0 {
		geoips = manifest.GeoIPs
	}
	return GeoCatalogResponse{
		Geosites: geosites,
		GeoIPs:   geoips,
		Config:   cfg,
		Manifest: manifest,
	}, nil
}

// GetGeoRuleContent loads and paginates the domain/IP entries inside a geosite or geoip rule-set.
func (s *Service) GetGeoRuleContent(ctx context.Context, kind, code, query string, offset, limit int) (GeoRuleContentResponse, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind != "geosite" && kind != "geoip" {
		return GeoRuleContentResponse{}, apierr.BadRequest(apierr.CodeValidationFailed, "kind must be 'geosite' or 'geoip'").
			WithField("kind").WithAllowedValues("geosite", "geoip")
	}
	code = strings.ToLower(strings.TrimSpace(code))
	if code == "" || strings.ContainsAny(code, "/\\ \t\r\n") || strings.Contains(code, "..") {
		return GeoRuleContentResponse{}, apierr.BadRequest(apierr.CodeValidationFailed, "invalid rule code").
			WithField("code")
	}
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}

	matcher, source, err := s.LoadSRSMatcherWithSource(ctx, kind, code)
	if err != nil {
		return GeoRuleContentResponse{}, err
	}
	allItems := matcher.ExportRuleItems()
	typeCounts := make(map[string]int)
	for _, item := range allItems {
		typeCounts[item.Type]++
	}

	q := strings.ToLower(strings.TrimSpace(query))
	filtered := allItems
	if q != "" {
		filtered = make([]GeoRuleItem, 0)
		for _, item := range allItems {
			if strings.Contains(strings.ToLower(item.Value), q) || strings.Contains(strings.ToLower(item.Type), q) {
				filtered = append(filtered, item)
			}
		}
	}

	start := offset
	if start > len(filtered) {
		start = len(filtered)
	}
	end := start + limit
	if end > len(filtered) {
		end = len(filtered)
	}
	page := filtered[start:end]
	if page == nil {
		page = []GeoRuleItem{}
	}

	version := ""
	if m, _ := s.GetGeoManifest(ctx); m != nil {
		version = m.Version
	}

	return GeoRuleContentResponse{
		Kind:       kind,
		Code:       code,
		Token:      kind + ":" + code,
		Source:     source,
		Version:    version,
		Total:      len(allItems),
		Filtered:   len(filtered),
		Offset:     start,
		Limit:      limit,
		TypeCounts: typeCounts,
		Items:      page,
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
	cfg, _ := s.GetGeoDataConfig(ctx)
	for _, a := range m.Assets {
		if a.Kind == kind && strings.EqualFold(a.Code, code) {
			if m.Ref != "" && cfg.Branch != "" && strings.Contains(a.URL, "cdn.jsdelivr.net") {
				a.URL = strings.Replace(a.URL, "@"+cfg.Branch+"/", "@"+m.Ref+"/", 1)
			}
			return a, true
		}
	}
	return wsproto.GeoAssetRef{}, false
}

func (s *Service) countryMMDBFilePath() string {
	s.geoIPMu.RLock()
	dir := s.dataDir
	s.geoIPMu.RUnlock()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "geodata", "Country.mmdb")
}

func (s *Service) syncCountryMMDB(ctx context.Context, assetURL, expectedSHA string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, nil)
	if err != nil {
		return err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download Country.mmdb status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 25<<20))
	if err != nil {
		return err
	}
	if expectedSHA != "" {
		sum := sha256.Sum256(raw)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(expectedSHA)) {
			return errors.New("Country.mmdb sha256 mismatch")
		}
	}
	parsed, err := georule.ParseCountryMMDB(raw)
	if err != nil {
		return err
	}
	if dst := s.countryMMDBFilePath(); dst != "" {
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err == nil {
			_ = os.WriteFile(dst, raw, 0o644)
		}
	}
	s.geoIPMu.Lock()
	s.mmdbCache = parsed
	s.geoIPCache = make(map[string]string)
	s.geoIPMu.Unlock()
	return nil
}

// LookupCountryISO resolves an IPv4/IPv6 address to an uppercase 2-letter ISO country code.
// Tier 1: local GeoData Country.mmdb (zero-latency offline lookup; supports full global MMDB or CN-only MMDB).
// Tier 2: cached fallback via api.country.is when the local MMDB does not contain the IP (e.g. overseas VPS IP on a CN-only MMDB).
func (s *Service) LookupCountryISO(ctx context.Context, ipStr string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return ""
	}
	key := addr.String()

	s.geoIPMu.RLock()
	if cached, ok := s.geoIPCache[key]; ok {
		s.geoIPMu.RUnlock()
		return cached
	}
	mmdb := s.mmdbCache
	s.geoIPMu.RUnlock()

	if mmdb == nil {
		if p := s.countryMMDBFilePath(); p != "" {
			if loaded, err := georule.OpenCountryMMDB(p); err == nil {
				s.geoIPMu.Lock()
				s.mmdbCache = loaded
				s.geoIPMu.Unlock()
				mmdb = loaded
			}
		}
	}
	if mmdb != nil {
		if iso := mmdb.LookupISO(key); len(iso) == 2 {
			s.geoIPMu.Lock()
			s.geoIPCache[key] = iso
			s.geoIPMu.Unlock()
			return iso
		}
	}

	// Tier 2: lightweight cached online lookup (handles overseas IPs when GeoData Country.mmdb is CN-only).
	lookupCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(lookupCtx, http.MethodGet, "https://api.country.is/"+key, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "Lite-Plus-Next-GeoIP/2.0")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var res struct {
		Country string `json:"country"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&res); err != nil {
		return ""
	}
	iso := strings.ToUpper(strings.TrimSpace(res.Country))
	if len(iso) == 2 {
		s.geoIPMu.Lock()
		s.geoIPCache[key] = iso
		s.geoIPMu.Unlock()
		return iso
	}
	return ""
}
