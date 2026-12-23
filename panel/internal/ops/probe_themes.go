package ops

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

const (
	settingProbeActiveTheme       = "probe_active_theme"
	settingProbeThemeSettingsPref = "probe_theme_settings:"
	settingProbeThemeMarketURL    = "probe_theme_market_url"
	defaultKomariThemeMarketURL   = "https://raw.githubusercontent.com/komari-monitor/theme-market/main/v1.json"

	maxThemeZipBytes          = 50 << 20  // 50 MiB compressed upload/download cap
	maxThemeUncompressedBytes = 100 << 20 // 100 MiB total extracted size cap
	maxThemeFiles             = 2500
)

var (
	themeShortRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$`)
	githubRepoRe = regexp.MustCompile(`^/([a-zA-Z0-9_.-]+)/([a-zA-Z0-9_.-]+)/?$`)
)

// KomariThemeManifest represents the standard komari-theme.json descriptor used by
// Komari monitor themes (e.g. JettHayes/komari-aperture).
type KomariThemeManifest struct {
	Name          json.RawMessage        `json:"name"`
	Short         string                 `json:"short"`
	Description   json.RawMessage        `json:"description,omitempty"`
	Version       string                 `json:"version,omitempty"`
	Author        json.RawMessage        `json:"author,omitempty"`
	URL           string                 `json:"url,omitempty"`
	Preview       string                 `json:"preview,omitempty"`
	Configuration *KomariThemeConfigSpec `json:"configuration,omitempty"`
}

// KomariThemeConfigSpec describes managed settings declared in komari-theme.json.
type KomariThemeConfigSpec struct {
	Type string                 `json:"type"`
	Icon string                 `json:"icon,omitempty"`
	Name json.RawMessage        `json:"name,omitempty"`
	Data []KomariThemeConfigRow `json:"data,omitempty"`
}

// KomariThemeConfigRow is one field or section title inside configuration.data.
type KomariThemeConfigRow struct {
	Key     string          `json:"key,omitempty"`
	Type    string          `json:"type"`
	Name    json.RawMessage `json:"name,omitempty"`
	Help    json.RawMessage `json:"help,omitempty"`
	Options string          `json:"options,omitempty"`
	Default any             `json:"default,omitempty"`
}

// InstalledProbeTheme is the admin API view of an installed Komari theme (or built-in default).
type InstalledProbeTheme struct {
	Short         string                 `json:"short"`
	Name          string                 `json:"name"`
	NameI18n      json.RawMessage        `json:"name_i18n,omitempty"`
	Description   string                 `json:"description"`
	Version       string                 `json:"version"`
	Author        string                 `json:"author"`
	URL           string                 `json:"url,omitempty"`
	PreviewURL    string                 `json:"preview_url,omitempty"`
	Builtin       bool                   `json:"builtin"`
	Active        bool                   `json:"active"`
	Configuration *KomariThemeConfigSpec `json:"configuration,omitempty"`
	Settings      map[string]any         `json:"settings"`
}

// KomariMarketTheme represents one theme entry from Komari's official theme-market v1.json schema.
type KomariMarketTheme struct {
	Name        string `json:"name"`
	Short       string `json:"short"`
	Description string `json:"description"`
	Version     string `json:"version"`
	Author      string `json:"author"`
	URL         string `json:"url"`
	Preview     string `json:"preview"`
	Download    string `json:"download"`
	SHA256      string `json:"sha256,omitempty"`
}

// KomariThemeMarketResponse is returned by GET /api/v1/probe/themes/market.
type KomariThemeMarketResponse struct {
	Schema    int                 `json:"schema"`
	UpdatedAt string              `json:"updated_at"`
	SourceURL string              `json:"source_url"`
	Themes    []KomariMarketTheme `json:"themes"`
}

// ProbeThemesListResponse is returned by GET /api/v1/probe/themes.
type ProbeThemesListResponse struct {
	ActiveTheme string                `json:"active_theme"`
	ProbeURL    string                `json:"probe_url"`
	MarketURL   string                `json:"market_url"`
	Themes      []InstalledProbeTheme `json:"themes"`
}

func (s *Service) probeThemesRoot() string {
	base := strings.TrimSpace(s.dataDir)
	if base == "" && strings.TrimSpace(s.dbPath) != "" && s.dbPath != ":memory:" {
		base = filepath.Dir(s.dbPath)
	}
	if base == "" {
		base = filepath.Join(os.TempDir(), "lite-plus-next-themes")
	}
	return filepath.Join(base, "probe-themes")
}

func resolveI18nText(raw json.RawMessage, fallback string) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fallback
	}
	var str string
	if err := json.Unmarshal(trimmed, &str); err == nil {
		if strings.TrimSpace(str) != "" {
			return strings.TrimSpace(str)
		}
		return fallback
	}
	var m map[string]string
	if err := json.Unmarshal(trimmed, &m); err == nil {
		for _, k := range []string{"zh-CN", "zh", "en", "zh-TW"} {
			if v := strings.TrimSpace(m[k]); v != "" {
				return v
			}
		}
		for _, v := range m {
			if strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	return fallback
}

func defaultThemeSettingsFromManifest(m *KomariThemeManifest) map[string]any {
	out := make(map[string]any)
	if m == nil || m.Configuration == nil {
		return out
	}
	for _, item := range m.Configuration.Data {
		if item.Key == "" || item.Type == "title" {
			continue
		}
		if item.Default != nil {
			out[item.Key] = item.Default
		}
	}
	return out
}

func (s *Service) getSystemSetting(ctx context.Context, key string) string {
	var v string
	_ = s.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, key).Scan(&v)
	return strings.TrimSpace(v)
}

func (s *Service) putSystemSetting(ctx context.Context, key, val string) error {
	now := db.FormatUTC(s.now().UTC())
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO system_settings(key, value, updated_at)
		VALUES(?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
	`, key, val, now)
	return err
}

// GetActiveProbeTheme returns the active theme short name ("default" if none installed/selected).
func (s *Service) GetActiveProbeTheme(ctx context.Context) string {
	active := s.getSystemSetting(ctx, settingProbeActiveTheme)
	if active == "" || active == "default" {
		return "default"
	}
	if !themeShortRe.MatchString(active) {
		return "default"
	}
	if _, err := os.Stat(filepath.Join(s.probeThemesRoot(), active, "dist", "index.html")); err != nil {
		return "default"
	}
	return active
}

// GetProbeThemeSettings returns merged default + persisted settings for a theme.
func (s *Service) GetProbeThemeSettings(ctx context.Context, short string) map[string]any {
	merged := make(map[string]any)
	if short != "" && short != "default" && themeShortRe.MatchString(short) {
		if manifest, err := s.readThemeManifest(short); err == nil {
			for k, v := range defaultThemeSettingsFromManifest(manifest) {
				merged[k] = v
			}
		}
	}
	raw := s.getSystemSetting(ctx, settingProbeThemeSettingsPref+short)
	if raw != "" {
		var saved map[string]any
		if err := json.Unmarshal([]byte(raw), &saved); err == nil {
			for k, v := range saved {
				merged[k] = v
			}
		}
	}
	return merged
}

func (s *Service) readThemeManifest(short string) (*KomariThemeManifest, error) {
	if !themeShortRe.MatchString(short) {
		return nil, errors.New("invalid theme short")
	}
	data, err := os.ReadFile(filepath.Join(s.probeThemesRoot(), short, "komari-theme.json"))
	if err != nil {
		return nil, err
	}
	var m KomariThemeManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	if m.Short == "" {
		m.Short = short
	}
	return &m, nil
}

// ListProbeThemes returns the built-in default theme plus all installed Komari themes.
func (s *Service) ListProbeThemes(ctx context.Context) (*ProbeThemesListResponse, error) {
	active := s.GetActiveProbeTheme(ctx)
	themes := []InstalledProbeTheme{
		{
			Short:       "default",
			Name:        "Lite-Plus 内置探针主题",
			Description: "轻量化内置公开探针界面（兼容原 Lite-Theme 与 Cloudflare Pages 边缘零依赖渲染）",
			Version:     "2.0.0",
			Author:      "Lite-Plus Next",
			Builtin:     true,
			Active:      active == "default",
			Settings:    map[string]any{},
		},
	}

	root := s.probeThemesRoot()
	entries, err := os.ReadDir(root)
	if err == nil {
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, ent := range entries {
			if !ent.IsDir() || !themeShortRe.MatchString(ent.Name()) {
				continue
			}
			short := ent.Name()
			manifest, err := s.readThemeManifest(short)
			if err != nil {
				continue
			}
			if _, err := os.Stat(filepath.Join(root, short, "dist", "index.html")); err != nil {
				continue
			}
			previewURL := ""
			if s.resolveThemePreviewPath(short, manifest) != "" {
				previewURL = fmt.Sprintf("/themes/%s/preview", short)
			}
			themes = append(themes, InstalledProbeTheme{
				Short:         short,
				Name:          resolveI18nText(manifest.Name, short),
				NameI18n:      manifest.Name,
				Description:   resolveI18nText(manifest.Description, ""),
				Version:       strings.TrimSpace(manifest.Version),
				Author:        resolveI18nText(manifest.Author, ""),
				URL:           strings.TrimSpace(manifest.URL),
				PreviewURL:    previewURL,
				Builtin:       false,
				Active:        active == short,
				Configuration: manifest.Configuration,
				Settings:      s.GetProbeThemeSettings(ctx, short),
			})
		}
	}

	return &ProbeThemesListResponse{
		ActiveTheme: active,
		ProbeURL:    "/",
		MarketURL:   s.GetProbeThemeMarketURL(ctx),
		Themes:      themes,
	}, nil
}

func (s *Service) resolveThemePreviewPath(short string, m *KomariThemeManifest) string {
	dir := filepath.Join(s.probeThemesRoot(), short)
	candidates := make([]string, 0, 4)
	if m != nil && strings.TrimSpace(m.Preview) != "" && !strings.HasPrefix(m.Preview, "http://") && !strings.HasPrefix(m.Preview, "https://") {
		p := strings.TrimPrefix(path.Clean("/"+m.Preview), "/")
		candidates = append(candidates, filepath.Join(dir, filepath.FromSlash(p)))
		candidates = append(candidates, filepath.Join(dir, "dist", filepath.FromSlash(p)))
	}
	candidates = append(candidates,
		filepath.Join(dir, "preview.png"),
		filepath.Join(dir, "dist", "assets", "theme-preview.png"),
	)
	for _, c := range candidates {
		rel, err := filepath.Rel(dir, c)
		if err != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c
		}
	}
	return ""
}

// InstallKomariThemeFromZip validates and extracts a Komari theme zip archive into <dataDir>/probe-themes/<short>.
func (s *Service) InstallKomariThemeFromZip(ctx context.Context, zipBytes []byte) (*InstalledProbeTheme, error) {
	if len(zipBytes) == 0 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "empty theme zip archive").WithField("file")
	}
	if len(zipBytes) > maxThemeZipBytes {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "theme archive exceeds 50 MiB limit").WithField("file")
	}

	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid zip archive: %v", err)).WithField("file")
	}
	if len(zr.File) > maxThemeFiles {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("zip contains too many files (%d > %d)", len(zr.File), maxThemeFiles))
	}

	// Locate komari-theme.json (at root or inside a single wrapper directory).
	var manifestFile *zip.File
	prefix := ""
	for _, f := range zr.File {
		name := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(f.Name, "\\", "/")), "/")
		if name == "komari-theme.json" {
			manifestFile = f
			prefix = ""
			break
		}
		if strings.HasSuffix(name, "/komari-theme.json") && strings.Count(name, "/") == 1 {
			manifestFile = f
			prefix = strings.TrimSuffix(name, "komari-theme.json")
			break
		}
	}
	if manifestFile == nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "压缩包根目录未找到 komari-theme.json，请上传标准 Komari 主题包（Release zip）").WithField("file")
	}

	rc, err := manifestFile.Open()
	if err != nil {
		return nil, fmt.Errorf("open komari-theme.json: %w", err)
	}
	manifestBytes, err := io.ReadAll(io.LimitReader(rc, 2<<20))
	_ = rc.Close()
	if err != nil {
		return nil, fmt.Errorf("read komari-theme.json: %w", err)
	}

	var manifest KomariThemeManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid komari-theme.json: %v", err))
	}
	manifest.Short = strings.TrimSpace(manifest.Short)
	if !themeShortRe.MatchString(manifest.Short) || strings.EqualFold(manifest.Short, "default") {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "komari-theme.json 的 short 字段不合法（仅允许字母/数字/-/_，且不能为 default）").WithField("short")
	}

	// Determine whether zip places static assets under dist/ or directly at root.
	hasDistIndex := false
	hasRootIndex := false
	for _, f := range zr.File {
		name := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(f.Name, "\\", "/")), "/")
		if prefix != "" {
			if !strings.HasPrefix(name, prefix) {
				continue
			}
			name = strings.TrimPrefix(name, prefix)
		}
		if name == "dist/index.html" {
			hasDistIndex = true
		} else if name == "index.html" {
			hasRootIndex = true
		}
	}
	if !hasDistIndex && !hasRootIndex {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "主题包缺少已构建的 dist/index.html（请使用 Release 打包的成品主题 zip，而非源代码压缩包）")
	}

	root := s.probeThemesRoot()
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, fmt.Errorf("create themes root: %w", err)
	}
	stagingDir, err := os.MkdirTemp(root, ".stage-"+manifest.Short+"-*")
	if err != nil {
		return nil, fmt.Errorf("create staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(stagingDir) }()

	var totalExtracted int64
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || f.Mode()&os.ModeSymlink != 0 {
			continue
		}
		rawName := strings.ReplaceAll(f.Name, "\\", "/")
		if strings.Contains(rawName, "\x00") {
			continue
		}
		if strings.HasPrefix(rawName, "/") {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "archive contains absolute path entry")
		}
		for _, seg := range strings.Split(rawName, "/") {
			if seg == ".." {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "archive contains unsafe path traversal entry")
			}
		}
		cleanName := strings.TrimPrefix(path.Clean("/"+rawName), "/")
		if strings.HasPrefix(cleanName, "__MACOSX/") || strings.HasSuffix(cleanName, "/.DS_Store") || cleanName == ".DS_Store" {
			continue
		}
		if prefix != "" {
			if !strings.HasPrefix(cleanName, prefix) {
				continue
			}
			cleanName = strings.TrimPrefix(cleanName, prefix)
		}
		if cleanName == "" || strings.HasPrefix(cleanName, "..") || strings.Contains(cleanName, "/../") {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "archive contains unsafe path traversal entry")
		}

		// Normalize root-only builds into dist/ while keeping komari-theme.json and preview.png at root.
		relDest := cleanName
		if !hasDistIndex && cleanName != "komari-theme.json" && cleanName != "preview.png" && !strings.HasPrefix(cleanName, "dist/") {
			relDest = path.Join("dist", cleanName)
		}

		destPath := filepath.Join(stagingDir, filepath.FromSlash(relDest))
		relCheck, err := filepath.Rel(stagingDir, destPath)
		if err != nil || strings.HasPrefix(relCheck, "..") {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "archive path escapes target directory")
		}
		if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
			return nil, err
		}

		in, err := f.Open()
		if err != nil {
			return nil, err
		}
		out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			_ = in.Close()
			return nil, err
		}
		remaining := maxThemeUncompressedBytes - totalExtracted + 1
		n, copyErr := io.Copy(out, io.LimitReader(in, remaining))
		_ = out.Close()
		_ = in.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		totalExtracted += n
		if totalExtracted > maxThemeUncompressedBytes {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "extracted theme exceeds 100 MiB size limit")
		}
	}

	targetDir := filepath.Join(root, manifest.Short)
	backupDir := filepath.Join(root, ".old-"+manifest.Short+"-"+strconv.FormatInt(time.Now().UnixNano(), 10))
	if _, err := os.Stat(targetDir); err == nil {
		if err := os.Rename(targetDir, backupDir); err != nil {
			return nil, err
		}
		defer func() { _ = os.RemoveAll(backupDir) }()
	}
	if err := os.Rename(stagingDir, targetDir); err != nil {
		if _, bErr := os.Stat(backupDir); bErr == nil {
			_ = os.Rename(backupDir, targetDir)
		}
		return nil, err
	}

	list, err := s.ListProbeThemes(ctx)
	if err != nil {
		return nil, err
	}
	for i := range list.Themes {
		if list.Themes[i].Short == manifest.Short {
			return &list.Themes[i], nil
		}
	}
	return nil, errors.New("installed theme not found after extraction")
}

// GetProbeThemeMarketURL returns the configured Komari theme-market JSON URL (defaults to official v1.json).
func (s *Service) GetProbeThemeMarketURL(ctx context.Context) string {
	if saved := s.getSystemSetting(ctx, settingProbeThemeMarketURL); saved != "" {
		return saved
	}
	return defaultKomariThemeMarketURL
}

// SetProbeThemeMarketURL updates or resets (when empty) the Komari theme-market JSON URL.
func (s *Service) SetProbeThemeMarketURL(ctx context.Context, rawURL string) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		trimmed = defaultKomariThemeMarketURL
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, "请输入有效的主题市场 JSON 地址（https://...）").WithField("url")
	}
	if err := validatePublicDownloadHost(ctx, u.Hostname()); err != nil {
		return "", err
	}
	if err := s.putSystemSetting(ctx, settingProbeThemeMarketURL, u.String()); err != nil {
		return "", err
	}
	return u.String(), nil
}

// FetchProbeThemeMarket fetches and parses a Komari theme-market v1.json catalog.
func (s *Service) FetchProbeThemeMarket(ctx context.Context, overrideURL string) (*KomariThemeMarketResponse, error) {
	sourceURL := strings.TrimSpace(overrideURL)
	if sourceURL == "" {
		sourceURL = s.GetProbeThemeMarketURL(ctx)
	}
	u, err := url.Parse(sourceURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "无效的主题市场源地址").WithField("url")
	}
	if err := validatePublicDownloadHost(ctx, u.Hostname()); err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 6 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
				return errors.New("unsupported redirect scheme")
			}
			return validatePublicDownloadHost(req.Context(), req.URL.Hostname())
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Lite-Plus-Next-ThemeMarket/2.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, apierr.Internal(fmt.Sprintf("拉取 Komari 主题市场源失败: %v", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("主题市场源返回 HTTP %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var payload struct {
		Schema    int    `json:"schema"`
		UpdatedAt string `json:"updated_at"`
		Themes    []struct {
			Name        json.RawMessage `json:"name"`
			Short       string          `json:"short"`
			Description json.RawMessage `json:"description"`
			Version     string          `json:"version"`
			Author      json.RawMessage `json:"author"`
			URL         string          `json:"url"`
			Preview     string          `json:"preview"`
			Download    string          `json:"download"`
			SHA256      string          `json:"sha256,omitempty"`
		} `json:"themes"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("解析主题市场 JSON 失败: %v", err))
	}
	themes := make([]KomariMarketTheme, 0, len(payload.Themes))
	for _, raw := range payload.Themes {
		themes = append(themes, KomariMarketTheme{
			Name:        resolveI18nText(raw.Name, raw.Short),
			Short:       strings.TrimSpace(raw.Short),
			Description: resolveI18nText(raw.Description, ""),
			Version:     strings.TrimSpace(raw.Version),
			Author:      resolveI18nText(raw.Author, ""),
			URL:         strings.TrimSpace(raw.URL),
			Preview:     strings.TrimSpace(raw.Preview),
			Download:    strings.TrimSpace(raw.Download),
			SHA256:      strings.TrimSpace(raw.SHA256),
		})
	}
	return &KomariThemeMarketResponse{
		Schema:    payload.Schema,
		UpdatedAt: payload.UpdatedAt,
		SourceURL: u.String(),
		Themes:    themes,
	}, nil
}

// InstallKomariThemeFromURL downloads a Komari theme zip from a direct HTTPS zip URL
// or a GitHub repository URL (automatically resolving its latest release zip asset).
func (s *Service) InstallKomariThemeFromURL(ctx context.Context, rawURL string) (*InstalledProbeTheme, error) {
	return s.InstallKomariThemeFromURLWithSHA256(ctx, rawURL, "")
}

// InstallKomariThemeFromURLWithSHA256 downloads a Komari theme zip and optionally verifies its SHA-256 digest.
func (s *Service) InstallKomariThemeFromURLWithSHA256(ctx context.Context, rawURL, expectedSHA256 string) (*InstalledProbeTheme, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "请输入有效的 GitHub 仓库地址或主题 .zip 下载链接").WithField("url")
	}
	if err := validatePublicDownloadHost(ctx, u.Hostname()); err != nil {
		return nil, err
	}

	downloadURL := u.String()
	// Support GitHub repo URL like https://github.com/JettHayes/komari-aperture
	if strings.EqualFold(u.Hostname(), "github.com") {
		if m := githubRepoRe.FindStringSubmatch(strings.TrimSuffix(u.Path, ".git")); len(m) == 3 {
			resolved, err := s.resolveGitHubLatestZipAsset(ctx, m[1], m[2])
			if err != nil {
				return nil, err
			}
			downloadURL = resolved
		}
	}

	client := &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 6 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
				return errors.New("unsupported redirect scheme")
			}
			return validatePublicDownloadHost(req.Context(), req.URL.Hostname())
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Lite-Plus-Next-ThemeInstaller/2.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, apierr.Internal(fmt.Sprintf("下载主题包失败: %v", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("下载主题包返回 HTTP %d", resp.StatusCode))
	}
	zipBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxThemeZipBytes+1))
	if err != nil {
		return nil, err
	}
	if len(zipBytes) > maxThemeZipBytes {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "主题压缩包超过 50 MiB 上限")
	}
	if want := strings.ToLower(strings.TrimSpace(expectedSHA256)); want != "" {
		sum := sha256.Sum256(zipBytes)
		got := hex.EncodeToString(sum[:])
		if got != want {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("主题包 SHA-256 校验失败（期望 %s，实际 %s）", want[:min(12, len(want))], got[:12]))
		}
	}
	return s.InstallKomariThemeFromZip(ctx, zipBytes)
}

func (s *Service) resolveGitHubLatestZipAsset(ctx context.Context, owner, repo string) (string, error) {
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/releases/latest", url.PathEscape(owner), url.PathEscape(repo))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Lite-Plus-Next-ThemeInstaller/2.0")
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", apierr.Internal(fmt.Sprintf("查询 GitHub Release 失败: %v", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("GitHub 仓库 %s/%s 未找到公开发布的 Release (HTTP %d)", owner, repo, resp.StatusCode))
	}
	var release struct {
		Assets []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&release); err != nil {
		return "", err
	}
	for _, a := range release.Assets {
		if strings.HasSuffix(strings.ToLower(a.Name), ".zip") && a.BrowserDownloadURL != "" {
			return a.BrowserDownloadURL, nil
		}
	}
	return "", apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("GitHub 仓库 %s/%s 最新 Release 未包含 .zip 主题包资产，请直接上传主题 zip 文件", owner, repo))
}

func validatePublicDownloadHost(ctx context.Context, host string) error {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") {
		return apierr.BadRequest(apierr.CodeValidationFailed, "禁止从本机或内网地址下载主题包").WithField("url")
	}
	checkIP := func(ip net.IP) error {
		if ip == nil {
			return nil
		}
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return apierr.BadRequest(apierr.CodeValidationFailed, "禁止从内网/环回 IP 下载主题包").WithField("url")
		}
		return nil
	}
	if ip := net.ParseIP(h); ip != nil {
		return checkIP(ip)
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", h)
	if err != nil {
		return nil // allow DNS failure to surface as normal HTTP error
	}
	for _, ip := range ips {
		if err := checkIP(ip); err != nil {
			return err
		}
	}
	return nil
}

// SetActiveProbeTheme switches the active Komari probe theme ("default" or installed short).
func (s *Service) SetActiveProbeTheme(ctx context.Context, short string) error {
	short = strings.TrimSpace(short)
	if short == "" || short == "default" {
		return s.putSystemSetting(ctx, settingProbeActiveTheme, "default")
	}
	if !themeShortRe.MatchString(short) {
		return apierr.BadRequest(apierr.CodeValidationFailed, "invalid theme identifier").WithField("short")
	}
	if _, err := os.Stat(filepath.Join(s.probeThemesRoot(), short, "dist", "index.html")); err != nil {
		return apierr.NotFound(apierr.CodeNotFound, fmt.Sprintf("theme %q is not installed", short))
	}
	return s.putSystemSetting(ctx, settingProbeActiveTheme, short)
}

// SaveProbeThemeSettings persists managed theme_settings for a theme short name.
func (s *Service) SaveProbeThemeSettings(ctx context.Context, short string, settings map[string]any) (map[string]any, error) {
	short = strings.TrimSpace(short)
	if short == "" || short == "default" || !themeShortRe.MatchString(short) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid theme short").WithField("short")
	}
	if _, err := s.readThemeManifest(short); err != nil {
		return nil, apierr.NotFound(apierr.CodeNotFound, fmt.Sprintf("theme %q is not installed", short))
	}
	if settings == nil {
		settings = map[string]any{}
	}
	b, err := json.Marshal(settings)
	if err != nil {
		return nil, err
	}
	if err := s.putSystemSetting(ctx, settingProbeThemeSettingsPref+short, string(b)); err != nil {
		return nil, err
	}
	return s.GetProbeThemeSettings(ctx, short), nil
}

// DeleteProbeTheme uninstalls an installed Komari theme.
func (s *Service) DeleteProbeTheme(ctx context.Context, short string) error {
	short = strings.TrimSpace(short)
	if short == "" || short == "default" || !themeShortRe.MatchString(short) {
		return apierr.BadRequest(apierr.CodeValidationFailed, "cannot delete built-in default theme")
	}
	targetDir := filepath.Join(s.probeThemesRoot(), short)
	if _, err := os.Stat(targetDir); err != nil {
		return apierr.NotFound(apierr.CodeNotFound, fmt.Sprintf("theme %q not found", short))
	}
	if err := os.RemoveAll(targetDir); err != nil {
		return err
	}
	if s.getSystemSetting(ctx, settingProbeActiveTheme) == short {
		_ = s.putSystemSetting(ctx, settingProbeActiveTheme, "default")
	}
	_, _ = s.db.ExecContext(ctx, `DELETE FROM system_settings WHERE key = ?`, settingProbeThemeSettingsPref+short)
	return nil
}

// ── Admin HTTP handlers for Komari Theme Management ──────────────────────────

func (s *Service) handleListProbeThemes(w http.ResponseWriter, r *http.Request) {
	res, err := s.ListProbeThemes(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleGetProbeThemeMarket(w http.ResponseWriter, r *http.Request) {
	res, err := s.FetchProbeThemeMarket(r.Context(), r.URL.Query().Get("url"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleSetProbeThemeMarketSource(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL string `json:"url"`
	}
	if err := decodeThemeJSON(r, &req); err != nil {
		apierr.WriteError(w, err)
		return
	}
	saved, err := s.SetProbeThemeMarketURL(r.Context(), req.URL)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "probe.theme.market_source", "probe_theme", "market", "ok", map[string]any{"url": saved})
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"market_url": saved})
}

func (s *Service) handleUploadProbeTheme(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxThemeZipBytes+1<<20)
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("无法解析上传文件: %v", err)))
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "请通过 file 字段上传 Komari 主题 .zip 文件").WithField("file"))
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxThemeZipBytes+1))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	installed, err := s.InstallKomariThemeFromZip(r.Context(), data)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if r.FormValue("activate") == "1" || r.FormValue("activate") == "true" {
		if err := s.SetActiveProbeTheme(r.Context(), installed.Short); err == nil {
			installed.Active = true
			s.triggerProbeThemeCFSyncAsync()
		}
	}
	s.recordAudit(r, "probe.theme.upload", "probe_theme", installed.Short, "ok", map[string]any{"version": installed.Version})
	apierr.WriteJSON(w, http.StatusCreated, installed)
}

func decodeThemeJSON(r *http.Request, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		return apierr.BadRequest(apierr.CodeInvalidArgument, "failed to read request body")
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON payload")
	}
	return nil
}

func (s *Service) handleInstallProbeThemeURL(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL      string `json:"url"`
		SHA256   string `json:"sha256"`
		Activate bool   `json:"activate"`
	}
	if err := decodeThemeJSON(r, &req); err != nil {
		apierr.WriteError(w, err)
		return
	}
	installed, err := s.InstallKomariThemeFromURLWithSHA256(r.Context(), req.URL, req.SHA256)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if req.Activate {
		if err := s.SetActiveProbeTheme(r.Context(), installed.Short); err == nil {
			installed.Active = true
			s.triggerProbeThemeCFSyncAsync()
		}
	}
	s.recordAudit(r, "probe.theme.install_url", "probe_theme", installed.Short, "ok", map[string]any{"url": req.URL, "version": installed.Version})
	apierr.WriteJSON(w, http.StatusCreated, installed)
}

func (s *Service) handleSetActiveProbeTheme(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Short string `json:"short"`
	}
	if err := decodeThemeJSON(r, &req); err != nil {
		apierr.WriteError(w, err)
		return
	}
	if err := s.SetActiveProbeTheme(r.Context(), req.Short); err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.triggerProbeThemeCFSyncAsync()
	s.recordAudit(r, "probe.theme.activate", "probe_theme", req.Short, "ok", nil)
	res, err := s.ListProbeThemes(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleUpdateProbeThemeSettings(w http.ResponseWriter, r *http.Request) {
	short := r.PathValue("short")
	var settings map[string]any
	if err := decodeThemeJSON(r, &settings); err != nil {
		apierr.WriteError(w, err)
		return
	}
	saved, err := s.SaveProbeThemeSettings(r.Context(), short, settings)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.triggerProbeThemeCFSyncAsync()
	s.recordAudit(r, "probe.theme.settings", "probe_theme", short, "ok", nil)
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"short": short, "settings": saved})
}

func (s *Service) handleDeleteProbeTheme(w http.ResponseWriter, r *http.Request) {
	short := r.PathValue("short")
	wasActive := s.GetActiveProbeTheme(r.Context()) == short
	if err := s.DeleteProbeTheme(r.Context(), short); err != nil {
		apierr.WriteError(w, err)
		return
	}
	if wasActive {
		s.triggerProbeThemeCFSyncAsync()
	}
	s.recordAudit(r, "probe.theme.delete", "probe_theme", short, "ok", nil)
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"deleted": short})
}

// ── Read-Only Komari-Compatible Public API + JSON-RPC 2.0 (/api/rpc2) ────────

func currencySymbol(code string) string {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "CNY", "RMB":
		return "¥"
	case "USD":
		return "$"
	case "EUR":
		return "€"
	case "GBP":
		return "£"
	case "JPY":
		return "¥"
	case "HKD":
		return "HK$"
	default:
		if code == "" {
			return "¥"
		}
		return code
	}
}

func stableTaskIntID(id string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	v := int(h.Sum32() & 0x7fffffff)
	if v == 0 {
		return 1
	}
	return v
}

func (s *Service) buildKomariPublicInfo(ctx context.Context) map[string]any {
	siteTitle := s.getSystemSetting(ctx, "site_title")
	if siteTitle == "" {
		siteTitle = "Lite-Plus Next"
	}
	activeTheme := s.GetActiveProbeTheme(ctx)
	themeSettings := s.GetProbeThemeSettings(ctx, activeTheme)
	return map[string]any{
		"allow_cors":                true,
		"custom_body":               "",
		"custom_head":               "",
		"description":               "Lite-Plus Next 节点状态监控",
		"disable_password_login":    true,
		"oauth_provider":            "",
		"oauth_enable":              false,
		"ping_record_preserve_time": 72,
		"record_enabled":            true,
		"record_preserve_time":      72,
		"sitename":                  siteTitle,
		"private_site":              false,
		"theme":                     activeTheme,
		"theme_settings":            themeSettings,
	}
}

func (s *Service) buildKomariNodesMap(ctx context.Context, filterUUID string) (map[string]any, error) {
	servers, err := s.ListServers(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	result := make(map[string]any, len(servers))
	for _, srv := range servers {
		if srv.Hidden {
			continue
		}
		if filterUUID != "" && srv.UUID != filterUUID {
			continue
		}
		cpuName := ""
		cpuCores := 0
		cpuPhys := 0
		osName := ""
		arch := ""
		gpuName := ""
		var memTotal, swapTotal, diskTotal uint64
		version := ""

		s.mu.RLock()
		if nt, ok := s.telemetry[srv.UUID]; ok && nt.latest != nil {
			m := nt.latest.Metrics
			cpuName = m.CPUModel
			cpuCores = m.CPUCores
			cpuPhys = m.CPUPhysical
			osName = m.OS
			arch = m.Arch
			memTotal = m.MemTotal
			swapTotal = m.SwapTotal
			diskTotal = m.DiskTotal
			version = m.AgentVersion
			if len(m.GPUs) > 0 {
				gpuName = m.GPUs[0].Name
			}
		}
		s.mu.RUnlock()

		expiredAt := ""
		if srv.BillingExpiredAt != nil {
			expiredAt = *srv.BillingExpiredAt
		}
		trafficType := srv.TrafficLimitType
		if trafficType == "" {
			trafficType = "sum"
		}
		result[srv.UUID] = map[string]any{
			"uuid":               srv.UUID,
			"name":               srv.Name,
			"cpu_name":           cpuName,
			"virtualization":     "",
			"arch":               arch,
			"cpu_cores":          cpuCores,
			"cpu_physical_cores": cpuPhys,
			"os":                 osName,
			"kernel_version":     "",
			"gpu_name":           gpuName,
			"region":             srv.EffectiveRegion,
			"mem_total":          memTotal,
			"swap_total":         swapTotal,
			"disk_total":         diskTotal,
			"version":            version,
			"weight":             srv.Weight,
			"price":              math.Round(float64(srv.BillingPriceMicros)/10000.0) / 100.0,
			"tags":               srv.Tags,
			"billing_cycle":      srv.BillingCycleDays,
			"auto_renewal":       srv.AutoRenewal,
			"currency":           currencySymbol(srv.BillingCurrency),
			"group":              "",
			"public_remark":      srv.PublicRemark,
			"traffic_limit":      srv.TrafficLimitBytes,
			"traffic_limit_type": trafficType,
			"expired_at":         expiredAt,
			"created_at":         srv.CreatedAt,
			"updated_at":         srv.UpdatedAt,
		}
	}
	return result, nil
}

func (s *Service) buildKomariNodesLatestStatus(ctx context.Context) (map[string]any, error) {
	servers, err := s.ListServers(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	targetNames := make(map[string]string)
	if targets, err := s.ListMonitorTargets(ctx, "latency"); err == nil {
		for _, t := range targets {
			targetNames[t.ID] = t.Name
		}
	}

	out := make(map[string]any, len(servers))
	nowStr := db.FormatUTC(s.now().UTC())
	for _, srv := range servers {
		if srv.Hidden {
			continue
		}
		rec := map[string]any{
			"client":          srv.UUID,
			"time":            nowStr,
			"cpu":             0.0,
			"ram":             uint64(0),
			"ram_total":       uint64(0),
			"swap":            uint64(0),
			"swap_total":      uint64(0),
			"load":            0.0,
			"load5":           0.0,
			"load15":          0.0,
			"temp":            0.0,
			"disk":            uint64(0),
			"disk_total":      uint64(0),
			"net_in":          uint64(0),
			"net_out":         uint64(0),
			"net_total_up":    uint64(0),
			"net_total_down":  uint64(0),
			"net_total_out":   uint64(0),
			"net_total_in":    uint64(0),
			"process":         0,
			"connections":     0,
			"connections_udp": 0,
			"online":          srv.Online,
			"uptime":          uint64(0),
		}

		s.mu.RLock()
		if nt, ok := s.telemetry[srv.UUID]; ok {
			if nt.latest != nil {
				m := nt.latest.Metrics
				rec["time"] = db.FormatUTC(nt.latest.Timestamp.UTC())
				rec["cpu"] = m.CPUUsage
				rec["ram"] = m.MemUsed
				rec["ram_total"] = m.MemTotal
				rec["swap"] = m.SwapUsed
				rec["swap_total"] = m.SwapTotal
				rec["load"] = m.Load1
				rec["load5"] = m.Load5
				rec["load15"] = m.Load15
				rec["disk"] = m.DiskUsed
				rec["disk_total"] = m.DiskTotal
				rec["net_in"] = m.NetInRate
				rec["net_out"] = m.NetOutRate
				rec["net_total_up"] = m.NetOutTotal
				rec["net_total_out"] = m.NetOutTotal
				rec["net_total_down"] = m.NetInTotal
				rec["net_total_in"] = m.NetInTotal
				rec["process"] = m.Processes
				rec["connections"] = m.TCPConns
				rec["connections_udp"] = m.UDPConns
				rec["uptime"] = m.UptimeSec
				if len(m.GPUs) > 0 {
					rec["gpu"] = m.GPUs[0].UtilPercent
					rec["temp"] = m.GPUs[0].TempC
				}
			}
			if len(nt.pingSamples) > 0 {
				pingMap := make(map[string]any, len(nt.pingSamples))
				for tid, pts := range nt.pingSamples {
					if len(pts) == 0 {
						continue
					}
					last := pts[len(pts)-1]
					name := targetNames[tid]
					if name == "" {
						name = tid
					}
					val := last.rttMs
					if last.lossPct >= 100 {
						val = -1
					}
					pingMap[strconv.Itoa(stableTaskIntID(tid))] = map[string]any{
						"name":    name,
						"latency": val,
						"loss":    last.lossPct,
					}
				}
				if len(pingMap) > 0 {
					rec["ping"] = pingMap
				}
			}
		}
		s.mu.RUnlock()
		out[srv.UUID] = rec
	}
	return out, nil
}

func (s *Service) buildKomariLoadRecords(ctx context.Context, uuid string, hours int) map[string]any {
	if hours <= 0 {
		hours = 1
	}
	cutoff := s.now().UTC().Add(-time.Duration(hours) * time.Hour)
	records := make([]map[string]any, 0)

	s.mu.RLock()
	if nt, ok := s.telemetry[uuid]; ok {
		var memTotal, diskTotal, swapTotal uint64
		var latestLoad1, latestLoad5, latestLoad15 float64
		var latestConns, latestUDP, latestProc int
		if nt.latest != nil {
			m := nt.latest.Metrics
			memTotal = m.MemTotal
			diskTotal = m.DiskTotal
			swapTotal = m.SwapTotal
			latestLoad1 = m.Load1
			latestLoad5 = m.Load5
			latestLoad15 = m.Load15
			latestConns = m.TCPConns
			latestUDP = m.UDPConns
			latestProc = m.Processes
		}

		buckets := nt.rollup1m
		if hours > 6 && len(nt.rollup5m) > 0 {
			buckets = nt.rollup5m
		}
		if hours > 48 && len(nt.rollup1h) > 0 {
			buckets = nt.rollup1h
		}
		for _, b := range buckets {
			if b.BucketStart.Before(cutoff) || b.Count == 0 {
				continue
			}
			avgCPU := b.CPUSum / float64(b.Count)
			avgMemPct := b.MemPctSum / float64(b.Count)
			avgUp := b.NetOutSum / uint64(b.Count)
			avgDown := b.NetInSum / uint64(b.Count)
			ramUsed := uint64(0)
			if memTotal > 0 {
				ramUsed = uint64(math.Round(avgMemPct / 100.0 * float64(memTotal)))
			}
			records = append(records, map[string]any{
				"client":          uuid,
				"time":            db.FormatUTC(b.BucketStart.UTC()),
				"cpu":             avgCPU,
				"gpu":             0.0,
				"ram":             ramUsed,
				"ram_total":       memTotal,
				"swap":            uint64(0),
				"swap_total":      swapTotal,
				"load":            latestLoad1,
				"load5":           latestLoad5,
				"load15":          latestLoad15,
				"temp":            0.0,
				"disk":            uint64(0),
				"disk_total":      diskTotal,
				"net_in":          avgDown,
				"net_out":         avgUp,
				"net_total_up":    uint64(0),
				"net_total_down":  uint64(0),
				"process":         latestProc,
				"connections":     latestConns,
				"connections_udp": latestUDP,
			})
		}
	}
	s.mu.RUnlock()

	return map[string]any{
		"count":       len(records),
		"records":     records,
		"gpu_devices": map[string]any{},
	}
}

func (s *Service) buildKomariPingRecords(ctx context.Context, uuid string, hours int) map[string]any {
	if hours <= 0 {
		hours = 1
	}
	now := s.now().UTC()
	cutoff := now.Add(-time.Duration(hours) * time.Hour)

	targetMeta := make(map[string]MonitorTarget)
	if targets, err := s.ListMonitorTargets(ctx, "latency"); err == nil {
		for _, t := range targets {
			targetMeta[t.ID] = t
		}
	}

	records := make([]map[string]any, 0)
	tasks := make([]map[string]any, 0)

	s.mu.RLock()
	if nt, ok := s.telemetry[uuid]; ok {
		tids := make([]string, 0, len(nt.pingSamples))
		for tid := range nt.pingSamples {
			tids = append(tids, tid)
		}
		sort.Strings(tids)

		for _, tid := range tids {
			pts := nt.pingSamples[tid]
			taskID := stableTaskIntID(tid)
			meta := targetMeta[tid]
			name := meta.Name
			if name == "" {
				name = tid
			}
			interval := meta.IntervalSec
			if interval <= 0 {
				interval = 60
			}
			mode := meta.Mode
			if mode == "" {
				mode = "tcping"
			}

			var validVals []float64
			var totalCnt, lostCnt int
			var latestVal float64 = -1
			for _, pt := range pts {
				if pt.ts.Before(cutoff) {
					continue
				}
				totalCnt++
				val := pt.rttMs
				if pt.lossPct >= 100 || val <= 0 {
					val = -1
					lostCnt++
				} else {
					validVals = append(validVals, val)
				}
				latestVal = val
				records = append(records, map[string]any{
					"client":  uuid,
					"task_id": taskID,
					"time":    db.FormatUTC(pt.ts.UTC()),
					"value":   val,
				})
			}

			lossPct := 0.0
			if totalCnt > 0 {
				lossPct = float64(lostCnt) * 100.0 / float64(totalCnt)
			}
			var minV, maxV, avgV, p50, p99 float64
			if len(validVals) > 0 {
				sorted := append([]float64(nil), validVals...)
				sort.Float64s(sorted)
				minV = sorted[0]
				maxV = sorted[len(sorted)-1]
				sum := 0.0
				for _, v := range sorted {
					sum += v
				}
				avgV = sum / float64(len(sorted))
				p50 = sorted[len(sorted)/2]
				p99Idx := int(math.Ceil(float64(len(sorted))*0.99)) - 1
				if p99Idx < 0 {
					p99Idx = 0
				}
				if p99Idx >= len(sorted) {
					p99Idx = len(sorted) - 1
				}
				p99 = sorted[p99Idx]
			}
			ratio := 0.0
			if p50 > 0 {
				ratio = p99 / p50
			}
			tasks = append(tasks, map[string]any{
				"id":            taskID,
				"name":          name,
				"interval":      interval,
				"loss":          math.Round(lossPct*100) / 100,
				"value":         latestVal,
				"latest":        latestVal,
				"min":           minV,
				"max":           maxV,
				"avg":           math.Round(avgV*100) / 100,
				"p50":           p50,
				"p99":           p99,
				"p99_p50_ratio": math.Round(ratio*100) / 100,
				"total":         totalCnt,
				"type":          mode,
			})
		}
	}
	s.mu.RUnlock()

	return map[string]any{
		"count":   len(records),
		"records": records,
		"tasks":   tasks,
		"from":    db.FormatUTC(cutoff),
		"to":      db.FormatUTC(now),
	}
}

func (s *Service) buildKomariRecentRecords(uuid string) []map[string]any {
	out := make([]map[string]any, 0)
	s.mu.RLock()
	defer s.mu.RUnlock()
	nt, ok := s.telemetry[uuid]
	if !ok {
		return out
	}
	var memTotal, swapTotal, diskTotal uint64
	if nt.latest != nil {
		memTotal = nt.latest.Metrics.MemTotal
		swapTotal = nt.latest.Metrics.SwapTotal
		diskTotal = nt.latest.Metrics.DiskTotal
	}
	for _, b := range nt.rollup1m {
		if b.Count == 0 {
			continue
		}
		avgCPU := b.CPUSum / float64(b.Count)
		avgMemPct := b.MemPctSum / float64(b.Count)
		ramUsed := uint64(0)
		if memTotal > 0 {
			ramUsed = uint64(math.Round(avgMemPct / 100.0 * float64(memTotal)))
		}
		out = append(out, map[string]any{
			"cpu":         map[string]any{"usage": avgCPU},
			"ram":         map[string]any{"used": ramUsed, "total": memTotal},
			"swap":        map[string]any{"used": uint64(0), "total": swapTotal},
			"load":        map[string]any{"load1": 0.0, "load5": 0.0, "load15": 0.0},
			"disk":        map[string]any{"used": uint64(0), "total": diskTotal},
			"network":     map[string]any{"up": b.NetOutSum / uint64(b.Count), "down": b.NetInSum / uint64(b.Count), "totalUp": uint64(0), "totalDown": uint64(0)},
			"connections": map[string]any{"tcp": 0, "udp": 0},
			"uptime":      uint64(0),
			"process":     0,
			"updated_at":  db.FormatUTC(b.BucketStart.UTC()),
		})
	}
	if nt.latest != nil {
		m := nt.latest.Metrics
		out = append(out, map[string]any{
			"cpu":         map[string]any{"usage": m.CPUUsage},
			"ram":         map[string]any{"used": m.MemUsed, "total": m.MemTotal},
			"swap":        map[string]any{"used": m.SwapUsed, "total": m.SwapTotal},
			"load":        map[string]any{"load1": m.Load1, "load5": m.Load5, "load15": m.Load15},
			"disk":        map[string]any{"used": m.DiskUsed, "total": m.DiskTotal},
			"network":     map[string]any{"up": m.NetOutRate, "down": m.NetInRate, "totalUp": m.NetOutTotal, "totalDown": m.NetInTotal},
			"connections": map[string]any{"tcp": m.TCPConns, "udp": m.UDPConns},
			"uptime":      m.UptimeSec,
			"process":     m.Processes,
			"updated_at":  db.FormatUTC(nt.latest.Timestamp.UTC()),
		})
	}
	return out
}

type jsonRPC2Request struct {
	JSONRPC string          `json:"jsonrpc"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
	ID      any             `json:"id,omitempty"`
}

type jsonRPC2Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type jsonRPC2Response struct {
	JSONRPC string         `json:"jsonrpc"`
	Result  any            `json:"result,omitempty"`
	Error   *jsonRPC2Error `json:"error,omitempty"`
	ID      any            `json:"id"`
}

// flexInt unmarshals either JSON number (24) or quoted string ("24"), as Komari 1.5+ themes send hours as strings.
type flexInt int

func (f *flexInt) UnmarshalJSON(b []byte) error {
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "" || trimmed == "null" {
		*f = 0
		return nil
	}
	if len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' {
		trimmed = strings.TrimSpace(trimmed[1 : len(trimmed)-1])
	}
	if trimmed == "" {
		*f = 0
		return nil
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil {
		if fv, ferr := strconv.ParseFloat(trimmed, 64); ferr == nil {
			*f = flexInt(int(math.Round(fv)))
			return nil
		}
		return err
	}
	*f = flexInt(v)
	return nil
}

func (s *Service) currentAdminSession(r *http.Request) *auth.SessionInfo {
	if r == nil || s.auth == nil {
		return nil
	}
	c, err := r.Cookie(auth.SessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return nil
	}
	sess, err := s.auth.ValidateSession(r.Context(), c.Value)
	if err != nil {
		return nil
	}
	return sess
}

func (s *Service) buildKomariMePayload(sess *auth.SessionInfo) map[string]any {
	if sess != nil {
		return map[string]any{
			"logged_in":   true,
			"sso_id":      "",
			"sso_type":    "",
			"username":    sess.Username,
			"uuid":        sess.AdminID,
			"2fa_enabled": false,
		}
	}
	return map[string]any{
		"logged_in":   false,
		"sso_id":      "",
		"sso_type":    "",
		"username":    "",
		"uuid":        "",
		"2fa_enabled": false,
	}
}

func (s *Service) buildKomariNodesSlice(ctx context.Context) ([]map[string]any, error) {
	servers, err := s.ListServers(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	nodesMap, err := s.buildKomariNodesMap(ctx, "")
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(nodesMap))
	for _, srv := range servers {
		if srv.Hidden {
			continue
		}
		if entry, ok := nodesMap[srv.UUID].(map[string]any); ok {
			out = append(out, entry)
		}
	}
	return out, nil
}

func (s *Service) buildKomariMetricDefinitions() []map[string]any {
	return []map[string]any{
		{"name": "cpu.usage", "retention_days": 3, "unit": "%"},
		{"name": "memory.used", "retention_days": 3, "unit": "bytes"},
		{"name": "memory.total", "retention_days": 3, "unit": "bytes"},
		{"name": "swap.used", "retention_days": 3, "unit": "bytes"},
		{"name": "swap.total", "retention_days": 3, "unit": "bytes"},
		{"name": "disk.used", "retention_days": 3, "unit": "bytes"},
		{"name": "disk.total", "retention_days": 3, "unit": "bytes"},
		{"name": "load.average", "retention_days": 3, "unit": ""},
		{"name": "net.in.rate", "retention_days": 3, "unit": "B/s"},
		{"name": "net.out.rate", "retention_days": 3, "unit": "B/s"},
		{"name": "net.total.up", "retention_days": 3, "unit": "bytes"},
		{"name": "net.total.down", "retention_days": 3, "unit": "bytes"},
		{"name": "connections.tcp", "retention_days": 3, "unit": ""},
		{"name": "connections.udp", "retention_days": 3, "unit": ""},
		{"name": "process.count", "retention_days": 3, "unit": ""},
		{"name": "ping.latency_ms", "retention_days": 3, "unit": "ms"},
		{"name": "ping.loss", "retention_days": 3, "unit": "%"},
	}
}

func (s *Service) buildKomariPingMetricStats(ctx context.Context, entityID string, hours int) map[string]any {
	if hours <= 0 {
		hours = 1
	}
	cutoff := s.now().UTC().Add(-time.Duration(hours) * time.Hour)
	stats := make([]map[string]any, 0)

	s.mu.RLock()
	if nt, ok := s.telemetry[entityID]; ok {
		tids := make([]string, 0, len(nt.pingSamples))
		for tid := range nt.pingSamples {
			tids = append(tids, tid)
		}
		sort.Strings(tids)
		for _, tid := range tids {
			pts := nt.pingSamples[tid]
			var total, valid int
			for _, pt := range pts {
				if pt.ts.Before(cutoff) {
					continue
				}
				total++
				if pt.lossPct < 100 && pt.rttMs > 0 {
					valid++
				}
			}
			if total == 0 {
				continue
			}
			lossPct := float64(total-valid) * 100.0 / float64(total)
			stats = append(stats, map[string]any{
				"entity_id":        entityID,
				"task_id":          stableTaskIntID(tid),
				"total":            total,
				"valid":            valid,
				"loss":             math.Round(lossPct*100) / 100,
				"loss_approximate": false,
			})
		}
	}
	s.mu.RUnlock()

	return map[string]any{"stats": stats}
}

func (s *Service) buildKomariPingTasks(ctx context.Context) []map[string]any {
	targets, err := s.ListMonitorTargets(ctx, "latency")
	if err != nil {
		return []map[string]any{}
	}
	boundMap := make(map[string][]string)
	rows, qerr := s.db.QueryContext(ctx, `
		SELECT mb.target_id, mb.node_uuid
		FROM monitor_bindings mb
		JOIN servers s ON s.uuid = mb.node_uuid
		WHERE s.hidden = 0
		ORDER BY mb.node_uuid ASC
	`)
	if qerr == nil {
		for rows.Next() {
			var tid, nu string
			if rows.Scan(&tid, &nu) == nil {
				boundMap[tid] = append(boundMap[tid], nu)
			}
		}
		_ = rows.Close()
	}
	out := make([]map[string]any, 0, len(targets))
	for _, t := range targets {
		interval := t.IntervalSec
		if interval <= 0 {
			interval = 60
		}
		clients := boundMap[t.ID]
		if clients == nil {
			clients = []string{}
		}
		out = append(out, map[string]any{
			"id":       stableTaskIntID(t.ID),
			"name":     t.Name,
			"interval": interval,
			"clients":  clients,
		})
	}
	return out
}

func (s *Service) buildKomariNodeRecentStatus(ctx context.Context, uuid string, limit int) map[string]any {
	if limit <= 0 || limit > 600 {
		limit = 150
	}
	res := s.buildKomariLoadRecords(ctx, uuid, 2)
	records, _ := res["records"].([]map[string]any)
	// Append latest real-time sample if newer than last rollup bucket.
	s.mu.RLock()
	if nt, ok := s.telemetry[uuid]; ok && nt.latest != nil {
		m := nt.latest.Metrics
		latestTime := db.FormatUTC(nt.latest.Timestamp.UTC())
		if len(records) == 0 || records[len(records)-1]["time"] != latestTime {
			records = append(records, map[string]any{
				"client":          uuid,
				"time":            latestTime,
				"cpu":             m.CPUUsage,
				"gpu":             0.0,
				"ram":             m.MemUsed,
				"ram_total":       m.MemTotal,
				"swap":            m.SwapUsed,
				"swap_total":      m.SwapTotal,
				"load":            m.Load1,
				"load5":           m.Load5,
				"load15":          m.Load15,
				"temp":            0.0,
				"disk":            m.DiskUsed,
				"disk_total":      m.DiskTotal,
				"net_in":          m.NetInRate,
				"net_out":         m.NetOutRate,
				"net_total_up":    m.NetOutTotal,
				"net_total_down":  m.NetInTotal,
				"process":         m.Processes,
				"connections":     m.TCPConns,
				"connections_udp": m.UDPConns,
				"uptime":          m.UptimeSec,
			})
		}
	}
	s.mu.RUnlock()
	if len(records) > limit {
		records = records[len(records)-limit:]
	}
	return map[string]any{
		"count":   len(records),
		"records": records,
	}
}

func (s *Service) buildKomariQueryMetrics(ctx context.Context, entityID string, metricKeys []string, hours int, startStr, endStr string) map[string]any {
	now := s.now().UTC()
	var cutoff time.Time
	endTime := now
	if startStr != "" {
		if t, err := time.Parse(time.RFC3339, startStr); err == nil {
			cutoff = t.UTC()
		}
	}
	if endStr != "" {
		if t, err := time.Parse(time.RFC3339, endStr); err == nil {
			endTime = t.UTC()
		}
	}
	if cutoff.IsZero() {
		if hours <= 0 {
			hours = 1
		}
		cutoff = now.Add(-time.Duration(hours) * time.Hour)
	}
	if hours <= 0 {
		hours = int(math.Ceil(endTime.Sub(cutoff).Hours()))
		if hours <= 0 {
			hours = 1
		}
	}

	series := make([]map[string]any, 0, len(metricKeys))
	if entityID == "" || len(metricKeys) == 0 {
		return map[string]any{"series": series}
	}

	// Build load records once if any non-ping metric is requested.
	var loadRecords []map[string]any
	needLoad := false
	for _, k := range metricKeys {
		if k != "ping.latency_ms" && k != "ping.loss" && k != "ping" {
			needLoad = true
			break
		}
	}
	if needLoad {
		res := s.buildKomariLoadRecords(ctx, entityID, hours)
		loadRecords, _ = res["records"].([]map[string]any)
	}

	for _, mk := range metricKeys {
		if mk == "ping.latency_ms" || mk == "ping" || mk == "ping.loss" {
			s.mu.RLock()
			if nt, ok := s.telemetry[entityID]; ok {
				tids := make([]string, 0, len(nt.pingSamples))
				for tid := range nt.pingSamples {
					tids = append(tids, tid)
				}
				sort.Strings(tids)
				for _, tid := range tids {
					taskIDStr := strconv.Itoa(stableTaskIntID(tid))
					pts := make([]map[string]any, 0)
					for _, pt := range nt.pingSamples[tid] {
						if pt.ts.Before(cutoff) || pt.ts.After(endTime) {
							continue
						}
						var val any
						if mk == "ping.loss" {
							val = pt.lossPct
						} else if pt.lossPct >= 100 || pt.rttMs <= 0 {
							val = nil
						} else {
							val = pt.rttMs
						}
						pts = append(pts, map[string]any{
							"time":  db.FormatUTC(pt.ts.UTC()),
							"value": val,
						})
					}
					tagMap := map[string]string{"task_id": taskIDStr}
					series = append(series, map[string]any{
						"metric_key": mk,
						"entity_id":  entityID,
						"tag":        tagMap,
						"tags":       tagMap,
						"count":      len(pts),
						"points":     pts,
					})
				}
			}
			s.mu.RUnlock()
			continue
		}

		pts := make([]map[string]any, 0, len(loadRecords))
		for _, rec := range loadRecords {
			tsStr, _ := rec["time"].(string)
			if tsStr != "" {
				if t, err := time.Parse(time.RFC3339, tsStr); err == nil {
					if t.Before(cutoff) || t.After(endTime) {
						continue
					}
				}
			}
			var val any
			switch mk {
			case "cpu.usage":
				val = rec["cpu"]
			case "memory.used", "ram.used":
				val = rec["ram"]
			case "memory.total", "ram.total":
				val = rec["ram_total"]
			case "swap.used":
				val = rec["swap"]
			case "swap.total":
				val = rec["swap_total"]
			case "disk.used":
				val = rec["disk"]
			case "disk.total":
				val = rec["disk_total"]
			case "net.in.rate":
				val = rec["net_in"]
			case "net.out.rate":
				val = rec["net_out"]
			case "net.total.up":
				val = rec["net_total_up"]
			case "net.total.down":
				val = rec["net_total_down"]
			case "load.average", "load.1m", "load":
				val = rec["load"]
			case "load.5m":
				val = rec["load5"]
			case "load.15m":
				val = rec["load15"]
			case "connections.tcp":
				val = rec["connections"]
			case "connections.udp":
				val = rec["connections_udp"]
			case "process.count":
				val = rec["process"]
			default:
				continue
			}
			pts = append(pts, map[string]any{
				"time":  tsStr,
				"value": val,
			})
		}
		series = append(series, map[string]any{
			"metric_key": mk,
			"entity_id":  entityID,
			"tag":        map[string]string{},
			"tags":       map[string]string{},
			"count":      len(pts),
			"points":     pts,
		})
	}

	return map[string]any{"series": series}
}

func (s *Service) dispatchKomariRPC2(ctx context.Context, req jsonRPC2Request, sess *auth.SessionInfo) jsonRPC2Response {
	res := jsonRPC2Response{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "rpc.ping", "ping":
		res.Result = "pong"
	case "common:getPublicInfo", "public:getPublicSettings":
		res.Result = s.buildKomariPublicInfo(ctx)
	case "common:getVersion", "common:getBackendVersion", "public:getVersion":
		res.Result = map[string]any{"version": api.Version, "hash": "lite-plus-next"}
	case "common:getNodes":
		var p struct {
			UUID string `json:"uuid"`
		}
		_ = json.Unmarshal(req.Params, &p)
		nodes, err := s.buildKomariNodesMap(ctx, strings.TrimSpace(p.UUID))
		if err != nil {
			res.Error = &jsonRPC2Error{Code: -32603, Message: err.Error()}
			return res
		}
		res.Result = nodes
	case "public:getNodesInformation":
		nodes, err := s.buildKomariNodesSlice(ctx)
		if err != nil {
			res.Error = &jsonRPC2Error{Code: -32603, Message: err.Error()}
			return res
		}
		res.Result = nodes
	case "public:listMetricDefinitions":
		res.Result = s.buildKomariMetricDefinitions()
	case "public:getPublicPingTasks", "common:getPingTasks":
		res.Result = s.buildKomariPingTasks(ctx)
	case "common:getNodesLatestStatus":
		status, err := s.buildKomariNodesLatestStatus(ctx)
		if err != nil {
			res.Error = &jsonRPC2Error{Code: -32603, Message: err.Error()}
			return res
		}
		res.Result = status
	case "common:getNodeRecentStatus":
		var p struct {
			UUID  string  `json:"uuid"`
			Limit flexInt `json:"limit"`
		}
		_ = json.Unmarshal(req.Params, &p)
		res.Result = s.buildKomariNodeRecentStatus(ctx, strings.TrimSpace(p.UUID), int(p.Limit))
	case "public:getClientRecentRecords":
		var p struct {
			UUID string `json:"uuid"`
		}
		_ = json.Unmarshal(req.Params, &p)
		res.Result = s.buildKomariRecentRecords(strings.TrimSpace(p.UUID))
	case "public:getRecordsByUUID":
		var p struct {
			UUID  string  `json:"uuid"`
			Hours flexInt `json:"hours"`
		}
		_ = json.Unmarshal(req.Params, &p)
		res.Result = s.buildKomariLoadRecords(ctx, strings.TrimSpace(p.UUID), int(p.Hours))
	case "public:getPingRecords":
		var p struct {
			UUID  string  `json:"uuid"`
			Hours flexInt `json:"hours"`
		}
		_ = json.Unmarshal(req.Params, &p)
		res.Result = s.buildKomariPingRecords(ctx, strings.TrimSpace(p.UUID), int(p.Hours))
	case "public:getPingMetricStats":
		var p struct {
			EntityID string  `json:"entity_id"`
			UUID     string  `json:"uuid"`
			Hours    flexInt `json:"hours"`
		}
		_ = json.Unmarshal(req.Params, &p)
		id := strings.TrimSpace(p.EntityID)
		if id == "" {
			id = strings.TrimSpace(p.UUID)
		}
		res.Result = s.buildKomariPingMetricStats(ctx, id, int(p.Hours))
	case "public:queryMetrics":
		var p struct {
			MetricKeys []string `json:"metric_keys"`
			EntityID   string   `json:"entity_id"`
			UUID       string   `json:"uuid"`
			Hours      flexInt  `json:"hours"`
			Start      string   `json:"start"`
			End        string   `json:"end"`
		}
		_ = json.Unmarshal(req.Params, &p)
		id := strings.TrimSpace(p.EntityID)
		if id == "" {
			id = strings.TrimSpace(p.UUID)
		}
		res.Result = s.buildKomariQueryMetrics(ctx, id, p.MetricKeys, int(p.Hours), strings.TrimSpace(p.Start), strings.TrimSpace(p.End))
	case "public:recordVisitorEvent":
		res.Result = map[string]any{"ok": true}
	case "common:getRecords":
		var p struct {
			Type  string  `json:"type"`
			UUID  string  `json:"uuid"`
			Hours flexInt `json:"hours"`
		}
		_ = json.Unmarshal(req.Params, &p)
		if p.Type == "ping" {
			res.Result = s.buildKomariPingRecords(ctx, strings.TrimSpace(p.UUID), int(p.Hours))
		} else {
			res.Result = s.buildKomariLoadRecords(ctx, strings.TrimSpace(p.UUID), int(p.Hours))
		}
	case "common:getMe", "public:getMe":
		res.Result = s.buildKomariMePayload(sess)
	default:
		res.Error = &jsonRPC2Error{Code: -32601, Message: fmt.Sprintf("method %q not found", req.Method)}
	}
	return res
}

func (s *Service) handleKomariPublic(w http.ResponseWriter, r *http.Request) {
	live, hist, meta, _ := s.BuildSanitizedProbeSnapshots(r.Context())
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"status":  "success",
		"message": "",
		"data":    s.buildKomariPublicInfo(r.Context()),
		"meta":    meta,
		"live":    live,
		"history": hist,
	})
}

func (s *Service) handleKomariMe(w http.ResponseWriter, r *http.Request) {
	apierr.WriteJSON(w, http.StatusOK, s.buildKomariMePayload(s.currentAdminSession(r)))
}

func (s *Service) handleKomariVersion(w http.ResponseWriter, _ *http.Request) {
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"status": "success",
		"data": map[string]any{
			"version": api.Version,
			"hash":    "lite-plus-next",
		},
	})
}

func (s *Service) handleKomariPingTasks(w http.ResponseWriter, r *http.Request) {
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"status": "success",
		"data":   s.buildKomariPingTasks(r.Context()),
	})
}

func (s *Service) handleKomariNodes(w http.ResponseWriter, r *http.Request) {
	list, err := s.buildKomariNodesSlice(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"status": "success", "data": list})
}

func (s *Service) handleKomariRecent(w http.ResponseWriter, r *http.Request) {
	uuid := strings.TrimSpace(r.PathValue("uuid"))
	if uuid == "" {
		uuid = strings.TrimSpace(r.URL.Query().Get("uuid"))
	}
	if uuid == "" {
		status, err := s.buildKomariNodesLatestStatus(r.Context())
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"status": "success", "data": status})
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"status": "success",
		"data":   s.buildKomariRecentRecords(uuid),
	})
}

func (s *Service) handleKomariRecordsLoad(w http.ResponseWriter, r *http.Request) {
	uuid := strings.TrimSpace(r.URL.Query().Get("uuid"))
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	if hours <= 0 {
		hours = 1
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"status": "success",
		"data":   s.buildKomariLoadRecords(r.Context(), uuid, hours),
	})
}

func (s *Service) handleKomariRecordsPing(w http.ResponseWriter, r *http.Request) {
	uuid := strings.TrimSpace(r.URL.Query().Get("uuid"))
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	if hours <= 0 {
		hours = 1
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"status": "success",
		"data":   s.buildKomariPingRecords(r.Context(), uuid, hours),
	})
}

func (s *Service) handleKomariClientsWS(w http.ResponseWriter, r *http.Request) {
	buildPayload := func(ctx context.Context) ([]byte, error) {
		statusMap, err := s.buildKomariNodesLatestStatus(ctx)
		if err != nil {
			return nil, err
		}
		online := make([]string, 0, len(statusMap))
		data := make(map[string]any, len(statusMap))
		for uuid, raw := range statusMap {
			rec, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if isOn, _ := rec["online"].(bool); isOn {
				online = append(online, uuid)
			}
			data[uuid] = map[string]any{
				"updated_at": rec["time"],
				"cpu":        map[string]any{"usage": rec["cpu"]},
				"ram":        map[string]any{"used": rec["ram"], "total": rec["ram_total"]},
				"swap":       map[string]any{"used": rec["swap"], "total": rec["swap_total"]},
				"load":       map[string]any{"load1": rec["load"], "load5": rec["load5"], "load15": rec["load15"]},
				"disk":       map[string]any{"used": rec["disk"], "total": rec["disk_total"]},
				"network": map[string]any{
					"up":        rec["net_out"],
					"down":      rec["net_in"],
					"totalUp":   rec["net_total_up"],
					"totalDown": rec["net_total_down"],
				},
				"connections": map[string]any{"tcp": rec["connections"], "udp": rec["connections_udp"]},
				"uptime":      rec["uptime"],
				"process":     rec["process"],
				"message":     "",
			}
		}
		sort.Strings(online)
		return json.Marshal(map[string]any{
			"status": "success",
			"data": map[string]any{
				"online": online,
				"data":   data,
			},
		})
	}

	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		payload, err := buildPayload(r.Context())
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(payload)
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	ctx := r.Context()
	for {
		_, _, err := conn.Read(ctx)
		if err != nil {
			return
		}
		payload, err := buildPayload(ctx)
		if err != nil {
			continue
		}
		if err := conn.Write(ctx, websocket.MessageText, payload); err != nil {
			return
		}
	}
}

func (s *Service) handleKomariRPC2(w http.ResponseWriter, r *http.Request) {
	sess := s.currentAdminSession(r)
	// Support WebSocket JSON-RPC 2.0 upgrade (used by Komari RPC2Client autoConnect).
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			InsecureSkipVerify: true,
		})
		if err != nil {
			return
		}
		defer conn.CloseNow()
		ctx := r.Context()
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			var req jsonRPC2Request
			if err := json.Unmarshal(data, &req); err != nil {
				errResp := jsonRPC2Response{JSONRPC: "2.0", Error: &jsonRPC2Error{Code: -32700, Message: "parse error"}}
				b, _ := json.Marshal(errResp)
				_ = conn.Write(ctx, websocket.MessageText, b)
				continue
			}
			resp := s.dispatchKomariRPC2(ctx, req, sess)
			if req.ID != nil {
				b, _ := json.Marshal(resp)
				if err := conn.Write(ctx, websocket.MessageText, b); err != nil {
					return
				}
			}
		}
	}

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		apierr.WriteJSON(w, http.StatusBadRequest, jsonRPC2Response{JSONRPC: "2.0", Error: &jsonRPC2Error{Code: -32700, Message: "read error"}})
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		apierr.WriteJSON(w, http.StatusBadRequest, jsonRPC2Response{JSONRPC: "2.0", Error: &jsonRPC2Error{Code: -32600, Message: "empty request"}})
		return
	}
	if trimmed[0] == '[' {
		var batch []jsonRPC2Request
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			apierr.WriteJSON(w, http.StatusBadRequest, jsonRPC2Response{JSONRPC: "2.0", Error: &jsonRPC2Error{Code: -32700, Message: "invalid batch JSON"}})
			return
		}
		out := make([]jsonRPC2Response, 0, len(batch))
		for _, item := range batch {
			resp := s.dispatchKomariRPC2(r.Context(), item, sess)
			if item.ID != nil {
				out = append(out, resp)
			}
		}
		apierr.WriteJSON(w, http.StatusOK, out)
		return
	}
	var req jsonRPC2Request
	if err := json.Unmarshal(trimmed, &req); err != nil {
		apierr.WriteJSON(w, http.StatusBadRequest, jsonRPC2Response{JSONRPC: "2.0", Error: &jsonRPC2Error{Code: -32700, Message: "invalid JSON"}})
		return
	}
	apierr.WriteJSON(w, http.StatusOK, s.dispatchKomariRPC2(r.Context(), req, sess))
}

func (s *Service) isPanelInstalled(ctx context.Context) bool {
	var cnt int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM admins`).Scan(&cnt); err != nil {
		return false
	}
	return cnt > 0
}

func (s *Service) hasValidSession(r *http.Request) bool {
	if s.currentAdminSession(r) != nil {
		return true
	}
	if s.auth == nil {
		c, err := r.Cookie(auth.SessionCookieName)
		return err == nil && strings.TrimSpace(c.Value) != ""
	}
	return false
}

// ── Dynamic Probe Theme Static Serving (/, /probe, /instance/*, /themes/*, /_next/*, fallback /assets/*) ──

func (s *Service) handleDynamicProbeTheme(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path

	// 1. Direct theme assets & previews: /themes/<short>/...
	if strings.HasPrefix(p, "/themes/") {
		rest := strings.TrimPrefix(p, "/themes/")
		parts := strings.SplitN(rest, "/", 2)
		if len(parts) == 2 && themeShortRe.MatchString(parts[0]) {
			short := parts[0]
			sub := strings.TrimPrefix(path.Clean("/"+parts[1]), "/")
			if sub == "preview" {
				manifest, _ := s.readThemeManifest(short)
				if previewPath := s.resolveThemePreviewPath(short, manifest); previewPath != "" {
					http.ServeFile(w, r, previewPath)
					return true
				}
				http.NotFound(w, r)
				return true
			}
			themeBase := filepath.Join(s.probeThemesRoot(), short)
			for _, candidate := range []string{
				filepath.Join(themeBase, "dist", filepath.FromSlash(sub)),
				filepath.Join(themeBase, filepath.FromSlash(sub)),
			} {
				rel, err := filepath.Rel(themeBase, candidate)
				if err == nil && !strings.HasPrefix(rel, "..") {
					if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
						http.ServeFile(w, r, candidate)
						return true
					}
				}
			}
			http.NotFound(w, r)
			return true
		}
	}

	active := s.GetActiveProbeTheme(r.Context())
	isPreview := r.URL.Query().Get("preview") == "1"

	// 2. Native root probe `/` (just like Lite-Plus / Komari!) when panel is installed and a Komari theme is active.
	// Built-in default theme falls through to SPA index.html -> React PublicProbePage at `/`.
	if p == "/" && active != "default" && s.isPanelInstalled(r.Context()) {
		idx := filepath.Join(s.probeThemesRoot(), active, "dist", "index.html")
		if serveKomariThemeIndex(w, idx, false, !isPreview, s.hasValidSession(r)) {
			return true
		}
	}

	// 3. Public probe SPA entry & detail routes: /probe, /probe/, /instance/<uuid>, /server/<uuid>, /node/<uuid>
	if p == "/probe" || p == "/probe/" ||
		strings.HasPrefix(p, "/instance/") ||
		strings.HasPrefix(p, "/server/") ||
		strings.HasPrefix(p, "/node/") {
		if active != "default" {
			idx := filepath.Join(s.probeThemesRoot(), active, "dist", "index.html")
			if serveKomariThemeIndex(w, idx, p == "/probe" || p == "/probe/", !isPreview, s.hasValidSession(r)) {
				return true
			}
		}
		// When built-in default theme is active, serve the panel SPA's rich Lite-Plus PublicProbePage
		// if web assets exist (so /probe and / look 100% identical to Lite-Plus!), else fallback HTML.
		if s.staticWebDir != "" {
			spaIdx := filepath.Join(s.staticWebDir, "index.html")
			if info, err := os.Stat(spaIdx); err == nil && !info.IsDir() {
				w.Header().Set("Cache-Control", "no-store")
				http.ServeFile(w, r, spaIdx)
				return true
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, renderBuiltinProbeFallbackHTML(s.getSystemSetting(r.Context(), "site_title")))
		return true
	}

	// 3. Active Komari theme root-relative static assets (/_next/*, and non-conflicting /assets/* or root files).
	if active != "default" {
		clean := strings.TrimPrefix(path.Clean("/"+p), "/")
		if clean == "" || clean == "index.html" {
			return false
		}
		// Never shadow existing Panel static SPA files (e.g. Vite /assets/index-*.js, /favicon.ico).
		if s.staticWebDir != "" {
			panelCandidate := filepath.Join(s.staticWebDir, filepath.FromSlash(clean))
			if info, err := os.Stat(panelCandidate); err == nil && !info.IsDir() {
				return false
			}
		}
		themeDist := filepath.Join(s.probeThemesRoot(), active, "dist")
		candidate := filepath.Join(themeDist, filepath.FromSlash(clean))
		rel, err := filepath.Rel(themeDist, candidate)
		if err == nil && !strings.HasPrefix(rel, "..") {
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				http.ServeFile(w, r, candidate)
				return true
			}
		}
		// 4. Built-in Komari compatibility fallback assets (/assets/logo/*, /images/flags/<CC>.svg, /favicon.ico)
		// for themes like Komari Glass / Aperture that expect Komari backend's bundled OS/flag icons.
		if serveBuiltinKomariAsset(w, "/"+clean) {
			return true
		}
	}

	return false
}

func serveBuiltinKomariAsset(w http.ResponseWriter, cleanPath string) bool {
	if cleanPath == "/favicon.ico" || cleanPath == "/favicon.svg" {
		w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = io.WriteString(w, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#3b82f6"/><stop offset="100%" stop-color="#4f46e5"/></linearGradient></defs><rect width="64" height="64" rx="16" fill="url(#g)"/><path d="M12 36h10l5-15 8 24 6-14 4 5h7" fill="none" stroke="#fff" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/><circle cx="52" cy="36" r="3" fill="#93c5fd"/></svg>`)
		return true
	}

	if strings.HasPrefix(cleanPath, "/assets/logo/") {
		name := strings.ToLower(strings.TrimPrefix(cleanPath, "/assets/logo/"))
		bg, label := "#334155", "LNX"
		switch {
		case strings.Contains(name, "debian"):
			bg, label = "#a81d33", "DEB"
		case strings.Contains(name, "ubuntu"):
			bg, label = "#e95420", "UBU"
		case strings.Contains(name, "alpine"):
			bg, label = "#0d597f", "ALP"
		case strings.Contains(name, "centos"):
			bg, label = "#932279", "COS"
		case strings.Contains(name, "rocky"):
			bg, label = "#10b981", "RKY"
		case strings.Contains(name, "alma"):
			bg, label = "#2563eb", "ALM"
		case strings.Contains(name, "arch"):
			bg, label = "#1793d1", "ARC"
		case strings.Contains(name, "fedora"):
			bg, label = "#294172", "FED"
		case strings.Contains(name, "windows"):
			bg, label = "#0078d4", "WIN"
		case strings.Contains(name, "macos"):
			bg, label = "#1e293b", "MAC"
		case strings.Contains(name, "freebsd"):
			bg, label = "#ab2b28", "BSD"
		case strings.Contains(name, "openwrt"):
			bg, label = "#00b5e2", "WRT"
		case strings.Contains(name, "suse"):
			bg, label = "#73ba25", "SUS"
		case strings.Contains(name, "redhat"):
			bg, label = "#ee0000", "RHL"
		case strings.Contains(name, "proxmox"):
			bg, label = "#e57000", "PVE"
		case strings.Contains(name, "nix"):
			bg, label = "#5277c3", "NIX"
		case strings.Contains(name, "alibaba"):
			bg, label = "#ff6a00", "ALI"
		}
		w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = fmt.Fprintf(w, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="%s"/><text x="16" y="20" text-anchor="middle" fill="#ffffff" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif" font-size="10" font-weight="700">%s</text></svg>`, bg, label)
		return true
	}

	if strings.HasPrefix(cleanPath, "/images/flags/") && strings.HasSuffix(strings.ToLower(cleanPath), ".svg") {
		code := strings.ToUpper(strings.TrimSuffix(strings.TrimPrefix(cleanPath, "/images/flags/"), ".svg"))
		if len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z' {
			w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
			w.Header().Set("Cache-Control", "public, max-age=86400")
			_, _ = io.WriteString(w, renderCountryFlagSVG(code))
			return true
		}
	}

	return false
}

func renderCountryFlagSVG(code string) string {
	switch code {
	case "US":
		return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><clipPath id="c"><rect width="32" height="24" rx="3"/></clipPath><g clip-path="url(#c)"><rect width="32" height="24" fill="#fff"/><path d="M0 0h32v2.4H0zm0 4.8h32v2.4H0zm0 4.8h32V12H0zm0 4.8h32v2.4H0zm0 4.8h32v2.4H0z" fill="#b91c1c"/><rect width="14" height="13" fill="#1e3a8a"/><g fill="#fff"><circle cx="3" cy="3" r=".9"/><circle cx="7" cy="3" r=".9"/><circle cx="11" cy="3" r=".9"/><circle cx="5" cy="6.5" r=".9"/><circle cx="9" cy="6.5" r=".9"/><circle cx="3" cy="10" r=".9"/><circle cx="7" cy="10" r=".9"/><circle cx="11" cy="10" r=".9"/></g></g></svg>`
	case "GB":
		return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><clipPath id="c"><rect width="32" height="24" rx="3"/></clipPath><g clip-path="url(#c)"><rect width="32" height="24" fill="#1e3a8a"/><path d="M0 0l32 24M32 0L0 24" stroke="#fff" stroke-width="5"/><path d="M0 0l32 24M32 0L0 24" stroke="#dc2626" stroke-width="2.4"/><path d="M16 0v24M0 12h32" stroke="#fff" stroke-width="7"/><path d="M16 0v24M0 12h32" stroke="#dc2626" stroke-width="4"/></g></svg>`
	case "JP":
		return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><rect width="32" height="24" rx="3" fill="#fff" stroke="#e2e8f0" stroke-width="1"/><circle cx="16" cy="12" r="6" fill="#dc2626"/></svg>`
	case "HK":
		return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><rect width="32" height="24" rx="3" fill="#dc2626"/><circle cx="16" cy="12" r="5" fill="none" stroke="#fff" stroke-width="2" stroke-dasharray="3 2"/></svg>`
	case "SG":
		return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><clipPath id="c"><rect width="32" height="24" rx="3"/></clipPath><g clip-path="url(#c)"><rect width="32" height="12" fill="#dc2626"/><rect y="12" width="32" height="12" fill="#fff"/><circle cx="8" cy="6" r="3.4" fill="#fff"/><circle cx="9.4" cy="6" r="3" fill="#dc2626"/></g></svg>`
	case "DE":
		return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><clipPath id="c"><rect width="32" height="24" rx="3"/></clipPath><g clip-path="url(#c)"><rect width="32" height="8" fill="#0f172a"/><rect y="8" width="32" height="8" fill="#dc2626"/><rect y="16" width="32" height="8" fill="#facc15"/></g></svg>`
	case "FR":
		return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><clipPath id="c"><rect width="32" height="24" rx="3"/></clipPath><g clip-path="url(#c)"><rect width="10.7" height="24" fill="#1d4ed8"/><rect x="10.7" width="10.7" height="24" fill="#fff"/><rect x="21.3" width="10.7" height="24" fill="#dc2626"/></g></svg>`
	case "NL":
		return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><clipPath id="c"><rect width="32" height="24" rx="3"/></clipPath><g clip-path="url(#c)"><rect width="32" height="8" fill="#dc2626"/><rect y="8" width="32" height="8" fill="#fff"/><rect y="16" width="32" height="8" fill="#1d4ed8"/></g></svg>`
	case "CN":
		return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><rect width="32" height="24" rx="3" fill="#dc2626"/><circle cx="7" cy="7" r="3" fill="#facc15"/><circle cx="12" cy="4.5" r=".9" fill="#facc15"/><circle cx="13.5" cy="7" r=".9" fill="#facc15"/><circle cx="13.5" cy="10" r=".9" fill="#facc15"/><circle cx="12" cy="12" r=".9" fill="#facc15"/></svg>`
	case "KR":
		return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><rect width="32" height="24" rx="3" fill="#fff" stroke="#e2e8f0" stroke-width="1"/><path d="M16 6a6 6 0 0 1 0 12z" fill="#dc2626"/><path d="M16 6a6 6 0 0 0 0 12z" fill="#1d4ed8"/></svg>`
	case "TW":
		return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><clipPath id="c"><rect width="32" height="24" rx="3"/></clipPath><g clip-path="url(#c)"><rect width="32" height="24" fill="#dc2626"/><rect width="16" height="12" fill="#1e3a8a"/><circle cx="8" cy="6" r="3" fill="#fff"/></g></svg>`
	case "CA":
		return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><clipPath id="c"><rect width="32" height="24" rx="3"/></clipPath><g clip-path="url(#c)"><rect width="8" height="24" fill="#dc2626"/><rect x="8" width="16" height="24" fill="#fff"/><rect x="24" width="8" height="24" fill="#dc2626"/><circle cx="16" cy="12" r="4" fill="#dc2626"/></g></svg>`
	case "AU":
		return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><rect width="32" height="24" rx="3" fill="#1e3a8a"/><rect width="14" height="10" fill="#1e40af"/><path d="M7 0v10M0 5h14" stroke="#fff" stroke-width="2.5"/><path d="M7 0v10M0 5h14" stroke="#dc2626" stroke-width="1.3"/><circle cx="24" cy="8" r="1.4" fill="#fff"/><circle cx="22" cy="15" r="1.6" fill="#fff"/><circle cx="27" cy="13" r="1.2" fill="#fff"/></svg>`
	case "RU":
		return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><clipPath id="c"><rect width="32" height="24" rx="3"/></clipPath><g clip-path="url(#c)"><rect width="32" height="8" fill="#fff"/><rect y="8" width="32" height="8" fill="#1d4ed8"/><rect y="16" width="32" height="8" fill="#dc2626"/></g></svg>`
	default:
		return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><rect width="32" height="24" rx="4" fill="#334155"/><text x="16" y="15.5" text-anchor="middle" fill="#f8fafc" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif" font-size="11" font-weight="700">%s</text></svg>`, code)
	}
}

func serveKomariThemeIndex(w http.ResponseWriter, idxPath string, rewriteProbePath, injectEntryBtn, hasSession bool) bool {
	info, err := os.Stat(idxPath)
	if err != nil || info.IsDir() {
		return false
	}
	raw, err := os.ReadFile(idxPath)
	if err != nil {
		return false
	}
	html := string(raw)
	if rewriteProbePath {
		// Komari themes (Next.js App Router, React Router, Vue Router) expect pathname "/" at mount.
		// Rewrite /probe -> / synchronously as the first script in <head> before theme JS hydrates.
		shim := `<script>(function(){if(location.pathname==='/probe'||location.pathname==='/probe/'){try{history.replaceState(null,'','/'+location.search+location.hash);}catch(e){}}})();</script>`
		lower := strings.ToLower(html)
		if headPos := strings.Index(lower, "<head"); headPos >= 0 {
			if closePos := strings.IndexByte(lower[headPos:], '>'); closePos >= 0 {
				insertAt := headPos + closePos + 1
				html = html[:insertAt] + shim + html[insertAt:]
			} else {
				html = shim + html
			}
		} else {
			html = shim + html
		}
	}
	if injectEntryBtn {
		targetHref := "/login"
		fallbackLabel := "登录"
		if hasSession {
			targetHref = "/dashboard"
			fallbackLabel = "管理后台"
		}
		// Native theme login bridge (Panel only; never used on CF Pages):
		// 1. Reuses the theme's OWN built-in Login / Admin button (e.g. Glass <a href="/admin">, Aperture Login <button>)
		//    and navigates seamlessly in the same window to /login (when logged out) or /dashboard (when logged in).
		// 2. Only mounts a subtle fallback top-right button if the theme renders NO built-in login/admin control at all.
		bridge := fmt.Sprintf(`<script>(function(){
if(window.self!==window.top)return;
var TARGET=%q,LABEL=%q;
function isLoginLabel(s){
  if(!s)return false;
  var t=String(s).trim().toLowerCase();
  if(!t||t.length>28)return false;
  return /^(登录|登入|管理后台|进入后台|后台管理|后台|控制台|login|log in|sign in|admin|dashboard)$/.test(t);
}
function isAdminOrLoginHref(href){
  if(!href)return false;
  var h=String(href).trim();
  return h==='/admin'||h.indexOf('/admin/')===0||h==='/login'||h.indexOf('/login?')===0;
}
document.addEventListener('click',function(e){
  if(e.metaKey||e.ctrlKey||e.shiftKey||e.altKey||e.button!==0)return;
  var el=e.target&&e.target.closest?e.target.closest('a,button'):null;
  if(!el||el.id==='lpn-panel-entry')return;
  if(el.tagName==='A'&&isAdminOrLoginHref(el.getAttribute('href'))){
    e.preventDefault();e.stopPropagation();
    window.location.assign(TARGET);
    return;
  }
  if(el.tagName==='BUTTON'&&!el.closest('form')){
    var aria=el.getAttribute('aria-label')||'';
    var title=el.getAttribute('title')||'';
    var txt=(el.textContent||'').trim();
    if(isLoginLabel(aria)||isLoginLabel(title)||isLoginLabel(txt)){
      e.preventDefault();e.stopPropagation();
      window.location.assign(TARGET);
    }
  }
},true);
function hasNativeEntry(){
  if(document.querySelector('a[href="/admin"],a[href^="/admin/"],a[href="/login"]'))return true;
  var btns=document.querySelectorAll('button');
  for(var i=0;i<btns.length;i++){
    var b=btns[i];
    if(b.closest('form'))continue;
    if(isLoginLabel(b.getAttribute('aria-label'))||isLoginLabel(b.getAttribute('title'))||isLoginLabel(b.textContent))return true;
  }
  return false;
}
window.setTimeout(function(){
  if(hasNativeEntry()||document.getElementById('lpn-panel-entry'))return;
  var a=document.createElement('a');
  a.id='lpn-panel-entry';
  a.href=TARGET;
  a.textContent=LABEL;
  a.style.cssText='position:fixed;top:14px;right:16px;z-index:2147483647;display:inline-flex;align-items:center;padding:6px 14px;border-radius:999px;background:rgba(15,23,42,.82);color:#fff;border:1px solid rgba(255,255,255,.18);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);font:600 12px/1.2 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;text-decoration:none;box-shadow:0 4px 14px rgba(0,0,0,.18)';
  document.body.appendChild(a);
},900);
})();</script>`, targetHref, fallbackLabel)
		lower := strings.ToLower(html)
		if bodyEnd := strings.LastIndex(lower, "</body>"); bodyEnd >= 0 {
			html = html[:bodyEnd] + bridge + html[bodyEnd:]
		} else {
			html += bridge
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, html)
	return true
}

func renderBuiltinProbeFallbackHTML(siteTitle string) string {
	if strings.TrimSpace(siteTitle) == "" {
		siteTitle = "Lite-Plus Next"
	}
	return fmt.Sprintf(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><title>%s · 公开探针</title><style>body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f8fafc;color:#0f172a;padding:24px}.wrap{max-width:1040px;margin:0 auto}.hdr{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:20px}.hdr-r{display:flex;align-items:center;gap:10px}.login-btn{display:inline-flex;align-items:center;gap:4px;padding:6px 14px;border-radius:8px;background:#2563eb;color:#fff;font-size:12px;font-weight:600;text-decoration:none}.login-btn:hover{background:#1d4ed8}.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:14px}.card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px}.row{display:flex;justify-content:space-between;font-size:12px;margin-top:8px;color:#475569}.badge{font-size:11px;padding:2px 8px;border-radius:999px;font-weight:600}.on{background:#dcfce7;color:#15803d}.off{background:#fee2e2;color:#b91c1c}</style></head><body><div class="wrap"><div class="hdr"><h2 style="margin:0">%s · 实时节点状态</h2><div class="hdr-r"><span id="meta" style="font-size:12px;color:#64748b">加载中...</span><a class="login-btn" href="/login" target="_top">登录</a></div></div><div id="grid" class="grid"></div></div><script>
async function load(){
  const [nRes,sRes]=await Promise.all([
    fetch('/api/rpc2',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'common:getNodes'})}).then(r=>r.json()),
    fetch('/api/rpc2',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:2,method:'common:getNodesLatestStatus'})}).then(r=>r.json())
  ]);
  const nodes=Object.values(nRes.result||{});
  const stats=sRes.result||{};
  document.getElementById('meta').textContent=nodes.length+' 台节点 · 兼容 Komari RPC2';
  document.getElementById('grid').innerHTML=nodes.map(n=>{
    const st=stats[n.uuid]||{};
    const memPct=st.ram_total>0?(st.ram*100/st.ram_total).toFixed(1):'0.0';
    return '<div class="card"><div style="display:flex;justify-content:space-between;align-items:center"><strong>'+n.name+'</strong><span class="badge '+(st.online?'on':'off')+'">'+(st.online?'在线':'离线')+'</span></div><div class="row"><span>CPU</span><span>'+(st.cpu||0).toFixed(1)+'%%</span></div><div class="row"><span>内存</span><span>'+memPct+'%%</span></div><div class="row"><span>负载</span><span>'+(st.load||0).toFixed(2)+'</span></div></div>';
  }).join('')||'<div style="color:#64748b">暂无公开节点</div>';
}
load();setInterval(load,5000);
</script></body></html>`, siteTitle, siteTitle)
}
