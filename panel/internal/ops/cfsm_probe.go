package ops

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

//go:embed all:cfsm_luminaplus
var embeddedLuminaPlusFS embed.FS

//go:embed all:cfsm_assets
var embeddedCFSMAssetsFS embed.FS

const (
	builtinCFSMThemeID        = "luminaplus"
	builtinCFSMThemeName      = "LuminaPlus"
	builtinCFSMThemeVersion   = "1.2.22"
	builtinCFSMThemeAuthor    = "volcano-1025"
	builtinCFSMThemeSourceURL = "https://github.com/volcano-1025/CFSM-Theme-LuminaPlus/tree/6c9c78e314b887a9b9a1907017594c9c1f601a2c"

	settingProbeThemeURL      = "probe_theme_url"
	settingProbeThemeName     = "probe_theme_name"
	settingCFSMThemeOptions   = "cfsm_theme_options"
	settingCFSMThemeStoreURL  = "cfsm_theme_store_url"
	defaultCFSMThemeStoreURL  = "https://raw.githubusercontent.com/huilang-me/CFSM-Theme-Store/refs/heads/main/themes.json"
	cfsmProtocolVersion       = "2.8.8"
	cfsmOnlineThresholdMs     = 300_000
	cfsmLatencyWindowHours    = 2
	cfsmLatencyWindowPoints   = 20
	cfsmDefaultLongHistoryPts = 120
)

var (
	cfsmWSServerIDRe    = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
	cfsmAssetUrlRe      = regexp.MustCompile(`(?i)\b(src|href)=(["'])\.?/?assets/`)
	cfsmTitleTagRe      = regexp.MustCompile(`(?is)<title>.*?</title>`)
	cfsmGitHubTreeRe    = regexp.MustCompile(`^/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/tree/([A-Za-z0-9._-]+)(?:/(.*))?$`)
	cfsmGitHubRepoRe    = regexp.MustCompile(`^/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/?$`)
	cfsmCommitSHARe     = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	cfsmFlagCodeRe      = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]{2,3})?$`)
	cfsmSlotOrderKeys   = []string{"ct", "cu", "cm", "bd", "node_1", "node_2", "node_3", "node_4"}
	cfsmThemeHTTPClient = &http.Client{Timeout: 15 * time.Second}
)

// CFSMMarketTheme represents one theme entry from CFSM-Theme-Store/themes.json.
type CFSMMarketTheme struct {
	ID          string   `json:"id"`
	Short       string   `json:"short"`
	Name        string   `json:"name"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Author      string   `json:"author"`
	URL         string   `json:"url"`
	Branch      string   `json:"branch"`
	TreeURL     string   `json:"tree_url"`
	Cover       string   `json:"cover"`
	Preview     string   `json:"preview"`
	Tags        []string `json:"tags,omitempty"`
	Stars       int      `json:"stars,omitempty"`
}

// CFSMThemeMarketResponse is returned by GET /api/v1/probe/themes/market.
type CFSMThemeMarketResponse struct {
	Schema    int               `json:"schema"`
	SourceURL string            `json:"source_url"`
	Themes    []CFSMMarketTheme `json:"themes"`
}

// ProbeThemesListResponse is returned by GET /api/v1/probe/themes.
type ProbeThemesListResponse struct {
	ActiveTheme    string         `json:"active_theme"`
	ActiveThemeURL string         `json:"active_theme_url"`
	BuiltinURL     string         `json:"builtin_url"`
	IsBuiltin      bool           `json:"is_builtin"`
	ProbeURL       string         `json:"probe_url"`
	MarketURL      string         `json:"market_url"`
	ThemeOptions   map[string]any `json:"theme_options"`
}

// CFSMThemeCommit represents one GitHub commit entry for a CFSM theme repo/branch.
type CFSMThemeCommit struct {
	CommitID    string `json:"commit_id"`
	ShortSHA    string `json:"short_sha"`
	ReleaseDate string `json:"release_date"`
	Message     string `json:"message"`
	TreeURL     string `json:"tree_url"`
}

const (
	cfsmPreviewCookieName    = "cfsm_theme_preview"
	cfsmCommitCacheTTL       = 5 * time.Minute
	cfsmThemeBranchCacheTTL  = 15 * time.Minute
	cfsmThemeCommitCacheTTL  = 24 * time.Hour
)

type cfsmCommitCacheEntry struct {
	commits   []CFSMThemeCommit
	fetchedAt time.Time
}

type cfsmThemeCacheEntry struct {
	body        []byte
	contentType string
	fetchedAt   time.Time
}

var (
	cfsmCommitCacheMu sync.RWMutex
	cfsmCommitCache   = make(map[string]cfsmCommitCacheEntry)
	cfsmThemeCacheMu  sync.RWMutex
	cfsmThemeCache    = make(map[string]cfsmThemeCacheEntry)
)

func resolveCFSMI18nText(raw json.RawMessage, fallback string) string {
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
		for _, k := range []string{"zh-CN", "zh", "zh-TW", "en"} {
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

// GetActiveProbeThemeURL returns the configured online GitHub tree URL, or "" for built-in LuminaPlus.
func (s *Service) GetActiveProbeThemeURL(ctx context.Context) string {
	raw := s.getSystemSetting(ctx, settingProbeThemeURL)
	if raw == "" {
		return ""
	}
	norm, _, _, _, ok := parseCFSMThemeTreeURL(raw)
	if !ok {
		return ""
	}
	return norm
}

// GetActiveProbeTheme returns the display name of the active theme ("luminaplus" when built-in).
func (s *Service) GetActiveProbeTheme(ctx context.Context) string {
	activeURL := s.GetActiveProbeThemeURL(ctx)
	if activeURL == "" {
		return builtinCFSMThemeID
	}
	if name := s.getSystemSetting(ctx, settingProbeThemeName); name != "" {
		return name
	}
	_, _, label, _, ok := parseCFSMThemeTreeURL(activeURL)
	if ok && label != "" {
		return label
	}
	return builtinCFSMThemeID
}

// GetCFSMThemeOptions returns persisted CFSM theme_options JSON object.
func (s *Service) GetCFSMThemeOptions(ctx context.Context) map[string]any {
	raw := s.getSystemSetting(ctx, settingCFSMThemeOptions)
	if raw == "" {
		return map[string]any{}
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return map[string]any{}
	}
	return out
}

// SaveCFSMThemeOptions persists the CFSM theme_options JSON object.
func (s *Service) SaveCFSMThemeOptions(ctx context.Context, opts map[string]any) (map[string]any, error) {
	if opts == nil {
		opts = map[string]any{}
	}
	raw, err := json.Marshal(opts)
	if err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalidThemeOptionsFormat")
	}
	if err := s.putSystemSetting(ctx, settingCFSMThemeOptions, string(raw)); err != nil {
		return nil, err
	}
	return opts, nil
}

// GetProbeThemeMarketURL returns the configured CFSM Theme Store URL.
func (s *Service) GetProbeThemeMarketURL(ctx context.Context) string {
	u := s.getSystemSetting(ctx, settingCFSMThemeStoreURL)
	if u == "" {
		return defaultCFSMThemeStoreURL
	}
	return u
}

// SetProbeThemeMarketURL updates the CFSM Theme Store JSON URL.
func (s *Service) SetProbeThemeMarketURL(ctx context.Context, rawURL string) (string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		rawURL = defaultCFSMThemeStoreURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, "主题商店地址必须是合法的 http/https URL").WithField("url")
	}
	if err := s.putSystemSetting(ctx, settingCFSMThemeStoreURL, rawURL); err != nil {
		return "", err
	}
	return rawURL, nil
}

// FetchCFSMThemeMarket fetches and parses CFSM-Theme-Store/themes.json.
func (s *Service) FetchCFSMThemeMarket(ctx context.Context, overrideURL string) (*CFSMThemeMarketResponse, error) {
	src := strings.TrimSpace(overrideURL)
	if src == "" {
		src = s.GetProbeThemeMarketURL(ctx)
	}
	parsed, err := url.Parse(src)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "主题商店地址无效")
	}
	client := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Lite-Plus-Next-CFSM/2.0")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("拉取 CFSM 主题商店失败: %v", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("CFSM 主题商店返回 HTTP %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var payload struct {
		Schema int `json:"schema"`
		Themes []struct {
			ID          string          `json:"id"`
			Title       json.RawMessage `json:"title"`
			Description json.RawMessage `json:"description"`
			Cover       string          `json:"cover"`
			Tags        []string        `json:"tags"`
			URL         string          `json:"url"`
			Branch      string          `json:"branch"`
			Author      string          `json:"author"`
			Stars       int             `json:"stars"`
		} `json:"themes"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("解析 CFSM 主题商店 JSON 失败: %v", err))
	}
	out := &CFSMThemeMarketResponse{
		Schema:    payload.Schema,
		SourceURL: src,
		Themes:    make([]CFSMMarketTheme, 0, len(payload.Themes)),
	}
	for _, t := range payload.Themes {
		id := strings.TrimSpace(t.ID)
		if id == "" {
			continue
		}
		branch := strings.TrimSpace(t.Branch)
		if branch == "" {
			branch = "main"
		}
		repoURL := strings.TrimRight(strings.TrimSpace(t.URL), "/")
		treeURL := repoURL
		if repoURL != "" && !strings.Contains(repoURL, "/tree/") {
			treeURL = repoURL + "/tree/" + branch
		}
		title := resolveCFSMI18nText(t.Title, id)
		out.Themes = append(out.Themes, CFSMMarketTheme{
			ID:          id,
			Short:       id,
			Name:        title,
			Title:       title,
			Description: resolveCFSMI18nText(t.Description, ""),
			Author:      strings.TrimSpace(t.Author),
			URL:         repoURL,
			Branch:      branch,
			TreeURL:     treeURL,
			Cover:       strings.TrimSpace(t.Cover),
			Preview:     strings.TrimSpace(t.Cover),
			Tags:        t.Tags,
			Stars:       t.Stars,
		})
	}
	return out, nil
}

// ListProbeThemes returns the active online theme_url state and theme options.
func (s *Service) ListProbeThemes(ctx context.Context) (*ProbeThemesListResponse, error) {
	activeURL := s.GetActiveProbeThemeURL(ctx)
	activeName := s.GetActiveProbeTheme(ctx)
	return &ProbeThemesListResponse{
		ActiveTheme:    activeName,
		ActiveThemeURL: activeURL,
		BuiltinURL:     builtinCFSMThemeSourceURL,
		IsBuiltin:      activeURL == "",
		ProbeURL:       "/",
		MarketURL:      s.GetProbeThemeMarketURL(ctx),
		ThemeOptions:   s.GetCFSMThemeOptions(ctx),
	}, nil
}

// FetchCFSMThemeCommits fetches recent commits (up to 10) for a CFSM theme GitHub repo & branch.
func (s *Service) FetchCFSMThemeCommits(ctx context.Context, rawRepoURL, branch string) ([]CFSMThemeCommit, error) {
	rawRepoURL = strings.TrimSpace(rawRepoURL)
	parsed, err := url.Parse(rawRepoURL)
	if err != nil || parsed.Scheme != "https" || !strings.EqualFold(parsed.Host, "github.com") {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "仅支持 https://github.com/<owner>/<repo> 地址")
	}
	var owner, repo string
	if m := cfsmGitHubTreeRe.FindStringSubmatch(parsed.Path); len(m) >= 4 {
		owner, repo = m[1], m[2]
		if strings.TrimSpace(branch) == "" {
			branch = m[3]
		}
	} else if m := cfsmGitHubRepoRe.FindStringSubmatch(parsed.Path); len(m) == 3 {
		owner, repo = m[1], strings.TrimSuffix(m[2], ".git")
	} else {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "无法解析 GitHub 仓库路径")
	}
	branch = strings.TrimSpace(branch)
	if branch == "" {
		branch = "main"
	}
	cacheKey := strings.ToLower(owner + "/" + repo + "@" + branch)
	cfsmCommitCacheMu.RLock()
	if entry, ok := cfsmCommitCache[cacheKey]; ok && time.Since(entry.fetchedAt) < cfsmCommitCacheTTL {
		cfsmCommitCacheMu.RUnlock()
		return entry.commits, nil
	}
	cfsmCommitCacheMu.RUnlock()

	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/commits?sha=%s&per_page=10",
		url.PathEscape(owner), url.PathEscape(repo), url.QueryEscape(branch))
	client := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Lite-Plus-Next-CFSM/2.0")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("加载 GitHub 版本列表失败: %v", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("GitHub API 返回 HTTP %d（可能触发频率限制，请稍后重试）", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	var rawCommits []struct {
		SHA    string `json:"sha"`
		Commit struct {
			Message   string `json:"message"`
			Committer struct {
				Date string `json:"date"`
			} `json:"committer"`
			Author struct {
				Date string `json:"date"`
			} `json:"author"`
		} `json:"commit"`
	}
	if err := json.Unmarshal(body, &rawCommits); err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("解析 GitHub 提交列表失败: %v", err))
	}
	commits := make([]CFSMThemeCommit, 0, len(rawCommits))
	for _, c := range rawCommits {
		sha := strings.TrimSpace(c.SHA)
		if len(sha) < 7 {
			continue
		}
		dateRaw := strings.TrimSpace(c.Commit.Committer.Date)
		if dateRaw == "" {
			dateRaw = strings.TrimSpace(c.Commit.Author.Date)
		}
		dateOnly := dateRaw
		if len(dateOnly) >= 10 {
			dateOnly = dateOnly[:10]
		}
		msg := strings.TrimSpace(c.Commit.Message)
		if nl := strings.IndexByte(msg, '\n'); nl >= 0 {
			msg = strings.TrimSpace(msg[:nl])
		}
		commits = append(commits, CFSMThemeCommit{
			CommitID:    sha,
			ShortSHA:    sha[:7],
			ReleaseDate: dateOnly,
			Message:     msg,
			TreeURL:     fmt.Sprintf("https://github.com/%s/%s/tree/%s", owner, repo, sha),
		})
	}
	cfsmCommitCacheMu.Lock()
	cfsmCommitCache[cacheKey] = cfsmCommitCacheEntry{commits: commits, fetchedAt: time.Now()}
	cfsmCommitCacheMu.Unlock()
	return commits, nil
}

func (s *Service) handleGetProbeThemeCommits(w http.ResponseWriter, r *http.Request) {
	commits, err := s.FetchCFSMThemeCommits(r.Context(), r.URL.Query().Get("url"), r.URL.Query().Get("branch"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"commits": commits})
}

// SetActiveProbeThemeURL configures an online GitHub CFSM theme URL (or clears to built-in LuminaPlus).
// It validates the URL format and confirms `<rawBase>/index.html` is reachable before persisting.
func (s *Service) SetActiveProbeThemeURL(ctx context.Context, rawURL, name string) (string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" || strings.EqualFold(rawURL, builtinCFSMThemeID) || strings.EqualFold(rawURL, "default") {
		if err := s.putSystemSetting(ctx, settingProbeThemeURL, ""); err != nil {
			return "", err
		}
		_ = s.putSystemSetting(ctx, settingProbeThemeName, "")
		return "", nil
	}

	norm, rawBase, label, isCommit, ok := parseCFSMThemeTreeURL(rawURL)
	if !ok {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, "主题地址必须是合法的 GitHub 目录地址（格式：https://github.com/<owner>/<repo>/tree/<commit或分支>）").WithField("theme_url")
	}

	body, _, status := fetchCFSMThemeRaw(ctx, rawBase+"/index.html", "text/html; charset=utf-8", isCommit)
	if status != http.StatusOK || len(bytes.TrimSpace(body)) == 0 {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("无法拉取该主题的 index.html（HTTP %d），请确认所选分支或 commit 包含构建产物", status)).WithField("theme_url")
	}

	if err := s.putSystemSetting(ctx, settingProbeThemeURL, norm); err != nil {
		return "", err
	}
	displayName := strings.TrimSpace(name)
	if displayName == "" {
		displayName = label
	}
	_ = s.putSystemSetting(ctx, settingProbeThemeName, displayName)
	return norm, nil
}

// ── Admin HTTP Handlers for CFSM Theme Management ────────────────────────────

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

func (s *Service) handleListProbeThemes(w http.ResponseWriter, r *http.Request) {
	res, err := s.ListProbeThemes(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleGetProbeThemeMarket(w http.ResponseWriter, r *http.Request) {
	res, err := s.FetchCFSMThemeMarket(r.Context(), r.URL.Query().Get("url"))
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

func (s *Service) handleSetActiveProbeTheme(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ThemeURL string `json:"theme_url"`
		URL      string `json:"url"`
		Short    string `json:"short"`
		Name     string `json:"name"`
	}
	if err := decodeThemeJSON(r, &req); err != nil {
		apierr.WriteError(w, err)
		return
	}
	target := strings.TrimSpace(req.ThemeURL)
	if target == "" {
		target = strings.TrimSpace(req.URL)
	}
	if target == "" && strings.TrimSpace(req.Short) != "" {
		target = strings.TrimSpace(req.Short)
	}
	savedURL, err := s.SetActiveProbeThemeURL(r.Context(), target, req.Name)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.triggerPublicProbeMetaSyncAsync()
	auditTarget := savedURL
	if auditTarget == "" {
		auditTarget = builtinCFSMThemeID
	}
	s.recordAudit(r, "probe.theme.activate", "probe_theme", auditTarget, "ok", map[string]any{"theme_url": savedURL})
	res, err := s.ListProbeThemes(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleUpdateProbeThemeSettings(w http.ResponseWriter, r *http.Request) {
	var settings map[string]any
	if err := decodeThemeJSON(r, &settings); err != nil {
		apierr.WriteError(w, err)
		return
	}
	saved, err := s.SaveCFSMThemeOptions(r.Context(), settings)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.triggerPublicProbeMetaSyncAsync()
	s.recordAudit(r, "probe.theme.settings", "probe_theme", s.GetActiveProbeTheme(r.Context()), "ok", nil)
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"theme_options": saved, "settings": saved})
}

// ── CF-Server-Monitor (CFSM) Public APIs & Real-Time WebSocket ───────────────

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

func (s *Service) hasValidSession(r *http.Request) bool {
	return s.currentAdminSession(r) != nil
}

func (s *Service) isPanelInstalled(ctx context.Context) bool {
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM admins`).Scan(&count); err != nil {
		return false
	}
	return count > 0
}

type cfsmLatencySlotMap struct {
	slotToTarget map[string]string
	targetToSlot map[string]string
	slotNames    map[string]string
}

func (s *Service) resolveCFSMLatencySlots(ctx context.Context) cfsmLatencySlotMap {
	res := cfsmLatencySlotMap{
		slotToTarget: make(map[string]string),
		targetToSlot: make(map[string]string),
		slotNames: map[string]string{
			"ct":     "电信",
			"cu":     "联通",
			"cm":     "移动",
			"bd":     "BGP",
			"node_1": "Node 1",
			"node_2": "Node 2",
			"node_3": "Node 3",
			"node_4": "Node 4",
		},
	}
	targets, err := s.ListMonitorTargets(ctx, "latency")
	if err != nil || len(targets) == 0 {
		return res
	}
	var unassigned []MonitorTarget
	assign := func(slot string, t MonitorTarget) bool {
		if _, used := res.slotToTarget[slot]; used {
			return false
		}
		res.slotToTarget[slot] = t.ID
		res.targetToSlot[t.ID] = slot
		if strings.TrimSpace(t.Name) != "" {
			res.slotNames[slot] = strings.TrimSpace(t.Name)
		}
		return true
	}
	for _, t := range targets {
		lower := strings.ToLower(t.Name + " " + t.ISP + " " + t.Target)
		matched := false
		switch {
		case strings.Contains(lower, "电信") || strings.Contains(lower, "telecom") || strings.Contains(lower, "-ct-") || strings.EqualFold(t.ISP, "ct"):
			matched = assign("ct", t)
		case strings.Contains(lower, "联通") || strings.Contains(lower, "unicom") || strings.Contains(lower, "-cu-") || strings.EqualFold(t.ISP, "cu"):
			matched = assign("cu", t)
		case strings.Contains(lower, "移动") || strings.Contains(lower, "mobile") || strings.Contains(lower, "-cm-") || strings.EqualFold(t.ISP, "cm"):
			matched = assign("cm", t)
		case strings.Contains(lower, "bgp") || strings.Contains(lower, "教育") || strings.Contains(lower, "cernet"):
			matched = assign("bd", t)
		}
		if !matched {
			unassigned = append(unassigned, t)
		}
	}
	for _, t := range unassigned {
		for _, slot := range cfsmSlotOrderKeys {
			if assign(slot, t) {
				break
			}
		}
	}
	return res
}

func cfsmCurrencySymbol(code string) string {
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
		return "¥JPY"
	case "HKD":
		return "HK$"
	case "AUD":
		return "A$"
	case "CAD":
		return "C$"
	case "SGD":
		return "S$"
	default:
		if code == "" {
			return "¥"
		}
		return code
	}
}

func cfsmBillingCycle(days int) string {
	switch {
	case days <= 0:
		return "month"
	case days <= 35:
		return "month"
	case days <= 100:
		return "quarter"
	case days <= 200:
		return "half_year"
	case days <= 400:
		return "year"
	case days <= 760:
		return "two_years"
	case days <= 1150:
		return "three_years"
	case days <= 1500:
		return "four_years"
	default:
		return "five_years"
	}
}

func cfsmTrafficCalcType(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "up", "ul":
		return "ul"
	case "down", "dl":
		return "dl"
	case "max":
		return "max"
	default:
		return "total"
	}
}

func bytesToMiB(b uint64) float64 {
	return math.Round(float64(b)/1048576.0*100) / 100
}

func cfsmFormatDateOnly(raw *string) string {
	if raw == nil || strings.TrimSpace(*raw) == "" {
		return ""
	}
	s := strings.TrimSpace(*raw)
	if len(s) >= 10 && s[4] == '-' && s[7] == '-' {
		return s[:10]
	}
	if t, err := db.ParseUTC(s); err == nil {
		return t.UTC().Format("2006-01-02")
	}
	return s
}

func cfsmCleanRegionCode(region string) string {
	r := strings.TrimSpace(region)
	if r == "" {
		return ""
	}
	// Strip leading flag emoji if stored like "🇺🇸 US"
	parts := strings.Fields(r)
	for _, p := range parts {
		up := strings.ToUpper(p)
		if len(up) == 2 && up[0] >= 'A' && up[0] <= 'Z' && up[1] >= 'A' && up[1] <= 'Z' {
			return up
		}
	}
	up := strings.ToUpper(r)
	if len(up) >= 2 && up[0] >= 'A' && up[0] <= 'Z' && up[1] >= 'A' && up[1] <= 'Z' {
		return up[:2]
	}
	return ""
}

func (s *Service) buildCFSMServerObject(ctx context.Context, srv Server, slots cfsmLatencySlotMap, includeLatencyWindow bool) (map[string]any, map[string]any, bool) {
	now := s.now().UTC()
	nowMs := now.UnixMilli()

	var (
		cpuPct          float64
		loadAvg         = "0.00 0.00 0.00"
		netInSpeed      uint64
		netOutSpeed     uint64
		netRx           uint64
		netTx           uint64
		processes       int
		tcpConn         int
		udpConn         int
		ramTotalMiB     float64
		ramUsedMiB      float64
		swapTotalMiB    float64
		swapUsedMiB     float64
		diskTotalMiB    float64
		diskUsedMiB     float64
		cpuCores        int
		cpuInfo         string
		gpuInfoJSON     = "[]"
		arch            string
		osName          string
		agentVersion    string
		bootTimeStr     string
		lastUpdatedMs   int64
		isOnline        = srv.Online
		latestReport    map[string]any
		pingWindowPts   = make([]map[string]any, 0)
		lossWindowPts   = make([]map[string]any, 0)
		latestPingSlots = make(map[string]float64)
		latestLossSlots = make(map[string]float64)
	)

	if srv.LastSeenAt != nil {
		if t, err := db.ParseUTC(*srv.LastSeenAt); err == nil {
			lastUpdatedMs = t.UnixMilli()
		}
	}

	s.mu.RLock()
	if nt, ok := s.telemetry[srv.UUID]; ok {
		if nt.latest != nil {
			m := nt.latest.Metrics
			tsMs := nt.latest.Timestamp.UTC().UnixMilli()
			lastUpdatedMs = tsMs
			isOnline = srv.Online || (nowMs-tsMs) < cfsmOnlineThresholdMs
			cpuPct = math.Round(m.CPUUsage*100) / 100
			loadAvg = fmt.Sprintf("%.2f %.2f %.2f", m.Load1, m.Load5, m.Load15)
			netInSpeed = m.NetInRate
			netOutSpeed = m.NetOutRate
			netRx = m.NetInTotal
			netTx = m.NetOutTotal
			processes = m.Processes
			tcpConn = m.TCPConns
			udpConn = m.UDPConns
			ramTotalMiB = bytesToMiB(m.MemTotal)
			ramUsedMiB = bytesToMiB(m.MemUsed)
			swapTotalMiB = bytesToMiB(m.SwapTotal)
			swapUsedMiB = bytesToMiB(m.SwapUsed)
			diskTotalMiB = bytesToMiB(m.DiskTotal)
			diskUsedMiB = bytesToMiB(m.DiskUsed)
			cpuCores = m.CPUCores
			cpuInfo = m.CPUModel
			arch = m.Arch
			osName = m.OS
			agentVersion = m.AgentVersion
			if m.UptimeSec > 0 {
				bootMs := nt.latest.Timestamp.UTC().Add(-time.Duration(m.UptimeSec) * time.Second).UnixMilli()
				bootTimeStr = strconv.FormatInt(bootMs, 10)
			}
			if len(m.GPUs) > 0 {
				gpus := make([]map[string]any, 0, len(m.GPUs))
				for idx, g := range m.GPUs {
					gpus = append(gpus, map[string]any{
						"id":   strconv.Itoa(idx),
						"name": g.Name,
						"info": math.Round(g.UtilPercent*10) / 10,
					})
				}
				if b, err := json.Marshal(gpus); err == nil {
					gpuInfoJSON = string(b)
				}
			}
			// Build recent samples replay package for smooth LuminaPlus real-time sparklines
			samples := make([]map[string]any, 0, 8)
			rawStart := 0
			if len(nt.raw) > 8 {
				rawStart = len(nt.raw) - 8
			}
			for _, smp := range nt.raw[rawStart:] {
				sm := smp.Metrics
				samples = append(samples, map[string]any{
					"ts": smp.Timestamp.UTC().UnixMilli(),
					"data": map[string]any{
						"cpu":           math.Round(sm.CPUUsage*100) / 100,
						"ram_total":     bytesToMiB(sm.MemTotal),
						"ram_used":      bytesToMiB(sm.MemUsed),
						"swap_total":    bytesToMiB(sm.SwapTotal),
						"swap_used":     bytesToMiB(sm.SwapUsed),
						"disk_total":    bytesToMiB(sm.DiskTotal),
						"disk_used":     bytesToMiB(sm.DiskUsed),
						"net_in_speed":  sm.NetInRate,
						"net_out_speed": sm.NetOutRate,
						"load_avg":      fmt.Sprintf("%.2f %.2f %.2f", sm.Load1, sm.Load5, sm.Load15),
						"processes":     sm.Processes,
						"tcp_conn":      sm.TCPConns,
						"udp_conn":      sm.UDPConns,
					},
				})
			}
			if len(samples) > 0 {
				latestReport = map[string]any{
					"serverId":    srv.UUID,
					"reportTs":    tsMs,
					"reportAgeMs": maxInt64(0, nowMs-tsMs),
					"samples":     samples,
				}
			}
		}

		// Latest per-slot ping/loss + 2h latency window
		cutoff2h := now.Add(-time.Duration(cfsmLatencyWindowHours) * time.Hour)
		type windowBucket struct {
			ts   int64
			ping map[string]any
			loss map[string]any
		}
		bucketMap := make(map[int64]*windowBucket)

		for slot, tid := range slots.slotToTarget {
			pts := nt.pingSamples[tid]
			if len(pts) == 0 {
				continue
			}
			lastPt := pts[len(pts)-1]
			if lastPt.lossPct >= 100 || lastPt.rttMs <= 0 {
				latestPingSlots[slot] = -1
			} else {
				latestPingSlots[slot] = math.Round(lastPt.rttMs*10) / 10
			}
			latestLossSlots[slot] = math.Round(lastPt.lossPct*10) / 10

			if includeLatencyWindow && (slot == "ct" || slot == "cu" || slot == "cm" || slot == "bd") {
				// Group into 6-minute buckets (2h / 20 points = 6m)
				for _, pt := range pts {
					if pt.ts.Before(cutoff2h) {
						continue
					}
					bKey := pt.ts.UTC().Truncate(6 * time.Minute).UnixMilli()
					wb, ok := bucketMap[bKey]
					if !ok {
						wb = &windowBucket{
							ts:   pt.ts.UTC().UnixMilli(),
							ping: map[string]any{"ts": pt.ts.UTC().UnixMilli()},
							loss: map[string]any{"ts": pt.ts.UTC().UnixMilli()},
						}
						bucketMap[bKey] = wb
					}
					if pt.ts.UTC().UnixMilli() > wb.ts {
						wb.ts = pt.ts.UTC().UnixMilli()
						wb.ping["ts"] = wb.ts
						wb.loss["ts"] = wb.ts
					}
					if pt.lossPct >= 100 || pt.rttMs <= 0 {
						wb.ping[slot] = nil
					} else {
						wb.ping[slot] = math.Round(pt.rttMs*10) / 10
					}
					wb.loss[slot] = math.Round(pt.lossPct*10) / 10
				}
			}
		}

		if includeLatencyWindow && len(bucketMap) > 0 {
			keys := make([]int64, 0, len(bucketMap))
			for k := range bucketMap {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
			if len(keys) > cfsmLatencyWindowPoints {
				keys = keys[len(keys)-cfsmLatencyWindowPoints:]
			}
			for _, k := range keys {
				pingWindowPts = append(pingWindowPts, bucketMap[k].ping)
				lossWindowPts = append(lossWindowPts, bucketMap[k].loss)
			}
		}
	}
	s.mu.RUnlock()

	// Monthly traffic (reflecting calibration!)
	var netRxMonthly, netTxMonthly int64
	if tr, err := s.GetServerTraffic(ctx, srv.UUID); err == nil {
		netRxMonthly = tr.RawDownloadBytes
		netTxMonthly = tr.RawUploadBytes
		if tr.CalibrationDelta != 0 {
			switch srv.TrafficLimitType {
			case "up":
				netTxMonthly = tr.EffectiveBytes
			case "down":
				netRxMonthly = tr.EffectiveBytes
			default:
				// Adjust download side so net_rx_monthly + net_tx_monthly == EffectiveBytes
				netRxMonthly = maxInt64(0, tr.EffectiveBytes-netTxMonthly)
			}
		}
	}

	priceStr := ""
	if srv.BillingPriceMicros > 0 {
		priceStr = fmt.Sprintf("%.2f", float64(srv.BillingPriceMicros)/1_000_000.0)
	}
	trafficLimitStr := ""
	if srv.TrafficLimitBytes > 0 {
		gb := float64(srv.TrafficLimitBytes) / (1024.0 * 1024.0 * 1024.0)
		trafficLimitStr = strconv.FormatFloat(math.Round(gb*100)/100, 'f', -1, 64)
	}

	ipV4Flag := "0"
	if strings.TrimSpace(srv.IPv4) != "" {
		ipV4Flag = "1"
	}
	ipV6Flag := "0"
	if strings.TrimSpace(srv.IPv6) != "" {
		ipV6Flag = "1"
	}
	autoRenewStr := "0"
	if srv.AutoRenewal {
		autoRenewStr = "1"
	}
	hiddenStr := "0"
	if srv.Hidden {
		hiddenStr = "1"
	}

	obj := map[string]any{
		"id":                  srv.UUID,
		"name":                srv.Name,
		"server_group":        "",
		"tags":                srv.Tags,
		"price":               priceStr,
		"billing_cycle":       cfsmBillingCycle(srv.BillingCycleDays),
		"auto_renewal":        autoRenewStr,
		"currency":            cfsmCurrencySymbol(srv.BillingCurrency),
		"expire_date":         cfsmFormatDateOnly(srv.BillingExpiredAt),
		"traffic_limit":       trafficLimitStr,
		"traffic_calc_type":   cfsmTrafficCalcType(srv.TrafficLimitType),
		"reset_day":           srv.TrafficResetDay,
		"report_interval":     60,
		"wss_report_interval": 2,
		"is_hidden":           hiddenStr,
		"sort_order":          srv.Weight,
		"cpu":                 cpuPct,
		"load_avg":            loadAvg,
		"net_in_speed":        netInSpeed,
		"net_out_speed":       netOutSpeed,
		"net_rx":              netRx,
		"net_tx":              netTx,
		"net_rx_monthly":      netRxMonthly,
		"net_tx_monthly":      netTxMonthly,
		"processes":           processes,
		"tcp_conn":            tcpConn,
		"udp_conn":            udpConn,
		"ram_total":           ramTotalMiB,
		"ram_used":            ramUsedMiB,
		"swap_total":          swapTotalMiB,
		"swap_used":           swapUsedMiB,
		"disk_total":          diskTotalMiB,
		"disk_used":           diskUsedMiB,
		"cpu_cores":           cpuCores,
		"cpu_info":            cpuInfo,
		"gpu_info":            gpuInfoJSON,
		"arch":                arch,
		"os":                  osName,
		"kernel_version":      "",
		"region":              cfsmCleanRegionCode(srv.EffectiveRegion),
		"ip_v4":               ipV4Flag,
		"ip_v6":               ipV6Flag,
		"boot_time":           bootTimeStr,
		"agent_version":       agentVersion,
		"last_updated":        lastUpdatedMs,
		"timestamp":           lastUpdatedMs,
		"is_online":           isOnline,
	}

	for _, slot := range cfsmSlotOrderKeys {
		if _, configured := slots.slotToTarget[slot]; !configured {
			obj["ping_"+slot] = false
			obj["loss_"+slot] = false
			continue
		}
		if v, ok := latestPingSlots[slot]; ok {
			if v < 0 {
				obj["ping_"+slot] = nil
			} else {
				obj["ping_"+slot] = v
			}
			obj["loss_"+slot] = latestLossSlots[slot]
		} else {
			obj["ping_"+slot] = nil
			obj["loss_"+slot] = nil
		}
	}

	if includeLatencyWindow {
		obj["ping"] = pingWindowPts
		obj["loss"] = lossWindowPts
	}

	return obj, latestReport, isOnline
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// GET /api/config
func (s *Service) handleCFSMConfig(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	siteTitle := s.getSystemSetting(ctx, "site_title")
	if siteTitle == "" {
		siteTitle = "Lite-Plus Next"
	}
	slots := s.resolveCFSMLatencySlots(ctx)
	authorized := s.hasValidSession(r)

	resp := map[string]any{
		"version":                     cfsmProtocolVersion,
		"is_public":                   true,
		"authorization":               authorized,
		"turnstile_enabled":           false,
		"turnstile_login_enabled":     false,
		"turnstile_site_key":          "",
		"custom_ct_name":              slots.slotNames["ct"],
		"custom_cu_name":              slots.slotNames["cu"],
		"custom_cm_name":              slots.slotNames["cm"],
		"custom_bd_name":              slots.slotNames["bd"],
		"node_1_name":                 slots.slotNames["node_1"],
		"node_2_name":                 slots.slotNames["node_2"],
		"node_3_name":                 slots.slotNames["node_3"],
		"node_4_name":                 slots.slotNames["node_4"],
		"site_title":                  siteTitle,
		"preferred_theme":             "auto",
		"default_language":            "auto",
		"theme_options":               s.GetCFSMThemeOptions(ctx),
		"verified":                    true,
		"turnstile_verified":          nil,
		"frontend_ws_timeout_minutes": 0,
		"long_history_points":         cfsmDefaultLongHistoryPts,
		"latency_window": map[string]any{
			"points": cfsmLatencyWindowPoints,
			"hours":  cfsmLatencyWindowHours,
		},
	}
	if authorized {
		resp["last_workers_version"] = cfsmProtocolVersion
		resp["last_agent_version"] = api.Version
	}
	w.Header().Set("Cache-Control", "no-store")
	apierr.WriteJSON(w, http.StatusOK, resp)
}

// POST /api/theme_options
func (s *Service) handleCFSMThemeOptions(w http.ResponseWriter, r *http.Request) {
	if !s.hasValidSession(r) {
		apierr.WriteJSON(w, http.StatusUnauthorized, map[string]any{"error": "Unauthorized", "code": 401})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		apierr.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": "invalidThemeOptionsFormat", "code": 400})
		return
	}
	var payload struct {
		ThemeOptions json.RawMessage `json:"theme_options"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		apierr.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": "invalidThemeOptionsFormat", "code": 400})
		return
	}
	trimmed := bytes.TrimSpace(payload.ThemeOptions)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		apierr.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": "invalidThemeOptionsFormat", "code": 400})
		return
	}
	var opts map[string]any
	if err := json.Unmarshal(trimmed, &opts); err != nil || opts == nil {
		apierr.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": "invalidThemeOptionsFormat", "code": 400})
		return
	}
	saved, err := s.SaveCFSMThemeOptions(r.Context(), opts)
	if err != nil {
		apierr.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error(), "code": 500})
		return
	}
	s.triggerPublicProbeMetaSyncAsync()
	s.recordAudit(r, "probe.theme.options", "probe_theme", s.GetActiveProbeTheme(r.Context()), "ok", nil)
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"success":       true,
		"theme_options": saved,
		"message":       "updateSuccess",
	})
}

// GET /api/servers
func (s *Service) handleCFSMServers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	servers, err := s.ListServers(ctx, "", "", "")
	if err != nil {
		apierr.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error(), "code": 500})
		return
	}
	canViewHidden := s.hasValidSession(r)
	slots := s.resolveCFSMLatencySlots(ctx)
	showThreeNet := len(slots.slotToTarget) > 0

	outServers := make([]map[string]any, 0, len(servers))
	latestUpdates := make([]map[string]any, 0, len(servers))
	regionStats := make(map[string]int)

	var (
		globalOnline   int
		globalSpeedIn  float64
		globalSpeedOut float64
		globalNetTx    float64
		globalNetRx    float64
	)

	for _, srv := range servers {
		if srv.Hidden && !canViewHidden {
			continue
		}
		obj, rep, isOnline := s.buildCFSMServerObject(ctx, srv, slots, showThreeNet)
		outServers = append(outServers, obj)
		if rep != nil {
			latestUpdates = append(latestUpdates, rep)
		}
		if isOnline {
			globalOnline++
			if v, ok := obj["net_in_speed"].(uint64); ok {
				globalSpeedIn += float64(v)
			}
			if v, ok := obj["net_out_speed"].(uint64); ok {
				globalSpeedOut += float64(v)
			}
		}
		if v, ok := obj["net_rx"].(uint64); ok {
			globalNetRx += float64(v)
		}
		if v, ok := obj["net_tx"].(uint64); ok {
			globalNetTx += float64(v)
		}
		if rc, _ := obj["region"].(string); rc != "" {
			regionStats[rc]++
		}
	}

	w.Header().Set("Cache-Control", "no-store")
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"servers":             outServers,
		"latestReportUpdates": latestUpdates,
		"stats": map[string]any{
			"total":          len(outServers),
			"online":         globalOnline,
			"offline":        len(outServers) - globalOnline,
			"globalSpeedIn":  globalSpeedIn,
			"globalSpeedOut": globalSpeedOut,
			"globalNetTx":    globalNetTx,
			"globalNetRx":    globalNetRx,
		},
		"regionStats": regionStats,
		"sysConfig": map[string]any{
			"show_price":             true,
			"show_expire":            true,
			"show_tf":                true,
			"show_three_net_details": showThreeNet,
			"custom_ct_name":         slots.slotNames["ct"],
			"custom_cu_name":         slots.slotNames["cu"],
			"custom_cm_name":         slots.slotNames["cm"],
			"custom_bd_name":         slots.slotNames["bd"],
			"node_1_name":            slots.slotNames["node_1"],
			"node_2_name":            slots.slotNames["node_2"],
			"node_3_name":            slots.slotNames["node_3"],
			"node_4_name":            slots.slotNames["node_4"],
			"display_mode":           "bar",
			"latency_window": map[string]any{
				"points": cfsmLatencyWindowPoints,
				"hours":  cfsmLatencyWindowHours,
			},
		},
	})
}

// GET /api/server?id=<uuid>
func (s *Service) handleCFSMServer(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		apierr.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": "Missing ID", "code": 400})
		return
	}
	ctx := r.Context()
	servers, err := s.ListServers(ctx, "", "", "")
	if err != nil {
		apierr.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error(), "code": 500})
		return
	}
	canViewHidden := s.hasValidSession(r)
	var target *Server
	for i := range servers {
		if servers[i].UUID == id {
			if servers[i].Hidden && !canViewHidden {
				break
			}
			target = &servers[i]
			break
		}
	}
	if target == nil {
		apierr.WriteJSON(w, http.StatusNotFound, map[string]any{"error": "Server not found", "code": 404})
		return
	}
	slots := s.resolveCFSMLatencySlots(ctx)
	obj, rep, _ := s.buildCFSMServerObject(ctx, *target, slots, false)
	if rep != nil {
		obj["latestReportUpdates"] = []map[string]any{rep}
	} else {
		obj["latestReportUpdates"] = []map[string]any{}
	}
	obj["sysConfig"] = map[string]any{
		"long_history_points": cfsmDefaultLongHistoryPts,
	}
	w.Header().Set("Cache-Control", "no-store")
	apierr.WriteJSON(w, http.StatusOK, obj)
}

// GET /api/history/all?id=<uuid>&hours=<number>
func (s *Service) handleCFSMHistoryAll(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		apierr.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": "Missing ID", "code": 400})
		return
	}
	hours := 24.0
	if hStr := strings.TrimSpace(r.URL.Query().Get("hours")); hStr != "" {
		if parsed, err := strconv.ParseFloat(hStr, 64); err == nil && parsed > 0 {
			hours = parsed
		}
	}
	if hours > 168 {
		hours = 168
	}
	if hours > 24 && !s.hasValidSession(r) {
		apierr.WriteJSON(w, http.StatusUnauthorized, map[string]any{"error": "Unauthorized", "code": 401})
		return
	}

	ctx := r.Context()
	slots := s.resolveCFSMLatencySlots(ctx)
	now := s.now().UTC()
	cutoff := now.Add(-time.Duration(hours * float64(time.Hour)))
	rows := make([]map[string]any, 0)

	s.mu.RLock()
	if nt, ok := s.telemetry[id]; ok {
		var (
			memTotalMiB  float64
			swapTotalMiB float64
			swapUsedMiB  float64
			diskTotalMiB float64
			diskUsedMiB  float64
			loadAvg      = "0.00 0.00 0.00"
			processes    int
			tcpConn      int
			udpConn      int
		)
		if nt.latest != nil {
			m := nt.latest.Metrics
			memTotalMiB = bytesToMiB(m.MemTotal)
			swapTotalMiB = bytesToMiB(m.SwapTotal)
			swapUsedMiB = bytesToMiB(m.SwapUsed)
			diskTotalMiB = bytesToMiB(m.DiskTotal)
			diskUsedMiB = bytesToMiB(m.DiskUsed)
			loadAvg = fmt.Sprintf("%.2f %.2f %.2f", m.Load1, m.Load5, m.Load15)
			processes = m.Processes
			tcpConn = m.TCPConns
			udpConn = m.UDPConns
		}

		// Helper to find closest ping sample within +/- 90s for a timestamp.
		attachPings := func(row map[string]any, ts time.Time) {
			for _, slot := range cfsmSlotOrderKeys {
				tid, configured := slots.slotToTarget[slot]
				if !configured {
					row["ping_"+slot] = false
					row["loss_"+slot] = false
					continue
				}
				pts := nt.pingSamples[tid]
				if len(pts) == 0 {
					row["ping_"+slot] = nil
					row["loss_"+slot] = nil
					continue
				}
				var best *pingMetricPoint
				bestDiff := 3 * time.Minute
				for i := range pts {
					diff := ts.Sub(pts[i].ts)
					if diff < 0 {
						diff = -diff
					}
					if diff <= bestDiff {
						bestDiff = diff
						best = &pts[i]
					}
				}
				if best == nil {
					row["ping_"+slot] = nil
					row["loss_"+slot] = nil
				} else {
					if best.lossPct >= 100 || best.rttMs <= 0 {
						row["ping_"+slot] = nil
					} else {
						row["ping_"+slot] = math.Round(best.rttMs*10) / 10
					}
					row["loss_"+slot] = math.Round(best.lossPct*10) / 10
				}
			}
		}

		if hours <= 0.25 && len(nt.raw) > 0 {
			for _, smp := range nt.raw {
				if smp.Timestamp.Before(cutoff) {
					continue
				}
				m := smp.Metrics
				row := map[string]any{
					"timestamp":     smp.Timestamp.UTC().UnixMilli(),
					"cpu":           math.Round(m.CPUUsage*100) / 100,
					"ram_total":     bytesToMiB(m.MemTotal),
					"ram_used":      bytesToMiB(m.MemUsed),
					"swap_total":    bytesToMiB(m.SwapTotal),
					"swap_used":     bytesToMiB(m.SwapUsed),
					"disk_total":    bytesToMiB(m.DiskTotal),
					"disk_used":     bytesToMiB(m.DiskUsed),
					"load_avg":      fmt.Sprintf("%.2f %.2f %.2f", m.Load1, m.Load5, m.Load15),
					"net_in_speed":  m.NetInRate,
					"net_out_speed": m.NetOutRate,
					"processes":     m.Processes,
					"tcp_conn":      m.TCPConns,
					"udp_conn":      m.UDPConns,
				}
				attachPings(row, smp.Timestamp)
				rows = append(rows, row)
			}
		} else {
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
				avgCPU := math.Round((b.CPUSum/float64(b.Count))*100) / 100
				avgMemPct := b.MemPctSum / float64(b.Count)
				ramUsed := math.Round(avgMemPct/100.0*memTotalMiB*100) / 100
				row := map[string]any{
					"timestamp":     b.BucketStart.UTC().UnixMilli(),
					"cpu":           avgCPU,
					"ram_total":     memTotalMiB,
					"ram_used":      ramUsed,
					"swap_total":    swapTotalMiB,
					"swap_used":     swapUsedMiB,
					"disk_total":    diskTotalMiB,
					"disk_used":     diskUsedMiB,
					"load_avg":      loadAvg,
					"net_in_speed":  b.NetInSum / uint64(b.Count),
					"net_out_speed": b.NetOutSum / uint64(b.Count),
					"processes":     processes,
					"tcp_conn":      tcpConn,
					"udp_conn":      udpConn,
				}
				attachPings(row, b.BucketStart)
				rows = append(rows, row)
			}
			// Always include latest point if within range
			if nt.latest != nil && !nt.latest.Timestamp.Before(cutoff) {
				tsMs := nt.latest.Timestamp.UTC().UnixMilli()
				if len(rows) == 0 || rows[len(rows)-1]["timestamp"] != tsMs {
					m := nt.latest.Metrics
					row := map[string]any{
						"timestamp":     tsMs,
						"cpu":           math.Round(m.CPUUsage*100) / 100,
						"ram_total":     bytesToMiB(m.MemTotal),
						"ram_used":      bytesToMiB(m.MemUsed),
						"swap_total":    bytesToMiB(m.SwapTotal),
						"swap_used":     bytesToMiB(m.SwapUsed),
						"disk_total":    bytesToMiB(m.DiskTotal),
						"disk_used":     bytesToMiB(m.DiskUsed),
						"load_avg":      fmt.Sprintf("%.2f %.2f %.2f", m.Load1, m.Load5, m.Load15),
						"net_in_speed":  m.NetInRate,
						"net_out_speed": m.NetOutRate,
						"processes":     m.Processes,
						"tcp_conn":      m.TCPConns,
						"udp_conn":      m.UDPConns,
					}
					attachPings(row, nt.latest.Timestamp)
					rows = append(rows, row)
				}
			}
		}
	}
	s.mu.RUnlock()

	// Downsample cleanly if exceeding cfsmDefaultLongHistoryPts
	if len(rows) > cfsmDefaultLongHistoryPts {
		step := float64(len(rows)-1) / float64(cfsmDefaultLongHistoryPts-1)
		sampled := make([]map[string]any, 0, cfsmDefaultLongHistoryPts)
		for i := 0; i < cfsmDefaultLongHistoryPts; i++ {
			idx := int(math.Round(float64(i) * step))
			if idx >= len(rows) {
				idx = len(rows) - 1
			}
			sampled = append(sampled, rows[idx])
		}
		rows = sampled
	}

	w.Header().Set("Cache-Control", "no-store")
	apierr.WriteJSON(w, http.StatusOK, rows)
}

// GET /api/ws?subscribe=<all|serverId>
func (s *Service) handleCFSMWebSocket(w http.ResponseWriter, r *http.Request) {
	subscribe := strings.TrimSpace(r.URL.Query().Get("subscribe"))
	if subscribe == "" {
		subscribe = "all"
	}
	if subscribe != "all" && !cfsmWSServerIDRe.MatchString(subscribe) {
		apierr.WriteJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid subscribe target", "code": 400})
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	defer conn.Close(websocket.StatusNormalClosure, "")

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	canViewHidden := s.hasValidSession(r)

	writeJSON := func(msg any) error {
		b, merr := json.Marshal(msg)
		if merr != nil {
			return merr
		}
		wctx, wcancel := context.WithTimeout(ctx, 5*time.Second)
		defer wcancel()
		return conn.Write(wctx, websocket.MessageText, b)
	}

	if err := writeJSON(map[string]any{
		"type":       "hello",
		"ts":         s.now().UTC().UnixMilli(),
		"subscribed": subscribe,
	}); err != nil {
		return
	}

	// Track active subscription IDs
	subIDsCh := make(chan []string, 4)
	var activeIDs []string
	if subscribe != "all" {
		activeIDs = []string{subscribe}
	}

	pushUpdates := func(ids []string) error {
		if len(ids) == 0 {
			return nil
		}
		idSet := make(map[string]struct{}, len(ids))
		for _, id := range ids {
			idSet[id] = struct{}{}
		}
		servers, serr := s.ListServers(ctx, "", "", "")
		if serr != nil {
			return nil
		}
		slots := s.resolveCFSMLatencySlots(ctx)
		nowMs := s.now().UTC().UnixMilli()
		updates := make([]map[string]any, 0, len(ids))
		for _, srv := range servers {
			if _, wanted := idSet[srv.UUID]; !wanted {
				continue
			}
			if srv.Hidden && !canViewHidden {
				continue
			}
			obj, _, _ := s.buildCFSMServerObject(ctx, srv, slots, false)
			tsMs, _ := obj["last_updated"].(int64)
			if tsMs <= 0 {
				tsMs = nowMs
			}
			updates = append(updates, map[string]any{
				"serverId": srv.UUID,
				"reportTs": tsMs,
				"samples": []map[string]any{
					{
						"ts":   tsMs,
						"data": obj,
					},
				},
			})
		}
		if len(updates) == 0 {
			return nil
		}
		return writeJSON(map[string]any{
			"type":    "batchUpdate",
			"ts":      nowMs,
			"updates": updates,
		})
	}

	// Reader goroutine handles client subscribe / ping messages
	readErrCh := make(chan error, 1)
	go func() {
		for {
			_, raw, rerr := conn.Read(ctx)
			if rerr != nil {
				readErrCh <- rerr
				return
			}
			var msg struct {
				Type  string   `json:"type"`
				Scope string   `json:"scope"`
				IDs   []string `json:"ids"`
				TS    int64    `json:"ts"`
			}
			if json.Unmarshal(raw, &msg) != nil {
				continue
			}
			switch msg.Type {
			case "ping":
				ts := msg.TS
				if ts <= 0 {
					ts = s.now().UTC().UnixMilli()
				}
				_ = writeJSON(map[string]any{"type": "pong", "ts": ts})
			case "subscribe":
				if msg.Scope != "" && msg.Scope != "all" {
					_ = conn.Close(websocket.StatusPolicyViolation, "invalid scope")
					readErrCh <- errors.New("invalid scope")
					return
				}
				if len(msg.IDs) > 500 {
					_ = conn.Close(websocket.StatusPolicyViolation, "too many ids")
					readErrCh <- errors.New("too many ids")
					return
				}
				clean := make([]string, 0, len(msg.IDs))
				for _, id := range msg.IDs {
					id = strings.TrimSpace(id)
					if !cfsmWSServerIDRe.MatchString(id) {
						_ = conn.Close(websocket.StatusPolicyViolation, "invalid server id")
						readErrCh <- errors.New("invalid server id")
						return
					}
					clean = append(clean, id)
				}
				_ = writeJSON(map[string]any{
					"type":       "subscribed",
					"ts":         s.now().UTC().UnixMilli(),
					"subscribed": "all",
					"count":      len(clean),
				})
				select {
				case subIDsCh <- clean:
				default:
				}
			}
		}
	}()

	// Immediate push for single-server subscription
	if len(activeIDs) > 0 {
		if err := pushUpdates(activeIDs); err != nil {
			return
		}
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-readErrCh:
			return
		case ids := <-subIDsCh:
			activeIDs = ids
			if err := pushUpdates(activeIDs); err != nil {
				return
			}
		case <-ticker.C:
			if err := pushUpdates(activeIDs); err != nil {
				return
			}
		}
	}
}

// ── Dynamic CFSM Theme & Asset Serving (/ , /assets/* , /flags/* , /os-icons/*) ─

func readEmbeddedLuminaPlusFile(relPath string) ([]byte, bool) {
	clean := strings.TrimPrefix(path.Clean("/"+relPath), "/")
	if clean == "" || strings.HasPrefix(clean, "..") {
		return nil, false
	}
	data, err := fs.ReadFile(embeddedLuminaPlusFS, "cfsm_luminaplus/"+clean)
	if err != nil {
		return nil, false
	}
	return data, true
}

func parseCFSMThemeTreeURL(raw string) (normalized, rawBase, label string, isCommit bool, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Contains(raw, "..") || strings.Contains(raw, "\\") {
		return "", "", "", false, false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || !strings.EqualFold(parsed.Host, "github.com") || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "", "", false, false
	}
	m := cfsmGitHubTreeRe.FindStringSubmatch(parsed.Path)
	if len(m) < 4 {
		return "", "", "", false, false
	}
	owner, repo, ref := m[1], m[2], m[3]
	sub := ""
	if len(m) >= 5 {
		sub = strings.Trim(m[4], "/")
		if strings.Contains(sub, "..") || strings.Contains(sub, "\\") {
			return "", "", "", false, false
		}
	}
	norm := fmt.Sprintf("https://github.com/%s/%s/tree/%s", owner, repo, ref)
	base := fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(ref))
	if sub != "" {
		norm += "/" + sub
		base += "/" + sub
	}
	shortRef := ref
	if len(shortRef) > 7 {
		shortRef = shortRef[:7]
	}
	return norm, base, repo + "@" + shortRef, cfsmCommitSHARe.MatchString(ref), true
}

func fetchCFSMThemeRaw(ctx context.Context, rawURL, fallbackCT string, isCommit bool) ([]byte, string, int) {
	ttl := cfsmThemeBranchCacheTTL
	if isCommit {
		ttl = cfsmThemeCommitCacheTTL
	}
	cfsmThemeCacheMu.RLock()
	if entry, ok := cfsmThemeCache[rawURL]; ok && time.Since(entry.fetchedAt) < ttl {
		cfsmThemeCacheMu.RUnlock()
		return entry.body, entry.contentType, http.StatusOK
	}
	cfsmThemeCacheMu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", http.StatusBadGateway
	}
	req.Header.Set("User-Agent", "Lite-Plus-Next-CFSM/2.0")
	resp, err := cfsmThemeHTTPClient.Do(req)
	if err != nil {
		return nil, "", http.StatusBadGateway
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", resp.StatusCode
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 20<<20))
	if err != nil {
		return nil, "", http.StatusBadGateway
	}
	ct := fallbackCT
	if ct == "" {
		ct = resp.Header.Get("Content-Type")
	}
	if ct == "" {
		ct = "application/octet-stream"
	}
	cfsmThemeCacheMu.Lock()
	if len(cfsmThemeCache) > 256 {
		cfsmThemeCache = make(map[string]cfsmThemeCacheEntry)
	}
	cfsmThemeCache[rawURL] = cfsmThemeCacheEntry{body: body, contentType: ct, fetchedAt: time.Now()}
	cfsmThemeCacheMu.Unlock()
	return body, ct, http.StatusOK
}

func sanitizeCFSMBgURL(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, `"'()<>\`+"\r\n") {
		return ""
	}
	if strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "data:image/") {
		return s
	}
	return ""
}

func buildCFSMBackgroundStyle(opts map[string]any) string {
	if len(opts) == 0 {
		return ""
	}
	desktop := sanitizeCFSMBgURL(opts["custom_bg"])
	mobile := sanitizeCFSMBgURL(opts["custom_bg_mobile"])
	if desktop == "" && mobile == "" {
		return ""
	}
	var rules strings.Builder
	effectiveMobile := ""
	if desktop != "" {
		fmt.Fprintf(&rules, `body{background-image:url('%s') !important;background-size:cover !important;background-attachment:fixed !important;background-position:center !important;background-repeat:no-repeat !important;}`, desktop)
		effectiveMobile = desktop
	}
	if mobile != "" {
		effectiveMobile = mobile
	}
	if effectiveMobile != "" {
		fmt.Fprintf(&rules, `@media (max-width: 767px){body{position:relative;min-height:100vh;background-image:none !important;background-color:transparent !important;background-attachment:scroll !important;}body::after{content:"";position:fixed;top:0;left:0;width:100%%;height:100vh;height:100lvh;pointer-events:none;z-index:-1;background-image:url('%s') !important;background-size:cover !important;background-position:center !important;background-repeat:no-repeat !important;}}`, effectiveMobile)
	}
	return `<style id="cfsm-custom-bg">` + rules.String() + `</style>`
}

func (s *Service) renderCFSMHtml(ctx context.Context, raw []byte, previewLabel string) string {
	html := cfsmAssetUrlRe.ReplaceAllString(string(raw), `$1=$2/assets/`)
	siteTitle := s.getSystemSetting(ctx, "site_title")
	if siteTitle == "" {
		siteTitle = "Lite-Plus Next"
	}
	safeTitle := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(siteTitle)
	if cfsmTitleTagRe.MatchString(html) {
		html = cfsmTitleTagRe.ReplaceAllString(html, "<title>"+safeTitle+"</title>")
	}
	var headAdds []string
	if !strings.Contains(strings.ToLower(html), `rel="icon"`) {
		headAdds = append(headAdds, `<link rel="icon" type="image/svg+xml" href="/favicon.svg"><link rel="icon" href="/favicon.ico">`)
	}
	if bgStyle := buildCFSMBackgroundStyle(s.GetCFSMThemeOptions(ctx)); bgStyle != "" {
		headAdds = append(headAdds, bgStyle)
	}
	if len(headAdds) > 0 {
		joined := strings.Join(headAdds, "\n")
		if idx := strings.Index(strings.ToLower(html), "</head>"); idx >= 0 {
			html = html[:idx] + joined + "\n" + html[idx:]
		} else {
			html = joined + "\n" + html
		}
	}
	if previewLabel != "" {
		safeLabel := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(previewLabel)
		banner := fmt.Sprintf(`<div style="position:fixed;bottom:16px;right:16px;z-index:2147483647;display:flex;align-items:center;gap:10px;padding:8px 14px;border-radius:999px;background:rgba(15,23,42,.92);color:#f8fafc;border:1px solid rgba(255,255,255,.16);backdrop-filter:blur(10px);font:500 12px/1.2 -apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;box-shadow:0 8px 24px rgba(0,0,0,.28)"><span>👁 预览模式 · %s</span><a href="/?exit_preview=1" style="color:#93c5fd;text-decoration:none;font-weight:600">退出预览</a></div>`, safeLabel)
		if idx := strings.LastIndex(strings.ToLower(html), "</body>"); idx >= 0 {
			html = html[:idx] + banner + html[idx:]
		} else {
			html += banner
		}
	}
	return html
}

func (s *Service) serveCFSMIndex(w http.ResponseWriter, r *http.Request) bool {
	ctx := r.Context()
	if activeURL := s.GetActiveProbeThemeURL(ctx); activeURL != "" {
		if _, rawBase, _, isCommit, ok := parseCFSMThemeTreeURL(activeURL); ok {
			if body, _, status := fetchCFSMThemeRaw(ctx, rawBase+"/index.html", "text/html; charset=utf-8", isCommit); status == http.StatusOK && len(body) > 0 {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				_, _ = io.WriteString(w, s.renderCFSMHtml(ctx, body, ""))
				return true
			}
		}
	}
	raw, ok := readEmbeddedLuminaPlusFile("index.html")
	if !ok {
		return false
	}
	html := s.renderCFSMHtml(ctx, raw, "")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, html)
	return true
}

func serveCFSMEmbeddedIcon(w http.ResponseWriter, p string) bool {
	if strings.HasPrefix(p, "/os-icons/") {
		name := filepath.Base(strings.TrimPrefix(p, "/os-icons/"))
		if name == "" || name == "." || name == ".." {
			return false
		}
		data, err := fs.ReadFile(embeddedCFSMAssetsFS, "cfsm_assets/os-icons/"+name)
		if err != nil {
			// Fall back to official os-unknown.svg
			data, err = fs.ReadFile(embeddedCFSMAssetsFS, "cfsm_assets/os-icons/os-unknown.svg")
			if err != nil {
				return false
			}
			name = "os-unknown.svg"
		}
		ct := probeThemeContentType(name)
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Cache-Control", "public, max-age=604800")
		_, _ = w.Write(data)
		return true
	}

	if strings.HasPrefix(p, "/flags/") && strings.HasSuffix(strings.ToLower(p), ".svg") {
		code := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(p, "/flags/"), ".svg"))
		if !cfsmFlagCodeRe.MatchString(code) {
			return false
		}
		if data, err := fs.ReadFile(embeddedCFSMAssetsFS, "cfsm_assets/flags/"+code+".svg"); err == nil {
			w.Header().Set("Content-Type", "image/svg+xml")
			w.Header().Set("Cache-Control", "public, max-age=604800")
			_, _ = w.Write(data)
			return true
		}
		// Clean 2-letter SVG badge fallback for rarer ISO codes
		w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = fmt.Fprintf(w, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 24"><rect width="32" height="24" rx="4" fill="#334155"/><text x="16" y="15.5" text-anchor="middle" fill="#f8fafc" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif" font-size="11" font-weight="700">%s</text></svg>`, strings.ToUpper(code))
		return true
	}

	return false
}

// handleDynamicProbeTheme serves CFSM probe `/` + `/probe` + theme `/assets/*` + `/flags/*` + `/os-icons/*`
// via online GitHub `theme_url` dynamic proxy (with embedded LuminaPlus fallback) and admin live preview `/?theme_url=...`,
// without ever shadowing Panel SPA routes (`/login`, `/admin`, `/dashboard`, ...) or Panel static assets.
func (s *Service) handleDynamicProbeTheme(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path

	// 1. Official CFSM shared icon sets (/flags/*.svg and /os-icons/*)
	if serveCFSMEmbeddedIcon(w, p) {
		return true
	}

	// 2. Root `/` and `/probe` serve active CFSM theme (or admin live preview when ?theme_url= is set).
	if (p == "/" || p == "/probe" || p == "/probe/") && s.isPanelInstalled(r.Context()) {
		if rawPreview := strings.TrimSpace(r.URL.Query().Get("theme_url")); rawPreview != "" {
			if !s.hasValidSession(r) {
				http.Error(w, "Theme preview requires admin login", http.StatusUnauthorized)
				return true
			}
			norm, rawBase, label, isCommit, ok := parseCFSMThemeTreeURL(rawPreview)
			if !ok {
				http.Error(w, "Invalid GitHub theme_url (expected https://github.com/<owner>/<repo>/tree/<ref>)", http.StatusBadRequest)
				return true
			}
			body, _, status := fetchCFSMThemeRaw(r.Context(), rawBase+"/index.html", "text/html; charset=utf-8", isCommit)
			if status != http.StatusOK {
				http.Error(w, fmt.Sprintf("Failed to load preview theme index.html (HTTP %d)", status), http.StatusBadGateway)
				return true
			}
			http.SetCookie(w, &http.Cookie{
				Name:     cfsmPreviewCookieName,
				Value:    url.QueryEscape(norm),
				Path:     "/",
				MaxAge:   1800,
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
				Secure:   r.TLS != nil,
			})
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = io.WriteString(w, s.renderCFSMHtml(r.Context(), body, label))
			return true
		}
		// Clear preview cookie on normal `/` visit or explicit exit_preview=1
		if _, err := r.Cookie(cfsmPreviewCookieName); err == nil {
			http.SetCookie(w, &http.Cookie{
				Name:     cfsmPreviewCookieName,
				Value:    "",
				Path:     "/",
				MaxAge:   -1,
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
				Secure:   r.TLS != nil,
			})
		}
		return s.serveCFSMIndex(w, r)
	}

	// 3. Active (or previewed) CFSM theme /assets/* (never shadow existing Panel Vite assets in staticWebDir!)
	if strings.HasPrefix(p, "/assets/") {
		clean := strings.TrimPrefix(path.Clean("/"+p), "/")
		if s.staticWebDir != "" {
			panelCandidate := filepath.Join(s.staticWebDir, filepath.FromSlash(clean))
			if info, err := os.Stat(panelCandidate); err == nil && !info.IsDir() {
				return false
			}
		}
		// 3a. Admin live preview cookie takes precedence
		if s.hasValidSession(r) {
			if c, err := r.Cookie(cfsmPreviewCookieName); err == nil && c.Value != "" {
				if decoded, uerr := url.QueryUnescape(c.Value); uerr == nil {
					if _, rawBase, _, isCommit, ok := parseCFSMThemeTreeURL(decoded); ok {
						ct := probeThemeContentType(clean)
						if data, resolvedCT, status := fetchCFSMThemeRaw(r.Context(), rawBase+"/"+clean, ct, isCommit); status == http.StatusOK {
							w.Header().Set("Content-Type", resolvedCT)
							w.Header().Set("X-Content-Type-Options", "nosniff")
							if isCommit {
								w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
							} else {
								w.Header().Set("Cache-Control", "public, max-age=3600")
							}
							_, _ = w.Write(data)
							return true
						}
					}
				}
			}
		}
		// 3b. Active online theme_url dynamic proxy
		if activeURL := s.GetActiveProbeThemeURL(r.Context()); activeURL != "" {
			if _, rawBase, _, isCommit, ok := parseCFSMThemeTreeURL(activeURL); ok {
				ct := probeThemeContentType(clean)
				if data, resolvedCT, status := fetchCFSMThemeRaw(r.Context(), rawBase+"/"+clean, ct, isCommit); status == http.StatusOK {
					w.Header().Set("Content-Type", resolvedCT)
					w.Header().Set("X-Content-Type-Options", "nosniff")
					if isCommit {
						w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
					} else {
						w.Header().Set("Cache-Control", "public, max-age=3600")
					}
					_, _ = w.Write(data)
					return true
				}
			}
		}
		// 3c. Built-in embedded LuminaPlus fallback
		if data, ok := readEmbeddedLuminaPlusFile(clean); ok {
			ct := probeThemeContentType(clean)
			if ct == "" {
				ct = mime.TypeByExtension(filepath.Ext(clean))
			}
			w.Header().Set("Content-Type", ct)
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			_, _ = w.Write(data)
			return true
		}
	}

	// 4. Fallback /favicon.ico or /favicon.svg when staticWebDir isn't present
	if p == "/favicon.ico" || p == "/favicon.svg" {
		if s.staticWebDir != "" {
			panelCandidate := filepath.Join(s.staticWebDir, strings.TrimPrefix(p, "/"))
			if info, err := os.Stat(panelCandidate); err == nil && !info.IsDir() {
				return false
			}
		}
		w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = io.WriteString(w, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#3b82f6"/><stop offset="100%" stop-color="#4f46e5"/></linearGradient></defs><rect width="64" height="64" rx="16" fill="url(#g)"/><path d="M12 36h10l5-15 8 24 6-14 4 5h7" fill="none" stroke="#fff" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/><circle cx="52" cy="36" r="3" fill="#93c5fd"/></svg>`)
		return true
	}

	return false
}
