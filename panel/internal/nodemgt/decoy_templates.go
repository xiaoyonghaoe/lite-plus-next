package nodemgt

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

const (
	customDecoyTemplatePrefix         = "custom:"
	maxDecoyTemplateZipBytes          = 25 << 20 // 25 MiB compressed upload cap
	maxDecoyTemplateUncompressedBytes = 60 << 20 // 60 MiB extracted cap
	maxDecoyTemplateFiles             = 1000
)

var decoyTemplateSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)

// DecoyTemplate describes a built-in or user-uploaded static decoy web template.
type DecoyTemplate struct {
	ID          string `json:"id"`   // "corporate" | "blog" | "saas" | "status" | "custom:<slug>"
	Slug        string `json:"slug"` // "corporate" | ... | "<slug>"
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Builtin     bool   `json:"builtin"`
	FileCount   int    `json:"file_count"`
	SizeBytes   int64  `json:"size_bytes"`
	SHA256      string `json:"sha256,omitempty"`
	UsageCount  int    `json:"usage_count"`
	CreatedAt   string `json:"created_at,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty"`
}

type customDecoyTemplateMeta struct {
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	FileCount   int    `json:"file_count"`
	SizeBytes   int64  `json:"size_bytes"`
	SHA256      string `json:"sha256"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

func builtinDecoyTemplates() []DecoyTemplate {
	return []DecoyTemplate{
		{ID: "corporate", Slug: "corporate", Name: "企业官网 (Corporate)", Description: "内置企业宣传与解决方案主页模板", Builtin: true},
		{ID: "blog", Slug: "blog", Name: "技术博客 (Blog)", Description: "内置极简工程博客与归档模板", Builtin: true},
		{ID: "saas", Slug: "saas", Name: "SaaS 官网 (SaaS)", Description: "内置云原生开发者文档与产品介绍模板", Builtin: true},
		{ID: "status", Slug: "status", Name: "API 状态页 (Status)", Description: "内置服务健康监控与运行状态页模板", Builtin: true},
	}
}

func (s *Service) decoyTemplatesRoot() string {
	s.geoIPMu.RLock()
	base := strings.TrimSpace(s.dataDir)
	s.geoIPMu.RUnlock()
	if base == "" {
		base = filepath.Join(os.TempDir(), "lite-plus-next-decoy-templates")
	}
	return filepath.Join(base, "decoy-templates")
}

func sanitizeDecoyTemplateSlug(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == ' ' || r == '.' {
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-_")
	if len(s) > 40 {
		s = s[:40]
	}
	if s == "" || s == "corporate" || s == "blog" || s == "saas" || s == "status" || s == "custom" {
		if s != "" {
			s = "tpl-" + s
		} else {
			s = fmt.Sprintf("tpl-%d", time.Now().Unix())
		}
	}
	return s
}

func extractCustomTemplateSlug(template string) (string, bool) {
	t := strings.ToLower(strings.TrimSpace(template))
	if !strings.HasPrefix(t, customDecoyTemplatePrefix) {
		return "", false
	}
	slug := strings.TrimPrefix(t, customDecoyTemplatePrefix)
	if !decoyTemplateSlugRe.MatchString(slug) {
		return "", false
	}
	return slug, true
}

func (s *Service) readCustomDecoyTemplateMeta(slug string) (*customDecoyTemplateMeta, error) {
	if !decoyTemplateSlugRe.MatchString(slug) {
		return nil, errors.New("invalid template slug")
	}
	raw, err := os.ReadFile(filepath.Join(s.decoyTemplatesRoot(), slug, "meta.json"))
	if err != nil {
		return nil, err
	}
	var m customDecoyTemplateMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m.Slug == "" {
		m.Slug = slug
	}
	if m.Name == "" {
		m.Name = m.Slug
	}
	return &m, nil
}

// GetDecoyTemplateBundle returns the local bundle.zip path and SHA256 hex for an uploaded custom template.
func (s *Service) GetDecoyTemplateBundle(slug string) (bundlePath, sha256Hex string, ok bool) {
	if !decoyTemplateSlugRe.MatchString(slug) {
		return "", "", false
	}
	meta, err := s.readCustomDecoyTemplateMeta(slug)
	if err != nil || meta.SHA256 == "" {
		return "", "", false
	}
	p := filepath.Join(s.decoyTemplatesRoot(), slug, "bundle.zip")
	if info, err := os.Stat(p); err != nil || info.IsDir() {
		return "", "", false
	}
	return p, meta.SHA256, true
}

func (s *Service) customDecoyTemplateExists(slug string) bool {
	_, _, ok := s.GetDecoyTemplateBundle(slug)
	return ok
}

// ListDecoyTemplates returns all built-in templates followed by user-uploaded custom templates.
func (s *Service) ListDecoyTemplates(ctx context.Context) ([]DecoyTemplate, error) {
	usage := make(map[string]int)
	rows, err := s.db.QueryContext(ctx, `SELECT template, COUNT(1) FROM decoy_sites GROUP BY template`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var tmpl string
			var cnt int
			if rows.Scan(&tmpl, &cnt) == nil {
				usage[strings.ToLower(strings.TrimSpace(tmpl))] += cnt
			}
		}
	}

	out := builtinDecoyTemplates()
	for i := range out {
		out[i].UsageCount = usage[out[i].ID]
	}

	root := s.decoyTemplatesRoot()
	entries, err := os.ReadDir(root)
	if err == nil {
		customs := make([]DecoyTemplate, 0)
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			slug := ent.Name()
			if !s.customDecoyTemplateExists(slug) {
				continue
			}
			meta, merr := s.readCustomDecoyTemplateMeta(slug)
			if merr != nil {
				continue
			}
			id := customDecoyTemplatePrefix + slug
			customs = append(customs, DecoyTemplate{
				ID:          id,
				Slug:        slug,
				Name:        meta.Name,
				Description: meta.Description,
				Builtin:     false,
				FileCount:   meta.FileCount,
				SizeBytes:   meta.SizeBytes,
				SHA256:      meta.SHA256,
				UsageCount:  usage[id],
				CreatedAt:   meta.CreatedAt,
				UpdatedAt:   meta.UpdatedAt,
			})
		}
		sort.SliceStable(customs, func(i, j int) bool {
			if customs[i].UpdatedAt != customs[j].UpdatedAt {
				return customs[i].UpdatedAt > customs[j].UpdatedAt
			}
			return customs[i].Slug < customs[j].Slug
		})
		out = append(out, customs...)
	}
	return out, nil
}

// UploadDecoyTemplate validates, normalizes, and stores an uploaded ZIP static site bundle.
// It strips single common wrapper directories, rejects symlinks and path traversals, requires
// index.html (or index.htm) at the template root, and fans out updated snapshots to nodes using it.
func (s *Service) UploadDecoyTemplate(ctx context.Context, zipBytes []byte, rawSlug, rawName, description string) (*DecoyTemplate, error) {
	if len(zipBytes) == 0 || len(zipBytes) > maxDecoyTemplateZipBytes {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "模板压缩包大小无效（上限 25MB）").WithField("file")
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("无法解析 ZIP 压缩包: %v", err)).WithField("file")
	}
	if len(zr.File) > maxDecoyTemplateFiles*2 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "压缩包内条目数量超过上限").WithField("file")
	}

	type zipEntry struct {
		f    *zip.File
		name string
	}
	entries := make([]zipEntry, 0, len(zr.File))
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || f.Mode()&os.ModeSymlink != 0 {
			continue
		}
		raw := filepath.ToSlash(f.Name)
		if strings.Contains(raw, "..") || strings.Contains(raw, "\\") {
			continue
		}
		clean := strings.TrimPrefix(path.Clean("/"+raw), "/")
		if clean == "" || clean == "." {
			continue
		}
		// Skip macOS / Windows metadata junk files
		if strings.HasPrefix(clean, "__MACOSX/") ||
			strings.HasSuffix(clean, "/.DS_Store") ||
			clean == ".DS_Store" ||
			strings.HasSuffix(strings.ToLower(clean), "/thumbs.db") ||
			strings.EqualFold(clean, "thumbs.db") {
			continue
		}
		entries = append(entries, zipEntry{f: f, name: clean})
	}
	if len(entries) == 0 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "压缩包内没有可用的静态文件").WithField("file")
	}

	// Detect optional single top-level wrapper folder (e.g. my-site/index.html -> index.html)
	rootPrefix := ""
	hasRootIndex := false
	for _, e := range entries {
		if strings.EqualFold(e.name, "index.html") || strings.EqualFold(e.name, "index.htm") {
			hasRootIndex = true
			break
		}
	}
	if !hasRootIndex {
		for _, e := range entries {
			lower := strings.ToLower(e.name)
			if strings.HasSuffix(lower, "/index.html") || strings.HasSuffix(lower, "/index.htm") {
				idx := strings.LastIndexByte(e.name, '/')
				prefix := e.name[:idx+1]
				if rootPrefix == "" || len(prefix) < len(rootPrefix) {
					rootPrefix = prefix
				}
			}
		}
	}

	type cleanFile struct {
		relPath string
		data    []byte
	}
	files := make([]cleanFile, 0, len(entries))
	var totalUncompressed int64
	foundIndex := false

	for _, e := range entries {
		rel := e.name
		if rootPrefix != "" {
			if !strings.HasPrefix(rel, rootPrefix) {
				continue
			}
			rel = strings.TrimPrefix(rel, rootPrefix)
		}
		rel = strings.TrimPrefix(path.Clean("/"+rel), "/")
		if rel == "" || strings.HasPrefix(rel, "..") || strings.Contains(rel, "/../") {
			continue
		}
		if len(files) >= maxDecoyTemplateFiles {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("模板文件数超过 %d 上限", maxDecoyTemplateFiles)).WithField("file")
		}
		rc, oerr := e.f.Open()
		if oerr != nil {
			return nil, oerr
		}
		data, rerr := io.ReadAll(io.LimitReader(rc, maxDecoyTemplateUncompressedBytes-totalUncompressed+1))
		_ = rc.Close()
		if rerr != nil {
			return nil, rerr
		}
		totalUncompressed += int64(len(data))
		if totalUncompressed > maxDecoyTemplateUncompressedBytes {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "模板解压后总体积超过 60MB 限制").WithField("file")
		}
		if strings.EqualFold(rel, "index.html") || strings.EqualFold(rel, "index.htm") {
			if strings.EqualFold(rel, "index.htm") {
				rel = "index.html"
			}
			foundIndex = true
		}
		files = append(files, cleanFile{relPath: rel, data: data})
	}

	if !foundIndex {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "模板压缩包缺少入口文件 index.html（请上传静态网站构建产物压缩包）").WithField("file")
	}

	sort.Slice(files, func(i, j int) bool { return files[i].relPath < files[j].relPath })

	// Repack normalized clean zip deterministically
	var normBuf bytes.Buffer
	zw := zip.NewWriter(&normBuf)
	for _, cf := range files {
		hdr := &zip.FileHeader{
			Name:     cf.relPath,
			Method:   zip.Deflate,
			Modified: time.Unix(0, 0).UTC(),
		}
		hdr.SetMode(0o644)
		w, werr := zw.CreateHeader(hdr)
		if werr != nil {
			_ = zw.Close()
			return nil, werr
		}
		if _, werr := w.Write(cf.data); werr != nil {
			_ = zw.Close()
			return nil, werr
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}

	normBytes := normBuf.Bytes()
	sum := sha256.Sum256(normBytes)
	shaHex := hex.EncodeToString(sum[:])

	slugSource := strings.TrimSpace(rawSlug)
	if slugSource == "" {
		slugSource = strings.TrimSpace(rawName)
	}
	slug := sanitizeDecoyTemplateSlug(slugSource)
	if !decoyTemplateSlugRe.MatchString(slug) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "模板标识格式无效（仅支持小写字母、数字、短横线、下划线）").WithField("slug")
	}
	displayName := strings.TrimSpace(rawName)
	if displayName == "" {
		displayName = slug
	}

	root := s.decoyTemplatesRoot()
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	targetDir := filepath.Join(root, slug)
	nowStr := db.FormatUTC(s.now())
	createdAt := nowStr
	if prev, perr := s.readCustomDecoyTemplateMeta(slug); perr == nil && prev.CreatedAt != "" {
		createdAt = prev.CreatedAt
	}

	stageDir, err := os.MkdirTemp(root, ".stage-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stageDir)

	if err := os.WriteFile(filepath.Join(stageDir, "bundle.zip"), normBytes, 0o644); err != nil {
		return nil, err
	}
	meta := customDecoyTemplateMeta{
		Slug:        slug,
		Name:        displayName,
		Description: strings.TrimSpace(description),
		FileCount:   len(files),
		SizeBytes:   int64(len(normBytes)),
		SHA256:      shaHex,
		CreatedAt:   createdAt,
		UpdatedAt:   nowStr,
	}
	metaRaw, _ := json.MarshalIndent(meta, "", "  ")
	if err := os.WriteFile(filepath.Join(stageDir, "meta.json"), metaRaw, 0o644); err != nil {
		return nil, err
	}

	_ = os.RemoveAll(targetDir)
	if err := os.Rename(stageDir, targetDir); err != nil {
		return nil, err
	}

	// If any existing decoy sites already use this template, push fresh snapshots so Agents update immediately.
	templateID := customDecoyTemplatePrefix + slug
	affectedNodes := s.nodesUsingDecoyTemplate(ctx, templateID)
	for _, nodeUUID := range affectedNodes {
		_ = s.PushNodeSnapshot(ctx, nodeUUID)
	}

	return &DecoyTemplate{
		ID:          templateID,
		Slug:        slug,
		Name:        meta.Name,
		Description: meta.Description,
		Builtin:     false,
		FileCount:   meta.FileCount,
		SizeBytes:   meta.SizeBytes,
		SHA256:      meta.SHA256,
		UsageCount:  len(affectedNodes),
		CreatedAt:   meta.CreatedAt,
		UpdatedAt:   meta.UpdatedAt,
	}, nil
}

func (s *Service) nodesUsingDecoyTemplate(ctx context.Context, templateID string) []string {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT node_uuid FROM decoy_sites WHERE template = ?`, templateID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var nodes []string
	for rows.Next() {
		var u string
		if rows.Scan(&u) == nil && u != "" {
			nodes = append(nodes, u)
		}
	}
	return nodes
}

// DeleteDecoyTemplate removes a custom uploaded decoy template if no decoy site references it.
func (s *Service) DeleteDecoyTemplate(ctx context.Context, slug string) error {
	slug = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(slug, customDecoyTemplatePrefix)))
	if slug == "" || slug == "corporate" || slug == "blog" || slug == "saas" || slug == "status" {
		return apierr.BadRequest(apierr.CodeValidationFailed, "内置伪装站模板不可删除")
	}
	if !decoyTemplateSlugRe.MatchString(slug) {
		return apierr.BadRequest(apierr.CodeValidationFailed, "模板标识格式无效")
	}
	templateID := customDecoyTemplatePrefix + slug
	var count int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM decoy_sites WHERE template = ?`, templateID).Scan(&count)
	if count > 0 {
		return apierr.Conflict(apierr.CodeConflict, fmt.Sprintf("该自定义模板正被 %d 个伪装站使用，请先切换模板后再删除", count)).
			WithSuggestion("在伪装站列表中将引用该模板的站点切换为其他模板后再删除")
	}
	targetDir := filepath.Join(s.decoyTemplatesRoot(), slug)
	if _, err := os.Stat(targetDir); errors.Is(err, os.ErrNotExist) {
		return apierr.NotFound(apierr.CodeNotFound, "自定义伪装站模板不存在")
	}
	return os.RemoveAll(targetDir)
}

// authenticateAgentToken validates an Agent Bearer token against servers.token_hash (and 24h grace previous_token_hash).
func (s *Service) authenticateAgentToken(ctx context.Context, r *http.Request) (string, bool) {
	if s.keys == nil {
		return "", false
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(authz, "Bearer ") {
		return "", false
	}
	rawToken := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	if rawToken == "" {
		return "", false
	}
	hash, err := s.keys.HMACToken(crypto.PurposeAgentTokenHMAC, rawToken)
	if err != nil {
		return "", false
	}

	var nodeUUID string
	err = s.db.QueryRowContext(ctx, `SELECT uuid FROM servers WHERE token_hash = ?`, hash).Scan(&nodeUUID)
	if err == nil && nodeUUID != "" {
		return nodeUUID, true
	}

	var prevExp sql.NullString
	err = s.db.QueryRowContext(ctx, `SELECT uuid, previous_token_expires_at FROM servers WHERE previous_token_hash = ?`, hash).Scan(&nodeUUID, &prevExp)
	if err == nil && nodeUUID != "" && prevExp.Valid {
		if expAt, perr := db.ParseUTC(prevExp.String); perr == nil && expAt.After(s.now()) {
			return nodeUUID, true
		}
	}
	return "", false
}

// ── HTTP Handlers for Decoy Templates ────────────────────────────────────────

func (s *Service) handleListDecoyTemplates(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListDecoyTemplates(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleUploadDecoyTemplate(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxDecoyTemplateZipBytes+(1<<20))
		if err := r.ParseMultipartForm(16 << 20); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("无法解析上传文件: %v", err)))
			return
		}
		file, hdr, err := r.FormFile("file")
		if err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "请通过 file 字段上传静态网站 .zip 压缩包").WithField("file"))
			return
		}
		defer file.Close()

		data, err := io.ReadAll(io.LimitReader(file, maxDecoyTemplateZipBytes+1))
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		baseName := strings.TrimSuffix(hdr.Filename, filepath.Ext(hdr.Filename))
		name := strings.TrimSpace(r.FormValue("name"))
		if name == "" {
			name = baseName
		}
		slug := strings.TrimSpace(r.FormValue("slug"))
		if slug == "" {
			slug = baseName
		}
		desc := strings.TrimSpace(r.FormValue("description"))

		tpl, err := s.UploadDecoyTemplate(r.Context(), data, slug, name, desc)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.decoy_template.upload", "decoy_template", tpl.ID, map[string]any{
			"name":       tpl.Name,
			"file_count": tpl.FileCount,
			"size_bytes": tpl.SizeBytes,
			"sha256":     tpl.SHA256,
		})
		apierr.WriteJSON(w, http.StatusCreated, tpl)
	}
}

func (s *Service) handleDeleteDecoyTemplate(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		if err := s.DeleteDecoyTemplate(r.Context(), slug); err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.decoy_template.delete", "decoy_template", customDecoyTemplatePrefix+slug, nil)
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"deleted": slug})
	}
}

func (s *Service) handleAgentDownloadDecoyTemplate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authenticateAgentToken(r.Context(), r); !ok {
		apierr.WriteError(w, apierr.Unauthorized(apierr.CodeAuthRequired, "invalid agent token"))
		return
	}
	slug := strings.TrimSpace(r.PathValue("slug"))
	bundlePath, shaHex, ok := s.GetDecoyTemplateBundle(slug)
	if !ok {
		apierr.WriteError(w, apierr.NotFound(apierr.CodeNotFound, "decoy template bundle not found"))
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("X-Content-SHA256", shaHex)
	w.Header().Set("Cache-Control", "private, max-age=3600")
	http.ServeFile(w, r, bundlePath)
}
