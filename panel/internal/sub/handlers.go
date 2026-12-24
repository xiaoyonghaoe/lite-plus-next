package sub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

// RegisterRoutes mounts Panel-direct subscription endpoints (/<sub_path>/{token})
// and admin subscription operations (/api/v1/sub/*), matching api.ModuleRegistrar.
func (s *Service) RegisterRoutes(mux *http.ServeMux, deps api.RouteDeps) {
	// Panel-direct public subscription distribution endpoint:
	// Mounts default /s/{token} AND registers a live dynamic sub_path dispatcher so
	// changes to cf_edge_config.sub_path take effect immediately without restarting Panel.
	mux.HandleFunc("GET /s/{token}", s.handleDirectSubscription)
	if deps.RegisterDynamic != nil {
		deps.RegisterDynamic(s.TryServeDynamicSubscription)
	} else {
		mux.HandleFunc("GET /{subpath}/{token}", s.handleDynamicSubscription)
	}

	readScoped := func(h http.HandlerFunc) http.Handler {
		return deps.Auth.Authenticate(deps.Auth.RequireScope(auth.ScopeAIRead, deps.Audit)(h))
	}
	operateScoped := func(h http.HandlerFunc) http.Handler {
		return deps.Auth.Authenticate(deps.Auth.RequireScope(auth.ScopeAIOperate, deps.Audit)(h))
	}
	sessionOnly := func(h http.HandlerFunc) http.Handler {
		return deps.Auth.Authenticate(deps.Auth.RequireSessionOnly(deps.Audit)(h))
	}

	mux.Handle("GET /api/v1/sub/preview/{user_id}", readScoped(s.handlePreviewUserSubscription))
	mux.Handle("POST /api/v1/sub/sync-kv", operateScoped(s.handleSyncKV(deps.Audit)))
	mux.Handle("POST /api/v1/sub/migrate-legacy", sessionOnly(s.handleMigrateLegacy(deps.Audit)))
}

// ServeSubscription handles a Panel-direct subscription request for rawToken with exact
// Spec Section 2.8.C access gate, UA/?target= resolution, read-only HTML landing page, and locked headers.
func (s *Service) ServeSubscription(w http.ResponseWriter, r *http.Request, rawToken string) {
	// Always set no-store & Vary: User-Agent on subscription responses.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Vary", "User-Agent")

	if s.cfSvc != nil && !s.cfSvc.IsSubEnabled(r.Context()) {
		http.NotFound(w, r)
		return
	}

	uCtx, err := s.LookupByRawToken(r.Context(), rawToken)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if uCtx == nil {
		http.NotFound(w, r)
		return
	}

	target := ResolveRequestTarget(r)
	w.Header().Set("X-Subscription-Client", target)
	w.Header().Set("Profile-Update-Interval", "24")
	w.Header().Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte(uCtx.Username)))
	w.Header().Set("Subscription-Userinfo", uCtx.BuildUserinfoHeader())

	if target == TargetLanding {
		scheme := "https"
		if r.TLS == nil && !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "http"
		}
		origin := ""
		if r.Host != "" {
			origin = scheme + "://" + r.Host
		}
		expText := ""
		if uCtx.ExpiresAt != nil {
			expText = uCtx.ExpiresAt.UTC().Format("2006-01-02")
		}
		nodesPreview := BuildNodesPreview(uCtx.Nodes)
		htmlDoc := RenderLandingHTML(LandingPageData{
			Username:      uCtx.Username,
			Status:        uCtx.Status,
			UniversalURL:  uCtx.UniversalURL(origin),
			UploadBytes:   uCtx.UploadBytes,
			DownloadBytes: uCtx.DownloadBytes,
			UsedBytes:     uCtx.UsedBytes,
			QuotaBytes:    uCtx.QuotaBytes,
			ExpiresAt:     uCtx.ExpiresAt,
			ExpiresAtText: expText,
			NodeCount:     len(uCtx.Nodes),
			Nodes:         nodesPreview,
		})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(htmlDoc))
		return
	}

	compiled := CompileTarget(target, uCtx.Nodes, uCtx.Username)
	w.Header().Set("Content-Type", compiled.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s"`, sanitizeFilename(uCtx.Username), compiled.Target))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(compiled.Body))
}

func (s *Service) handleDirectSubscription(w http.ResponseWriter, r *http.Request) {
	livePath := s.resolveLiveSubPath(r)
	if livePath != "" && livePath != "s" {
		http.NotFound(w, r)
		return
	}
	s.ServeSubscription(w, r, r.PathValue("token"))
}

// TryServeDynamicSubscription inspects the live cf_edge_config.sub_path on each GET request
// so updating sub_path takes effect immediately without restarting Panel.
func (s *Service) TryServeDynamicSubscription(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	subPath := s.resolveLiveSubPath(r)
	if subPath == "" || subPath == "s" || strings.HasPrefix(subPath, "api") {
		return false
	}
	clean := strings.Trim(r.URL.Path, "/")
	prefix := subPath + "/"
	if !strings.HasPrefix(clean, prefix) {
		return false
	}
	token := strings.TrimPrefix(clean, prefix)
	if token == "" || strings.Contains(token, "/") {
		return false
	}
	s.ServeSubscription(w, r, token)
	return true
}

func (s *Service) handleDynamicSubscription(w http.ResponseWriter, r *http.Request) {
	if s.TryServeDynamicSubscription(w, r) {
		return
	}
	http.NotFound(w, r)
}

func (s *Service) resolveLiveSubPath(r *http.Request) string {
	if s.cfSvc != nil {
		if cfg, err := s.cfSvc.GetEdgeConfig(r.Context()); err == nil && cfg != nil {
			return strings.Trim(strings.TrimSpace(cfg.SubPath), "/")
		}
	}
	if s.db != nil {
		var p string
		if err := s.db.QueryRowContext(r.Context(), `SELECT sub_path FROM cf_edge_config WHERE id = 1`).Scan(&p); err == nil {
			return strings.Trim(strings.TrimSpace(p), "/")
		}
	}
	return "s"
}

func (s *Service) handlePreviewUserSubscription(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("user_id")
	uCtx, err := s.LoadUserSubContext(r.Context(), userID, "", "")
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if uCtx == nil {
		apierr.WriteError(w, apierr.NotFound(apierr.CodeNotFound, "proxy user not found"))
		return
	}
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	if target == "" {
		target = TargetMihomo
	}
	compiled := CompileTarget(target, uCtx.Nodes, uCtx.Username)
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"user_id":       uCtx.UserID,
		"username":      uCtx.Username,
		"universal_url": uCtx.UniversalURL(""),
		"userinfo":      uCtx.BuildUserinfoHeader(),
		"target":        compiled.Target,
		"node_count":    compiled.NodeCount,
		"warnings":      compiled.Warnings,
		"body":          compiled.Body,
	})
}

func (s *Service) handleSyncKV(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			UserID string `json:"user_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if strings.TrimSpace(body.UserID) != "" {
			pushed, err := s.SyncUserToKV(r.Context(), strings.TrimSpace(body.UserID), true)
			if err != nil {
				apierr.WriteError(w, err)
				return
			}
			recordSubAudit(r, auditSvc, "sub.kv.sync", "proxy_user", body.UserID, map[string]any{"pushed": pushed})
			apierr.WriteJSON(w, http.StatusOK, map[string]any{"pushed": pushed})
			return
		}
		count, err := s.SyncAllUsersToKV(r.Context())
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordSubAudit(r, auditSvc, "sub.kv.sync_all", "subscription", "all", map[string]any{"pushed_count": count})
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"pushed_count": count})
	}
}

func (s *Service) handleMigrateLegacy(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var opts LegacyMigrateOptions
		if err := json.NewDecoder(r.Body).Decode(&opts); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		res, err := s.MigrateLegacySubs(r.Context(), opts)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordSubAudit(r, auditSvc, "sub.migrate_legacy", "subscription", "legacy", map[string]any{
			"dry_run":         res.DryRun,
			"users_imported":  res.UsersImported,
			"tokens_imported": res.TokensImported,
		})
		apierr.WriteJSON(w, http.StatusOK, res)
	}
}

func sanitizeFilename(name string) string {
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "subscription"
	}
	return b.String()
}

func recordSubAudit(r *http.Request, auditSvc *audit.Service, action, resType, resID string, detail map[string]any) {
	if auditSvc == nil {
		return
	}
	e := audit.Entry{
		ActorType:    audit.ActorSystem,
		Action:       action,
		ResourceType: resType,
		ResourceID:   resID,
		IP:           auth.ClientIP(r),
		Status:       audit.StatusOK,
	}
	if p, ok := auth.PrincipalFromContext(r.Context()); ok {
		e.ActorType = p.ActorType
		e.ActorID = p.AdminID
		e.TokenID = p.TokenID
		e.ClientName = p.ClientName
	}
	_ = auditSvc.RecordMap(r.Context(), e, detail)
}
