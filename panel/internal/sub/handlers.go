package sub

import (
	"context"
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
	// Mounts default /s/{token} AND any custom configured sub_path from cf_edge_config.
	mux.HandleFunc("GET /s/{token}", s.handleDirectSubscription)
	if s.cfSvc != nil {
		if cfg, err := s.cfSvc.GetEdgeConfig(context.Background()); err == nil && cfg != nil {
			p := strings.Trim(cfg.SubPath, "/")
			if p != "" && p != "s" && !strings.HasPrefix(p, "api") {
				mux.HandleFunc("GET /"+p+"/{token}", s.handleDirectSubscription)
			}
		}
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
		if r.TLS == nil {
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
		htmlDoc := RenderLandingHTML(LandingPageData{
			Username:      uCtx.Username,
			UniversalURL:  uCtx.UniversalURL(origin),
			UsedBytes:     uCtx.UsedBytes,
			QuotaBytes:    uCtx.QuotaBytes,
			ExpiresAtText: expText,
			NodeCount:     len(uCtx.Nodes),
		})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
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
	s.ServeSubscription(w, r, r.PathValue("token"))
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
