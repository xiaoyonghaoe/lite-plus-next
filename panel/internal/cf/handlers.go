package cf

import (
	"encoding/json"
	"net/http"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

// RegisterRoutes mounts /api/v1/cf/* endpoints on the panel router (matches api.ModuleRegistrar).
func (s *Service) RegisterRoutes(mux *http.ServeMux, deps api.RouteDeps) {
	readScoped := func(h http.HandlerFunc) http.Handler {
		return deps.Auth.Authenticate(deps.Auth.RequireScope(auth.ScopeAIRead, deps.Audit)(h))
	}
	sessionOnly := func(h http.HandlerFunc) http.Handler {
		return deps.Auth.Authenticate(deps.Auth.RequireSessionOnly(deps.Audit)(h))
	}

	mux.Handle("GET /api/v1/cf/credentials", readScoped(s.handleListCredentials))
	mux.Handle("POST /api/v1/cf/credentials", sessionOnly(s.handleCreateCredential(deps.Audit)))
	mux.Handle("GET /api/v1/cf/credentials/match", readScoped(s.handleMatchCredential))
	mux.Handle("GET /api/v1/cf/credentials/{id}", readScoped(s.handleGetCredential))
	mux.Handle("PUT /api/v1/cf/credentials/{id}", sessionOnly(s.handleUpdateCredential(deps.Audit)))
	mux.Handle("DELETE /api/v1/cf/credentials/{id}", sessionOnly(s.handleDeleteCredential(deps.Audit)))
	mux.Handle("POST /api/v1/cf/credentials/{id}/verify", readScoped(s.handleVerifyCredential(deps.Audit)))

	mux.Handle("GET /api/v1/cf/edge-config", readScoped(s.handleGetEdgeConfig))
	mux.Handle("PUT /api/v1/cf/edge-config", sessionOnly(s.handleUpdateEdgeConfig(deps.Audit)))
	mux.Handle("POST /api/v1/cf/edge-config/probe-uuid", sessionOnly(s.handleGenerateProbeUUID(deps.Audit)))
	mux.Handle("POST /api/v1/cf/edge-config/ssh-totp/generate", sessionOnly(s.handleGenerateSSHTOTP(deps.Audit)))
	mux.Handle("POST /api/v1/cf/edge-config/ssh-totp/push", sessionOnly(s.handlePushSSHTOTP(deps.Audit)))
}

func (s *Service) handleListCredentials(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListCredentials(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleGetCredential(w http.ResponseWriter, r *http.Request) {
	item, err := s.GetCredential(r.Context(), r.PathValue("id"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, item)
}

func (s *Service) handleMatchCredential(w http.ResponseWriter, r *http.Request) {
	domain := r.URL.Query().Get("domain")
	item, err := s.MatchCredentialByDomain(r.Context(), domain)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"matched": item != nil, "credential": item})
}

func (s *Service) handleCreateCredential(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in CredentialInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		item, err := s.CreateCredential(r.Context(), in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "cf.credential.create", "cf_credential", item.ID, map[string]any{
			"name":        item.Name,
			"root_domain": item.RootDomain,
			"zone_id":     item.ZoneID,
		})
		apierr.WriteJSON(w, http.StatusCreated, item)
	}
}

func (s *Service) handleUpdateCredential(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var in CredentialInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		item, err := s.UpdateCredential(r.Context(), id, in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "cf.credential.update", "cf_credential", item.ID, map[string]any{
			"name":        item.Name,
			"root_domain": item.RootDomain,
		})
		apierr.WriteJSON(w, http.StatusOK, item)
	}
}

func (s *Service) handleDeleteCredential(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := s.DeleteCredential(r.Context(), id); err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "cf.credential.delete", "cf_credential", id, nil)
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

func (s *Service) handleVerifyCredential(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		res, err := s.VerifyCredential(r.Context(), id)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "cf.credential.verify", "cf_credential", id, map[string]any{
			"valid":  res.Valid,
			"status": res.Status,
		})
		apierr.WriteJSON(w, http.StatusOK, res)
	}
}

func (s *Service) handleGetEdgeConfig(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.GetEdgeConfig(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, cfg)
}

func (s *Service) handleUpdateEdgeConfig(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in EdgeConfigInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		cfg, err := s.UpdateEdgeConfig(r.Context(), in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "cf.edge_config.update", "cf_edge_config", "1", map[string]any{
			"sub_mode":     cfg.SubMode,
			"sub_path":     cfg.SubPath,
			"sub_base_url": cfg.SubBaseURL,
		})
		apierr.WriteJSON(w, http.StatusOK, cfg)
	}
}

func (s *Service) handleGenerateProbeUUID(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg, err := s.GenerateProbeAdminUUID(r.Context())
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "cf.edge_config.generate_probe_uuid", "cf_edge_config", "1", nil)
		apierr.WriteJSON(w, http.StatusOK, cfg)
	}
}

func (s *Service) handleGenerateSSHTOTP(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Issuer  string `json:"issuer"`
			Account string `json:"account"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		res, err := s.GenerateSSHTOTP(r.Context(), body.Issuer, body.Account)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "cf.edge_config.generate_ssh_totp", "cf_edge_config", "1", nil)
		apierr.WriteJSON(w, http.StatusOK, res)
	}
}

func (s *Service) handlePushSSHTOTP(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.PushSSHTOTPToKV(r.Context()); err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "cf.edge_config.push_ssh_totp", "cf_edge_config", "1", nil)
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

func recordAudit(r *http.Request, auditSvc *audit.Service, action, resType, resID string, detail map[string]any) {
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
