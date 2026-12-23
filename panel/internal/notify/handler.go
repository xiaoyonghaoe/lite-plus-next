package notify

import (
	"encoding/json"
	"net/http"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

// RegisterRoutes mounts the Telegram notification endpoints onto mux (matching api.ModuleRegistrar).
func (s *Service) RegisterRoutes(mux *http.ServeMux, deps api.RouteDeps) {
	readScoped := func(h http.HandlerFunc) http.Handler {
		return deps.Auth.Authenticate(deps.Auth.RequireScope(auth.ScopeAIRead, deps.Audit)(h))
	}
	sessionOnly := func(h http.HandlerFunc) http.Handler {
		return deps.Auth.Authenticate(deps.Auth.RequireSessionOnly(deps.Audit)(h))
	}

	mux.Handle("GET /api/v1/notify/telegram", readScoped(s.handleGetTelegram))
	mux.Handle("PUT /api/v1/notify/telegram", sessionOnly(s.handlePutTelegram(deps.Audit)))
	mux.Handle("POST /api/v1/notify/telegram/test", sessionOnly(s.handleTestTelegram(deps.Audit)))
	mux.Handle("POST /api/v1/notify/telegram/preview", readScoped(s.handlePreviewTelegram))
	mux.Handle("GET /api/v1/notify/silences", readScoped(s.handleListNodeSilences))
	mux.Handle("POST /api/v1/notify/silences", sessionOnly(s.handleUpsertNodeSilence(deps.Audit)))
	mux.Handle("DELETE /api/v1/notify/silences/{node_uuid}/{scope}", sessionOnly(s.handleDeleteNodeSilence(deps.Audit)))
}

func (s *Service) handleGetTelegram(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.GetConfig(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, cfg)
}

func (s *Service) handlePutTelegram(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.PrincipalFromContext(r.Context())
		var req UpdateTelegramConfigRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
			return
		}
		cfg, err := s.UpdateConfig(r.Context(), req)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if auditSvc != nil && p != nil {
			_ = auditSvc.RecordMap(r.Context(), audit.Entry{
				ActorType:    p.ActorType,
				ActorID:      p.AdminID,
				TokenID:      p.TokenID,
				ClientName:   p.ClientName,
				Action:       "notify.telegram.update",
				ResourceType: "notify_telegram_config",
				ResourceID:   "1",
				IP:           auth.ClientIP(r),
				Status:       audit.StatusOK,
			}, map[string]any{
				"enabled":                   cfg.Enabled,
				"silence_mode":              cfg.SilenceMode,
				"event_login":               cfg.EventLogin,
				"event_node_online_offline": cfg.EventNodeOnlineOffline,
				"event_renewal_expiry":      cfg.EventRenewalExpiry,
				"event_return_route":        cfg.EventReturnRoute,
			})
		}
		apierr.WriteJSON(w, http.StatusOK, cfg)
	}
}

func (s *Service) handleTestTelegram(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.PrincipalFromContext(r.Context())
		var req TestMessageRequest
		if r.Body != nil && r.ContentLength != 0 {
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
				return
			}
		}
		if err := s.SendTest(r.Context(), req); err != nil {
			if auditSvc != nil && p != nil {
				_ = auditSvc.RecordMap(r.Context(), audit.Entry{
					ActorType:    p.ActorType,
					ActorID:      p.AdminID,
					ClientName:   p.ClientName,
					Action:       "notify.telegram.test",
					ResourceType: "notify_telegram_config",
					ResourceID:   "1",
					IP:           auth.ClientIP(r),
					Status:       audit.StatusError,
				}, map[string]any{"error": err.Error()})
			}
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "failed to deliver Telegram test message: "+err.Error()))
			return
		}
		if auditSvc != nil && p != nil {
			_ = auditSvc.Record(r.Context(), audit.Entry{
				ActorType:    p.ActorType,
				ActorID:      p.AdminID,
				ClientName:   p.ClientName,
				Action:       "notify.telegram.test",
				ResourceType: "notify_telegram_config",
				ResourceID:   "1",
				IP:           auth.ClientIP(r),
				Status:       audit.StatusOK,
			})
		}
		apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func (s *Service) handlePreviewTelegram(w http.ResponseWriter, r *http.Request) {
	var req PreviewRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
			return
		}
	}
	res, err := s.Preview(req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleListNodeSilences(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListNodeSilences(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleUpsertNodeSilence(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.PrincipalFromContext(r.Context())
		var req UpsertNodeSilenceRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
			return
		}
		item, err := s.SetNodeSilence(r.Context(), req, "admin")
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if auditSvc != nil && p != nil {
			_ = auditSvc.RecordMap(r.Context(), audit.Entry{
				ActorType:    p.ActorType,
				ActorID:      p.AdminID,
				TokenID:      p.TokenID,
				ClientName:   p.ClientName,
				Action:       "notify.node_silence.upsert",
				ResourceType: "notify_node_silences",
				ResourceID:   item.NodeUUID + ":" + item.Scope,
				IP:           auth.ClientIP(r),
				Status:       audit.StatusOK,
			}, map[string]any{
				"node_uuid": item.NodeUUID,
				"node_name": item.NodeName,
				"scope":     item.Scope,
				"duration":  req.Duration,
				"until_at":  item.UntilAt,
			})
		}
		apierr.WriteJSON(w, http.StatusOK, item)
	}
}

func (s *Service) handleDeleteNodeSilence(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.PrincipalFromContext(r.Context())
		nodeUUID := r.PathValue("node_uuid")
		scope := r.PathValue("scope")
		if err := s.DeleteNodeSilence(r.Context(), nodeUUID, scope); err != nil {
			apierr.WriteError(w, err)
			return
		}
		if auditSvc != nil && p != nil {
			_ = auditSvc.RecordMap(r.Context(), audit.Entry{
				ActorType:    p.ActorType,
				ActorID:      p.AdminID,
				TokenID:      p.TokenID,
				ClientName:   p.ClientName,
				Action:       "notify.node_silence.delete",
				ResourceType: "notify_node_silences",
				ResourceID:   nodeUUID + ":" + scope,
				IP:           auth.ClientIP(r),
				Status:       audit.StatusOK,
			}, map[string]any{
				"node_uuid": nodeUUID,
				"scope":     scope,
			})
		}
		apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
