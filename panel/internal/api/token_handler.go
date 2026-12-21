package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

type createTokenRequest struct {
	Name      string     `json:"name"`
	Scope     auth.Scope `json:"scope"`
	ExpiresAt *string    `json:"expires_at,omitempty"`
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	items, err := s.auth.ListAPITokens(r.Context(), p.AdminID)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var req createTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}

	var expPtr *time.Time
	if req.ExpiresAt != nil && *req.ExpiresAt != "" {
		t, err := db.ParseUTC(*req.ExpiresAt)
		if err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "expires_at must be valid RFC3339 UTC timestamp").WithField("expires_at"))
			return
		}
		expPtr = &t
	}

	res, err := s.auth.CreateAPIToken(r.Context(), p.AdminID, req.Name, req.Scope, expPtr)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}

	_ = s.audit.RecordMap(r.Context(), audit.Entry{
		ActorType:    audit.ActorAdmin,
		ActorID:      p.AdminID,
		ClientName:   p.ClientName,
		Action:       "tokens.create",
		ResourceType: "api_token",
		ResourceID:   res.Summary.ID,
		IP:           auth.ClientIP(r),
		Status:       audit.StatusOK,
	}, map[string]any{"name": res.Summary.Name, "scope": res.Summary.Scope})

	apierr.WriteJSON(w, http.StatusCreated, res)
}

func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	id := r.PathValue("id")
	if err := s.auth.RevokeAPIToken(r.Context(), p.AdminID, id); err != nil {
		apierr.WriteError(w, err)
		return
	}

	_ = s.audit.Record(r.Context(), audit.Entry{
		ActorType:    audit.ActorAdmin,
		ActorID:      p.AdminID,
		ClientName:   p.ClientName,
		Action:       "tokens.revoke",
		ResourceType: "api_token",
		ResourceID:   id,
		IP:           auth.ClientIP(r),
		Status:       audit.StatusOK,
	})

	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
