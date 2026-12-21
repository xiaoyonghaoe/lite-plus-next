package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

type installStatusResponse struct {
	Installed bool `json:"installed"`
}

type installSetupRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type installSetupResponse struct {
	Admin *auth.AdminInfo `json:"admin"`
}

func (s *Server) handleInstallStatus(w http.ResponseWriter, r *http.Request) {
	installed, err := s.auth.IsInstalled(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, installStatusResponse{Installed: installed})
}

func (s *Server) handleInstallSetup(w http.ResponseWriter, r *http.Request) {
	var req installSetupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}

	admin, err := s.auth.InitializeAdmin(r.Context(), strings.TrimSpace(req.Username), req.Password)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}

	rawTok, sess, err := s.auth.CreateSession(r.Context(), admin.ID, auth.ClientIP(r), r.UserAgent(), true)
	if err == nil {
		s.auth.SetSessionCookie(w, rawTok, sess.ExpiresAt)
	}

	_ = s.audit.RecordMap(r.Context(), audit.Entry{
		ActorType:    audit.ActorAdmin,
		ActorID:      admin.ID,
		ClientName:   "web-install",
		Action:       "install.setup",
		ResourceType: "admin",
		ResourceID:   admin.ID,
		IP:           auth.ClientIP(r),
		Status:       audit.StatusOK,
	}, map[string]any{"username": admin.Username})

	apierr.WriteJSON(w, http.StatusCreated, installSetupResponse{Admin: admin})
}
