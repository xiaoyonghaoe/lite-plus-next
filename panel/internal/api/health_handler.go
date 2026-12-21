package api

import (
	"net/http"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

// Version is injected at build time or defaults to milestone1 dev tag.
const Version = "2.0.0-m1"

type healthResponse struct {
	Status      string `json:"status"`
	Version     string `json:"version"`
	Installed   bool   `json:"installed"`
	OnlineNodes int    `json:"online_nodes"`
	ServerTime  string `json:"server_time"`
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	installed, err := s.auth.IsInstalled(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, healthResponse{
		Status:      "ok",
		Version:     Version,
		Installed:   installed,
		OnlineNodes: len(s.hub.OnlineNodes()),
		ServerTime:  db.FormatUTC(db.NowUTC()),
	})
}
