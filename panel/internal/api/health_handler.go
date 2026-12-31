package api

import (
	"net/http"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/buildinfo"
)

// Version and Commit are injected at build time via:
// -ldflags "-X github.com/lite-plus/lite-plus-next/panel/internal/api.Version=... -X github.com/lite-plus/lite-plus-next/panel/internal/api.Commit=..."
// or via shared/buildinfo.Version.
var (
	Version = buildinfo.Version
	Commit  = buildinfo.Commit
)

// EffectiveVersion returns the panel's semantic build version.
func EffectiveVersion() string {
	if Version != "" && Version != "3.0.0" {
		return Version
	}
	if buildinfo.Version != "" {
		return buildinfo.Version
	}
	return Version
}

type healthResponse struct {
	Status      string `json:"status"`
	Version     string `json:"version"`
	Commit      string `json:"commit,omitempty"`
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
		Version:     EffectiveVersion(),
		Commit:      Commit,
		Installed:   installed,
		OnlineNodes: len(s.hub.OnlineNodes()),
		ServerTime:  db.FormatUTC(db.NowUTC()),
	})
}
