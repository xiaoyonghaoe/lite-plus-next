package api

import (
	"net/http"
	"strconv"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))

	items, total, err := s.audit.List(r.Context(), audit.QueryFilter{
		ActorType: q.Get("actor_type"),
		Action:    q.Get("action"),
		Status:    q.Get("status"),
		Limit:     limit,
		Offset:    offset,
	})
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"total": total,
	})
}
