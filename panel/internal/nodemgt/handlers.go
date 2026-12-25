package nodemgt

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

// RegisterRoutes mounts all NodeMgt /api/v1/* endpoints and binds WSS handlers to deps.Hub.
// Signature matches api.ModuleRegistrar cleanly for Phase 3 wiring.
func (s *Service) RegisterRoutes(mux *http.ServeMux, deps api.RouteDeps) {
	if deps.Hub != nil {
		s.RegisterWSSHandlers(deps.Hub)
	}

	readScoped := func(h http.HandlerFunc) http.Handler {
		return deps.Auth.Authenticate(deps.Auth.RequireScope(auth.ScopeAIRead, deps.Audit)(h))
	}
	operateScoped := func(h http.HandlerFunc) http.Handler {
		return deps.Auth.Authenticate(deps.Auth.RequireScope(auth.ScopeAIOperate, deps.Audit)(h))
	}

	// Inbounds & Virtual Inbounds
	mux.Handle("GET /api/v1/inbounds", readScoped(s.handleListInbounds))
	mux.Handle("POST /api/v1/inbounds", operateScoped(s.handleCreateInbound(deps.Audit)))
	mux.Handle("POST /api/v1/inbounds/parse-uri", readScoped(s.handleParseInboundShareURI))
	mux.Handle("POST /api/v1/inbounds/reorder", operateScoped(s.handleReorderInbounds(deps.Audit)))
	mux.Handle("POST /api/v1/inbounds/reality-probe", readScoped(s.handleRealityProbe))
	mux.Handle("GET /api/v1/inbounds/reality-sni-catalog", readScoped(s.handleGetRealitySNICatalog))
	mux.Handle("POST /api/v1/inbounds/reality-sni-catalog/refresh", operateScoped(s.handleRefreshRealitySNICatalog(deps.Audit)))
	mux.Handle("GET /api/v1/inbounds/{id}", readScoped(s.handleGetInbound))
	mux.Handle("PUT /api/v1/inbounds/{id}", operateScoped(s.handleUpdateInbound(deps.Audit)))
	mux.Handle("DELETE /api/v1/inbounds/{id}", operateScoped(s.handleDeleteInbound(deps.Audit)))
	mux.Handle("POST /api/v1/inbounds/{id}/resync", operateScoped(s.handleResyncInbound(deps.Audit)))

	mux.Handle("GET /api/v1/inbounds/{id}/virtual-inbounds", readScoped(s.handleListVirtualInbounds))
	mux.Handle("POST /api/v1/inbounds/{id}/virtual-inbounds", operateScoped(s.handleCreateVirtualInbound(deps.Audit)))
	mux.Handle("PATCH /api/v1/inbounds/{id}/virtual-inbounds/{vid}", operateScoped(s.handleRenameVirtualInbound(deps.Audit)))
	mux.Handle("DELETE /api/v1/inbounds/{id}/virtual-inbounds/{vid}", operateScoped(s.handleDeleteVirtualInbound(deps.Audit)))

	// Certs & Decoy Sites
	mux.Handle("GET /api/v1/certs", readScoped(s.handleListCerts))
	mux.Handle("POST /api/v1/certs", operateScoped(s.handleCreateCert(deps.Audit)))
	mux.Handle("GET /api/v1/certs/{id}", readScoped(s.handleGetCert))
	mux.Handle("POST /api/v1/certs/{id}/bind", operateScoped(s.handleBindRootCert(deps.Audit)))
	mux.Handle("POST /api/v1/certs/{id}/renew", operateScoped(s.handleRenewCert(deps.Audit)))
	mux.Handle("DELETE /api/v1/certs/{id}", operateScoped(s.handleDeleteCert(deps.Audit)))

	mux.Handle("GET /api/v1/decoys", readScoped(s.handleListDecoys))
	mux.Handle("POST /api/v1/decoys", operateScoped(s.handleCreateDecoy(deps.Audit)))
	mux.Handle("GET /api/v1/decoys/{id}", readScoped(s.handleGetDecoy))
	mux.Handle("PUT /api/v1/decoys/{id}", operateScoped(s.handleUpdateDecoy(deps.Audit)))
	mux.Handle("DELETE /api/v1/decoys/{id}", operateScoped(s.handleDeleteDecoy(deps.Audit)))

	// Custom Decoy Templates (ZIP upload + authenticated Agent bundle download)
	mux.Handle("GET /api/v1/decoy-templates", readScoped(s.handleListDecoyTemplates))
	mux.Handle("POST /api/v1/decoy-templates/upload", operateScoped(s.handleUploadDecoyTemplate(deps.Audit)))
	mux.Handle("DELETE /api/v1/decoy-templates/{slug}", operateScoped(s.handleDeleteDecoyTemplate(deps.Audit)))
	mux.HandleFunc("GET /api/agent/decoy-templates/{slug}/bundle.zip", s.handleAgentDownloadDecoyTemplate)

	// Simple Single-Hop Outbounds & Parallel Probing
	mux.Handle("GET /api/v1/outbounds", readScoped(s.handleListOutbounds))
	mux.Handle("POST /api/v1/outbounds", operateScoped(s.handleCreateOutbound(deps.Audit)))
	mux.Handle("POST /api/v1/outbounds/parse-uri", readScoped(s.handleParseShareURI))
	mux.Handle("POST /api/v1/outbounds/from-inbound", readScoped(s.handleOutboundFromInbound))
	mux.Handle("POST /api/v1/outbounds/probe", readScoped(s.handleProbeOutbound))
	mux.Handle("GET /api/v1/outbounds/{id}", readScoped(s.handleGetOutbound))
	mux.Handle("PUT /api/v1/outbounds/{id}", operateScoped(s.handleUpdateOutbound(deps.Audit)))
	mux.Handle("DELETE /api/v1/outbounds/{id}", operateScoped(s.handleDeleteOutbound(deps.Audit)))
	mux.Handle("POST /api/v1/outbounds/{id}/probe", readScoped(s.handleProbeOutboundByID))

	// Routes, GeoData & Hit Tester
	mux.Handle("GET /api/v1/routes", readScoped(s.handleListRoutes))
	mux.Handle("POST /api/v1/routes", operateScoped(s.handleCreateRoute(deps.Audit)))
	mux.Handle("POST /api/v1/routes/reorder", operateScoped(s.handleReorderRoutes(deps.Audit)))
	mux.Handle("POST /api/v1/routes/test", readScoped(s.handleTestRoute))
	mux.Handle("GET /api/v1/routes/{id}", readScoped(s.handleGetRoute))
	mux.Handle("PUT /api/v1/routes/{id}", operateScoped(s.handleUpdateRoute(deps.Audit)))
	mux.Handle("DELETE /api/v1/routes/{id}", operateScoped(s.handleDeleteRoute(deps.Audit)))

	// Virtual Route Groups (1:1 Inbound/Virtual-Inbound Binding) & Infinite Topology Canvas
	mux.Handle("GET /api/v1/route-groups", readScoped(s.handleListRouteGroups))
	mux.Handle("POST /api/v1/route-groups", operateScoped(s.handleCreateRouteGroup(deps.Audit)))
	mux.Handle("GET /api/v1/route-groups/{id}", readScoped(s.handleGetRouteGroup))
	mux.Handle("PUT /api/v1/route-groups/{id}", operateScoped(s.handleUpdateRouteGroup(deps.Audit)))
	mux.Handle("DELETE /api/v1/route-groups/{id}", operateScoped(s.handleDeleteRouteGroup(deps.Audit)))
	mux.Handle("POST /api/v1/route-groups/bind", operateScoped(s.handleBindRouteGroupSource(deps.Audit)))

	mux.Handle("GET /api/v1/topology/graph", readScoped(s.handleGetTopologyGraph))
	mux.Handle("PUT /api/v1/topology/layout", operateScoped(s.handleSaveTopologyLayout))
	mux.Handle("POST /api/v1/topology/apply", operateScoped(s.handleApplyTopologyBatch(deps.Audit)))

	mux.Handle("GET /api/v1/geodata/config", readScoped(s.handleGetGeoConfig))
	mux.Handle("PUT /api/v1/geodata/config", operateScoped(s.handleUpdateGeoConfig(deps.Audit)))
	mux.Handle("GET /api/v1/geodata/catalog", readScoped(s.handleGetGeoCatalog))
	mux.Handle("GET /api/v1/geodata/rules/{kind}/{code}", readScoped(s.handleGetGeoRuleContent))
	mux.Handle("POST /api/v1/geodata/sync", operateScoped(s.handleSyncGeoManifest(deps.Audit)))
	mux.Handle("GET /api/v1/geodata/export/shadowrocket", readScoped(s.handleExportShadowrocket))

	// Users, Quotas, Credentials, Online IPs
	mux.Handle("GET /api/v1/users", readScoped(s.handleListUsers))
	mux.Handle("POST /api/v1/users", operateScoped(s.handleCreateUser(deps.Audit)))
	mux.Handle("GET /api/v1/users/{id}", readScoped(s.handleGetUser))
	mux.Handle("PUT /api/v1/users/{id}", operateScoped(s.handleUpdateUser(deps.Audit)))
	mux.Handle("DELETE /api/v1/users/{id}", operateScoped(s.handleDeleteUser(deps.Audit)))
	mux.Handle("GET /api/v1/users/{id}/credentials", readScoped(s.handleListUserCredentials))
	mux.Handle("POST /api/v1/users/{id}/credentials/rotate", operateScoped(s.handleRotateUserCredentials(deps.Audit)))
	mux.Handle("POST /api/v1/users/{id}/credentials/{cred_id}/revoke", operateScoped(s.handleRevokeUserCredential(deps.Audit)))
	mux.Handle("POST /api/v1/users/{id}/subscriptions/rotate", operateScoped(s.handleRotateUserSubscription(deps.Audit)))
	mux.Handle("POST /api/v1/users/{id}/renew", operateScoped(s.handleRenewUser(deps.Audit)))
	mux.Handle("POST /api/v1/users/{id}/topup", operateScoped(s.handleTopupUser(deps.Audit)))
	mux.Handle("POST /api/v1/users/{id}/reset-usage", operateScoped(s.handleResetUserUsage(deps.Audit)))
	mux.Handle("GET /api/v1/users/{id}/online-ips", readScoped(s.handleListOnlineIPs))
	mux.Handle("POST /api/v1/users/{id}/clear-ips", operateScoped(s.handleClearOnlineIPs(deps.Audit)))
	mux.Handle("POST /api/v1/users/{id}/kick", operateScoped(s.handleKickUser(deps.Audit)))

	// 3-Tier Traffic & Domain Stats
	mux.Handle("GET /api/v1/stats/config", readScoped(s.handleGetStatsConfig))
	mux.Handle("PUT /api/v1/stats/config", operateScoped(s.handleUpdateStatsConfig(deps.Audit)))
	mux.Handle("GET /api/v1/stats/nodes", readScoped(s.handleNodeUsageStats))
	mux.Handle("GET /api/v1/stats/domains", readScoped(s.handleDomainStats))

	// Panel Public Access Lockdown & Admin Proxy-User Routing (Session-Only)
	sessionOnly := func(h http.HandlerFunc) http.Handler {
		return deps.Auth.Authenticate(deps.Auth.RequireSessionOnly(deps.Audit)(h))
	}
	mux.Handle("GET /api/v1/settings/panel-access", readScoped(s.handleGetPanelAccess))
	mux.Handle("PUT /api/v1/settings/panel-access", sessionOnly(s.handleUpdatePanelAccess(deps.Audit)))
}

func readBodyLimited(r *http.Request) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r.Body, 2*1024*1024))
}

func (s *Service) handleListInbounds(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListInbounds(r.Context(), r.URL.Query().Get("node_uuid"), r.URL.Query().Get("protocol"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleGetInbound(w http.ResponseWriter, r *http.Request) {
	item, err := s.GetInbound(r.Context(), r.PathValue("id"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, item)
}

func (s *Service) handleCreateInbound(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := readBodyLimited(r)
		if err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "failed to read body"))
			return
		}
		idemKey := r.Header.Get("Idempotency-Key")
		if status, cached, hit, ierr := s.handleIdempotency(r.Context(), "inbound.create", idemKey, raw); ierr != nil {
			apierr.WriteError(w, ierr)
			return
		} else if hit {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(status)
			_, _ = w.Write(cached)
			return
		}

		var in InboundInput
		if err := json.Unmarshal(raw, &in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		item, dry, err := s.CreateInbound(r.Context(), in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if dry != nil {
			apierr.WriteJSON(w, http.StatusOK, dry)
			return
		}
		s.saveIdempotency(r.Context(), "inbound.create", idemKey, raw, http.StatusCreated, item)
		recordAudit(r, auditSvc, "nodemgt.inbound.create", "inbound", item.ID, map[string]any{
			"name": item.Name, "protocol": item.Protocol, "core": item.Core, "port": item.Port,
		})
		apierr.WriteJSON(w, http.StatusCreated, item)
	}
}

func (s *Service) handleUpdateInbound(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		raw, err := readBodyLimited(r)
		if err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "failed to read body"))
			return
		}
		idemKey := r.Header.Get("Idempotency-Key")
		scope := "inbound.update:" + id
		if status, cached, hit, ierr := s.handleIdempotency(r.Context(), scope, idemKey, raw); ierr != nil {
			apierr.WriteError(w, ierr)
			return
		} else if hit {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(status)
			_, _ = w.Write(cached)
			return
		}

		var in InboundInput
		if err := json.Unmarshal(raw, &in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		item, dry, err := s.UpdateInbound(r.Context(), id, in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if dry != nil {
			apierr.WriteJSON(w, http.StatusOK, dry)
			return
		}
		s.saveIdempotency(r.Context(), scope, idemKey, raw, http.StatusOK, item)
		recordAudit(r, auditSvc, "nodemgt.inbound.update", "inbound", item.ID, map[string]any{"name": item.Name, "port": item.Port})
		apierr.WriteJSON(w, http.StatusOK, item)
	}
}

func (s *Service) handleDeleteInbound(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		dryRun := strings.EqualFold(r.URL.Query().Get("dry_run"), "true")
		dry, err := s.DeleteInbound(r.Context(), id, dryRun)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if dry != nil {
			apierr.WriteJSON(w, http.StatusOK, dry)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.inbound.delete", "inbound", id, nil)
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

func (s *Service) handleResyncInbound(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		inb, err := s.GetInbound(r.Context(), id)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if inb.SourceType == InboundSourceExternal {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "external inbounds are not deployed to managed nodes and cannot be resynced"))
			return
		}
		_ = s.PushNodeSnapshot(r.Context(), inb.NodeUUID)
		s.attachInboundSyncState(inb)
		recordAudit(r, auditSvc, "nodemgt.inbound.resync", "inbound", id, map[string]any{
			"node_uuid":   inb.NodeUUID,
			"sync_status": inb.SyncStatus,
		})
		apierr.WriteJSON(w, http.StatusOK, inb)
	}
}

func (s *Service) handleParseInboundShareURI(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URI string `json:"uri"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
		return
	}
	draft, err := ParseShareURIForInbound(body.URI)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, draft)
}

func (s *Service) handleReorderInbounds(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			IDs []string `json:"ids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		if err := s.ReorderInbounds(r.Context(), body.IDs); err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.inbound.reorder", "inbound", "", map[string]any{"count": len(body.IDs)})
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

func (s *Service) handleRealityProbe(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeUUID   string `json:"node_uuid"`
		Target     string `json:"target"`
		ServerName string `json:"server_name"`
		TimeoutSec int    `json:"timeout_sec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
		return
	}
	res, err := s.ProbeReality(r.Context(), body.NodeUUID, body.Target, body.ServerName, body.TimeoutSec)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleGetRealitySNICatalog(w http.ResponseWriter, r *http.Request) {
	cat := s.GetRealitySNICatalog(r.Context())
	apierr.WriteJSON(w, http.StatusOK, cat)
}

func (s *Service) handleRefreshRealitySNICatalog(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cat, err := s.RefreshRealitySNICatalog(r.Context())
		if err != nil && len(cat.Groups) == 0 {
			apierr.WriteError(w, apierr.Internal("failed refreshing SNI catalog: "+err.Error()))
			return
		}
		recordAudit(r, auditSvc, "nodemgt.reality_sni_catalog.refresh", "system", "reality_sni_catalog", map[string]any{
			"from_remote": cat.FromRemote,
			"groups":      len(cat.Groups),
		})
		apierr.WriteJSON(w, http.StatusOK, cat)
	}
}

func (s *Service) handleListVirtualInbounds(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListVirtualInbounds(r.Context(), r.PathValue("id"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateVirtualInbound(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		inbID := r.PathValue("id")
		var body struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		v, err := s.CreateVirtualInbound(r.Context(), inbID, body.Name)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.virtual_inbound.create", "virtual_inbound", strconv.FormatInt(v.ID, 10), map[string]any{"name": v.Name})
		apierr.WriteJSON(w, http.StatusCreated, v)
	}
}

func (s *Service) handleRenameVirtualInbound(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		inbID := r.PathValue("id")
		vid, err := strconv.ParseInt(r.PathValue("vid"), 10, 64)
		if err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid virtual_inbound id"))
			return
		}
		var body struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		v, err := s.RenameVirtualInbound(r.Context(), inbID, vid, body.Name)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.virtual_inbound.rename", "virtual_inbound", strconv.FormatInt(v.ID, 10), map[string]any{"name": v.Name})
		apierr.WriteJSON(w, http.StatusOK, v)
	}
}

func (s *Service) handleDeleteVirtualInbound(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		inbID := r.PathValue("id")
		vid, err := strconv.ParseInt(r.PathValue("vid"), 10, 64)
		if err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid virtual_inbound id"))
			return
		}
		if err := s.DeleteVirtualInbound(r.Context(), inbID, vid); err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.virtual_inbound.delete", "virtual_inbound", strconv.FormatInt(vid, 10), nil)
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

// Certs & Decoys handlers
func (s *Service) handleListCerts(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListCerts(r.Context(), r.URL.Query().Get("mode"), r.URL.Query().Get("node_uuid"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleGetCert(w http.ResponseWriter, r *http.Request) {
	c, err := s.GetCert(r.Context(), r.PathValue("id"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, c)
}

func (s *Service) handleCreateCert(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in CertInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		if r.URL.Query().Get("sync") != "1" && (in.Mode == "root" || in.Mode == "acme") {
			in.Async = true
		}
		c, dry, err := s.CreateCert(r.Context(), in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if dry != nil {
			apierr.WriteJSON(w, http.StatusOK, dry)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.cert.create", "cert", c.ID, map[string]any{"mode": c.Mode, "domain": c.Domain, "status": c.Status})
		apierr.WriteJSON(w, http.StatusCreated, c)
	}
}

func (s *Service) handleBindRootCert(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var in BindRootCertInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		c, err := s.BindRootCertToNode(r.Context(), id, in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.cert.bind", "cert", c.ID, map[string]any{"node_uuid": in.NodeUUID, "share_domain": c.ShareDomain})
		apierr.WriteJSON(w, http.StatusCreated, c)
	}
}

func (s *Service) handleRenewCert(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var (
			c   *Cert
			err error
		)
		if r.URL.Query().Get("sync") == "1" {
			c, err = s.RenewCert(r.Context(), id)
		} else {
			c, err = s.RenewCertAsync(r.Context(), id)
		}
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.cert.renew", "cert", c.ID, map[string]any{"domain": c.Domain, "status": c.Status})
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "cert": c})
	}
}

func (s *Service) handleDeleteCert(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := s.DeleteCert(r.Context(), id); err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.cert.delete", "cert", id, nil)
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

func (s *Service) handleListDecoys(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListDecoySites(r.Context(), r.URL.Query().Get("node_uuid"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleGetDecoy(w http.ResponseWriter, r *http.Request) {
	d, err := s.GetDecoySite(r.Context(), r.PathValue("id"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, d)
}

func (s *Service) handleCreateDecoy(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in DecoySiteInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		if r.URL.Query().Get("sync") != "1" {
			in.Async = true
		}
		d, dry, err := s.CreateDecoySite(r.Context(), in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if dry != nil {
			apierr.WriteJSON(w, http.StatusOK, dry)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.decoy.create", "decoy_site", d.ID, map[string]any{"domain": d.Domain, "node_uuid": d.NodeUUID})
		apierr.WriteJSON(w, http.StatusCreated, d)
	}
}

func (s *Service) handleUpdateDecoy(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var in DecoySiteInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		if r.URL.Query().Get("sync") != "1" {
			in.Async = true
		}
		d, dry, err := s.UpdateDecoySite(r.Context(), id, in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if dry != nil {
			apierr.WriteJSON(w, http.StatusOK, dry)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.decoy.update", "decoy_site", d.ID, map[string]any{"domain": d.Domain})
		apierr.WriteJSON(w, http.StatusOK, d)
	}
}

func (s *Service) handleDeleteDecoy(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		delDNS := strings.EqualFold(r.URL.Query().Get("delete_dns"), "true")
		var err error
		if r.URL.Query().Get("sync") == "1" {
			err = s.DeleteDecoySite(r.Context(), id, delDNS)
		} else {
			err = s.DeleteDecoySiteAsync(r.Context(), id, delDNS)
		}
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.decoy.delete", "decoy_site", id, map[string]any{"delete_dns": delDNS})
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "delete_dns": delDNS})
	}
}

// Outbounds handlers
func (s *Service) handleListOutbounds(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListOutbounds(r.Context(), r.URL.Query().Get("node_uuid"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleGetOutbound(w http.ResponseWriter, r *http.Request) {
	item, err := s.GetOutbound(r.Context(), r.PathValue("id"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, item)
}

func (s *Service) handleCreateOutbound(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := readBodyLimited(r)
		if err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "failed to read body"))
			return
		}
		idemKey := r.Header.Get("Idempotency-Key")
		if status, cached, hit, ierr := s.handleIdempotency(r.Context(), "outbound.create", idemKey, raw); ierr != nil {
			apierr.WriteError(w, ierr)
			return
		} else if hit {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(status)
			_, _ = w.Write(cached)
			return
		}
		var in OutboundInput
		if err := json.Unmarshal(raw, &in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		ob, dry, err := s.CreateOutbound(r.Context(), in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if dry != nil {
			apierr.WriteJSON(w, http.StatusOK, dry)
			return
		}
		s.saveIdempotency(r.Context(), "outbound.create", idemKey, raw, http.StatusCreated, ob)
		recordAudit(r, auditSvc, "nodemgt.outbound.create", "outbound", ob.ID, map[string]any{"tag": ob.Tag, "protocol": ob.Protocol})
		apierr.WriteJSON(w, http.StatusCreated, ob)
	}
}

func (s *Service) handleUpdateOutbound(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var in OutboundInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		ob, dry, err := s.UpdateOutbound(r.Context(), id, in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if dry != nil {
			apierr.WriteJSON(w, http.StatusOK, dry)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.outbound.update", "outbound", ob.ID, map[string]any{"tag": ob.Tag})
		apierr.WriteJSON(w, http.StatusOK, ob)
	}
}

func (s *Service) handleDeleteOutbound(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := s.DeleteOutbound(r.Context(), id); err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.outbound.delete", "outbound", id, nil)
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

func (s *Service) handleParseShareURI(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URI string `json:"uri"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
		return
	}
	draft, err := ParseShareURI(body.URI)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, draft)
}

func (s *Service) handleOutboundFromInbound(w http.ResponseWriter, r *http.Request) {
	inboundID := strings.TrimSpace(r.URL.Query().Get("inbound_id"))
	if inboundID == "" {
		var body struct {
			InboundID string `json:"inbound_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		inboundID = strings.TrimSpace(body.InboundID)
	}
	draft, err := s.BuildOutboundFromInbound(r.Context(), inboundID)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, draft)
}

func (s *Service) handleProbeOutbound(w http.ResponseWriter, r *http.Request) {
	var req OutboundProbeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
		return
	}
	results, err := s.ProbeOutbound(r.Context(), req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"results": results})
}

func (s *Service) handleProbeOutboundByID(w http.ResponseWriter, r *http.Request) {
	var req OutboundProbeRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	req.OutboundID = r.PathValue("id")
	results, err := s.ProbeOutbound(r.Context(), req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"results": results})
}

// Routes & GeoData handlers
func (s *Service) handleListRoutes(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListRoutes(r.Context(), r.URL.Query().Get("node_uuid"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleGetRoute(w http.ResponseWriter, r *http.Request) {
	item, err := s.GetRoute(r.Context(), r.PathValue("id"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, item)
}

func (s *Service) handleCreateRoute(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := readBodyLimited(r)
		if err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "failed to read body"))
			return
		}
		idemKey := r.Header.Get("Idempotency-Key")
		if status, cached, hit, ierr := s.handleIdempotency(r.Context(), "route.create", idemKey, raw); ierr != nil {
			apierr.WriteError(w, ierr)
			return
		} else if hit {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(status)
			_, _ = w.Write(cached)
			return
		}
		var in RouteInput
		if err := json.Unmarshal(raw, &in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		rt, dry, err := s.CreateRoute(r.Context(), in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if dry != nil {
			apierr.WriteJSON(w, http.StatusOK, dry)
			return
		}
		s.saveIdempotency(r.Context(), "route.create", idemKey, raw, http.StatusCreated, rt)
		recordAudit(r, auditSvc, "nodemgt.route.create", "route", rt.ID, map[string]any{"name": rt.Name, "target": rt.TargetOutboundTag})
		apierr.WriteJSON(w, http.StatusCreated, rt)
	}
}

func (s *Service) handleUpdateRoute(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var in RouteInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		rt, dry, err := s.UpdateRoute(r.Context(), id, in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if dry != nil {
			apierr.WriteJSON(w, http.StatusOK, dry)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.route.update", "route", rt.ID, map[string]any{"name": rt.Name})
		apierr.WriteJSON(w, http.StatusOK, rt)
	}
}

func (s *Service) handleDeleteRoute(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := s.DeleteRoute(r.Context(), id); err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.route.delete", "route", id, nil)
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

func (s *Service) handleReorderRoutes(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			IDs []string `json:"ids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		if err := s.ReorderRoutes(r.Context(), in.IDs); err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.route.reorder", "route", "batch", map[string]any{"count": len(in.IDs)})
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

func (s *Service) handleTestRoute(w http.ResponseWriter, r *http.Request) {
	var req RouteTestRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
		return
	}
	res, err := s.TestRoute(r.Context(), req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleGetGeoConfig(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.GetGeoDataConfig(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, cfg)
}

func (s *Service) handleUpdateGeoConfig(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in GeoDataConfig
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		cfg, err := s.UpdateGeoDataConfig(r.Context(), in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.geodata.config.update", "geodata", "config", map[string]any{"owner_repo": cfg.OwnerRepo})
		apierr.WriteJSON(w, http.StatusOK, cfg)
	}
}

func (s *Service) handleGetGeoCatalog(w http.ResponseWriter, r *http.Request) {
	cat, err := s.GetGeoCatalog(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, cat)
}

func (s *Service) handleGetGeoRuleContent(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	code := r.PathValue("code")
	q := r.URL.Query().Get("q")
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	res, err := s.GetGeoRuleContent(r.Context(), kind, code, q, offset, limit)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleSyncGeoManifest(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		manifest, changed, err := s.SyncGeoManifest(r.Context())
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.geodata.sync", "geodata", "manifest", map[string]any{"changed": changed, "version": manifest.Version})
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"changed": changed, "manifest": manifest})
	}
}

func (s *Service) handleExportShadowrocket(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	text, err := s.ExportShadowrocketRules(r.Context(), kind)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(text))
}

// Users & Stats handlers
func (s *Service) handleListUsers(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListUsers(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleGetUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, u)
}

func (s *Service) handleCreateUser(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := readBodyLimited(r)
		if err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "failed to read body"))
			return
		}
		idemKey := r.Header.Get("Idempotency-Key")
		if status, cached, hit, ierr := s.handleIdempotency(r.Context(), "user.create", idemKey, raw); ierr != nil {
			apierr.WriteError(w, ierr)
			return
		} else if hit {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(status)
			_, _ = w.Write(cached)
			return
		}
		var in ProxyUserInput
		if err := json.Unmarshal(raw, &in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		u, dry, err := s.CreateUser(r.Context(), in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if dry != nil {
			apierr.WriteJSON(w, http.StatusOK, dry)
			return
		}
		s.saveIdempotency(r.Context(), "user.create", idemKey, raw, http.StatusCreated, u)
		recordAudit(r, auditSvc, "nodemgt.user.create", "proxy_user", u.ID, map[string]any{"username": u.Username})
		apierr.WriteJSON(w, http.StatusCreated, u)
	}
}

func (s *Service) handleUpdateUser(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var in ProxyUserInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		u, dry, err := s.UpdateUser(r.Context(), id, in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if dry != nil {
			apierr.WriteJSON(w, http.StatusOK, dry)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.user.update", "proxy_user", u.ID, map[string]any{"username": u.Username, "status": u.Status})
		apierr.WriteJSON(w, http.StatusOK, u)
	}
}

func (s *Service) handleDeleteUser(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := s.DeleteUser(r.Context(), id); err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.user.delete", "proxy_user", id, nil)
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

func (s *Service) handleListUserCredentials(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListUserCredentials(r.Context(), r.PathValue("id"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleRotateUserCredentials(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID := r.PathValue("id")
		var body struct {
			InboundID        string `json:"inbound_id"`
			VirtualInboundID *int64 `json:"virtual_inbound_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		n, err := s.RotateUserCredentials(r.Context(), userID, body.InboundID, body.VirtualInboundID)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.user.credentials.rotate", "proxy_user", userID, map[string]any{"rotated": n})
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"rotated": n})
	}
}

func (s *Service) handleRevokeUserCredential(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID := r.PathValue("id")
		credID, err := strconv.ParseInt(r.PathValue("cred_id"), 10, 64)
		if err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid cred_id"))
			return
		}
		if err := s.RevokeUserCredential(r.Context(), userID, credID); err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.user.credential.revoke", "user_credential", strconv.FormatInt(credID, 10), nil)
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

func (s *Service) handleRotateUserSubscription(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID := r.PathValue("id")
		sub, err := s.RotateUserSubscription(r.Context(), userID)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.user.subscription.rotate", "proxy_user", userID, nil)
		apierr.WriteJSON(w, http.StatusOK, sub)
	}
}

func (s *Service) handleRenewUser(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID := r.PathValue("id")
		var in RenewUserInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		if in.OperationID == "" {
			in.OperationID = r.Header.Get("Idempotency-Key")
		}
		u, err := s.RenewUser(r.Context(), userID, in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.user.renew", "proxy_user", userID, map[string]any{"extend_days": in.ExtendDays})
		apierr.WriteJSON(w, http.StatusOK, u)
	}
}

func (s *Service) handleTopupUser(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID := r.PathValue("id")
		var body struct {
			ExtraBytes int64 `json:"extra_bytes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		u, err := s.TopupUser(r.Context(), userID, body.ExtraBytes)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.user.topup", "proxy_user", userID, map[string]any{"extra_bytes": body.ExtraBytes})
		apierr.WriteJSON(w, http.StatusOK, u)
	}
}

func (s *Service) handleResetUserUsage(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID := r.PathValue("id")
		u, err := s.ResetUserUsage(r.Context(), userID)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.user.reset_usage", "proxy_user", userID, nil)
		apierr.WriteJSON(w, http.StatusOK, u)
	}
}

func (s *Service) handleListOnlineIPs(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListOnlineIPs(r.Context(), r.PathValue("id"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleClearOnlineIPs(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID := r.PathValue("id")
		if err := s.ClearOnlineIPs(r.Context(), userID); err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.user.clear_ips", "proxy_user", userID, nil)
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

func (s *Service) handleKickUser(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID := r.PathValue("id")
		nodes, err := s.KickUser(r.Context(), userID)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.user.kick", "proxy_user", userID, map[string]any{"nodes": nodes})
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "nodes": nodes})
	}
}

func (s *Service) handleGetStatsConfig(w http.ResponseWriter, r *http.Request) {
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"stats_enabled": s.GetStatsEnabled(r.Context())})
}

func (s *Service) handleUpdateStatsConfig(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			StatsEnabled bool `json:"stats_enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		if err := s.SetStatsEnabled(r.Context(), body.StatsEnabled); err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.stats.config.update", "stats", "config", map[string]any{"stats_enabled": body.StatsEnabled})
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"stats_enabled": body.StatsEnabled})
	}
}

func (s *Service) handleNodeUsageStats(w http.ResponseWriter, r *http.Request) {
	res, err := s.QueryNodeUsageStats(r.Context(), r.URL.Query().Get("range"), r.URL.Query().Get("user_id"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleDomainStats(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	res, err := s.QueryDomainStats(r.Context(), q.Get("window"), q.Get("node_uuid"), q.Get("user_id"), q.Get("domain"), q.Get("from"), q.Get("to"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}
