package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/netguard"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// MonitorTarget represents a latency or return_route monitoring target.
type MonitorTarget struct {
	ID            string `json:"id"`
	Kind          string `json:"kind"` // latency | return_route
	Name          string `json:"name"`
	Target        string `json:"target"`
	Mode          string `json:"mode"` // icmp | tcping | httping | traceroute
	IPVersion     int    `json:"ip_version"` // 4 | 6
	ISP           string `json:"isp,omitempty"` // mobile | telecom | unicom
	ExpectedRoute string `json:"expected_route,omitempty"`
	DefaultOn     bool   `json:"default_on"`
	ApplyToNew    bool   `json:"apply_to_new"`
	IntervalSec   int    `json:"interval_sec"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
}

// UpsertMonitorTargetRequest creates or edits a monitor target (preserving bindings on edit/rename).
type UpsertMonitorTargetRequest struct {
	Kind          string   `json:"kind"`
	Name          string   `json:"name"`
	Target        string   `json:"target"`
	Mode          string   `json:"mode,omitempty"`
	IPVersion     int      `json:"ip_version,omitempty"`
	ISP           string   `json:"isp,omitempty"`
	ExpectedRoute string   `json:"expected_route,omitempty"`
	DefaultOn     bool     `json:"default_on,omitempty"`
	ApplyToNew    bool     `json:"apply_to_new,omitempty"`
	IntervalSec   int      `json:"interval_sec,omitempty"`
	BindAllNow    bool     `json:"bind_all_now,omitempty"`
	NodeUUIDs     []string `json:"node_uuids,omitempty"`
	DryRun        bool     `json:"dry_run,omitempty"`
}

// ServerBindingItem represents one target bound to a server in the by-server view.
type ServerBindingItem struct {
	TargetID            string `json:"target_id"`
	CheckCNReachability bool   `json:"check_cn_reachability"`
}

// ServerBindingView groups bindings per server for the "🖥️ 服务器视图" tab.
type ServerBindingView struct {
	ServerUUID string              `json:"server_uuid"`
	ServerName string              `json:"server_name"`
	Online     bool                `json:"online"`
	Bindings   []ServerBindingItem `json:"bindings"`
}

// TargetBindingView groups bound servers per target for the "📡 监控节点视图" tab.
type TargetBindingView struct {
	Target   MonitorTarget       `json:"target"`
	Bindings []TargetNodeBinding `json:"bindings"`
}

// TargetNodeBinding represents a server bound to a target, enriched with the latest live probe reading.
type TargetNodeBinding struct {
	ServerUUID          string   `json:"server_uuid"`
	CheckCNReachability bool     `json:"check_cn_reachability"`
	AvgRTTMs            *float64 `json:"avg_rtt_ms,omitempty"`
	LossPct             *float64 `json:"loss_pct,omitempty"`
	UpdatedAt           string   `json:"updated_at,omitempty"`
	CurrentRoute        string   `json:"current_route,omitempty"`
	RouteState          string   `json:"route_state,omitempty"`
}

// SetServerBindingsRequest sets all bindings for a server within a tab kind (latency or return_route).
type SetServerBindingsRequest struct {
	Kind     string              `json:"kind"` // latency | return_route
	Bindings []ServerBindingItem `json:"bindings"`
	DryRun   bool                `json:"dry_run,omitempty"`
}

// SetTargetBindingsRequest sets all servers bound to a target.
type SetTargetBindingsRequest struct {
	Bindings []TargetNodeBinding `json:"bindings"`
	DryRun   bool                `json:"dry_run,omitempty"`
}

// CreateMonitorTarget creates a latency or return_route target and optionally binds servers.
func (s *Service) CreateMonitorTarget(ctx context.Context, req UpsertMonitorTargetRequest) (*MonitorTarget, error) {
	t, err := validateMonitorTargetInput(ctx, req, s.getProbeResolver())
	if err != nil {
		return nil, err
	}
	id, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	nowStr := db.FormatUTC(s.now().UTC())
	t.ID = id
	t.CreatedAt = nowStr
	t.UpdatedAt = nowStr

	if req.DryRun {
		return &t, nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO monitor_targets (
			id, kind, name, target, mode, ip_version, isp, expected_route,
			default_on, apply_to_new, interval_sec, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, t.ID, t.Kind, t.Name, t.Target, t.Mode, t.IPVersion, t.ISP, t.ExpectedRoute,
		boolToInt(t.DefaultOn), boolToInt(t.ApplyToNew), t.IntervalSec, t.CreatedAt, t.UpdatedAt); err != nil {
		return nil, fmt.Errorf("insert monitor_target: %w", err)
	}

	if req.BindAllNow {
		if _, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO monitor_bindings(target_id, node_uuid, check_cn_reachability, created_at)
			SELECT ?, uuid, 0, ? FROM servers
		`, t.ID, nowStr); err != nil {
			return nil, err
		}
	} else {
		for _, u := range req.NodeUUIDs {
			u = strings.TrimSpace(u)
			if u == "" {
				continue
			}
			_, _ = tx.ExecContext(ctx, `
				INSERT OR IGNORE INTO monitor_bindings(target_id, node_uuid, check_cn_reachability, created_at)
				VALUES(?, ?, 0, ?)
			`, t.ID, u, nowStr)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &t, nil
}

// UpdateMonitorTarget updates/renames a monitor target while STRICTLY PRESERVING existing monitor_bindings.
func (s *Service) UpdateMonitorTarget(ctx context.Context, id string, req UpsertMonitorTargetRequest) (*MonitorTarget, error) {
	var existingKind, createdAt string
	err := s.db.QueryRowContext(ctx, `SELECT kind, created_at FROM monitor_targets WHERE id = ?`, id).Scan(&existingKind, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, apierr.NotFound(apierr.CodeNotFound, "monitor target not found")
	}
	if err != nil {
		return nil, err
	}
	if req.Kind == "" {
		req.Kind = existingKind
	}
	t, err := validateMonitorTargetInput(ctx, req, s.getProbeResolver())
	if err != nil {
		return nil, err
	}
	t.ID = id
	t.CreatedAt = createdAt
	t.UpdatedAt = db.FormatUTC(s.now().UTC())

	if req.DryRun {
		return &t, nil
	}

	if _, err := s.db.ExecContext(ctx, `
		UPDATE monitor_targets SET
			kind = ?, name = ?, target = ?, mode = ?, ip_version = ?, isp = ?,
			expected_route = ?, default_on = ?, apply_to_new = ?, interval_sec = ?, updated_at = ?
		WHERE id = ?
	`, t.Kind, t.Name, t.Target, t.Mode, t.IPVersion, t.ISP,
		t.ExpectedRoute, boolToInt(t.DefaultOn), boolToInt(t.ApplyToNew), t.IntervalSec, t.UpdatedAt, id); err != nil {
		return nil, fmt.Errorf("update monitor_target: %w", err)
	}
	// Keep expected_route synced in return_route_states without breaking bindings.
	if t.Kind == "return_route" && t.ExpectedRoute != "" {
		_, _ = s.db.ExecContext(ctx, `UPDATE return_route_states SET expected_route = ?, updated_at = ? WHERE target_id = ?`, t.ExpectedRoute, t.UpdatedAt, id)
	}
	return &t, nil
}

// DeleteMonitorTarget deletes a monitor target (cascading bindings & states via FK).
func (s *Service) DeleteMonitorTarget(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM monitor_targets WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return apierr.NotFound(apierr.CodeNotFound, "monitor target not found")
	}
	return nil
}

// ListMonitorTargets lists monitor targets optionally filtered by kind ("latency" | "return_route").
func (s *Service) ListMonitorTargets(ctx context.Context, kind string) ([]MonitorTarget, error) {
	query := `
		SELECT id, kind, name, target, mode, ip_version, isp, expected_route,
		       default_on, apply_to_new, interval_sec, created_at, updated_at
		FROM monitor_targets
	`
	var args []any
	if kind != "" {
		query += " WHERE kind = ?"
		args = append(args, kind)
	}
	query += " ORDER BY created_at ASC"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]MonitorTarget, 0)
	for rows.Next() {
		var t MonitorTarget
		var defOn, applyNew int
		if err := rows.Scan(
			&t.ID, &t.Kind, &t.Name, &t.Target, &t.Mode, &t.IPVersion, &t.ISP, &t.ExpectedRoute,
			&defOn, &applyNew, &t.IntervalSec, &t.CreatedAt, &t.UpdatedAt,
		); err != nil {
			return nil, err
		}
		t.DefaultOn = defOn == 1
		t.ApplyToNew = applyNew == 1
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetBindingsByServer returns the by-server dual-view binding projection for kind (latency | return_route).
func (s *Service) GetBindingsByServer(ctx context.Context, kind string) ([]ServerBindingView, error) {
	servers, err := s.ListServers(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	targets, err := s.ListMonitorTargets(ctx, kind)
	if err != nil {
		return nil, err
	}
	targetSet := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		targetSet[t.ID] = struct{}{}
	}

	rows, err := s.db.QueryContext(ctx, `SELECT target_id, node_uuid, check_cn_reachability FROM monitor_bindings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byNode := make(map[string][]ServerBindingItem)
	for rows.Next() {
		var tid, nuuid string
		var cn int
		if err := rows.Scan(&tid, &nuuid, &cn); err != nil {
			return nil, err
		}
		if kind != "" {
			if _, ok := targetSet[tid]; !ok {
				continue
			}
		}
		byNode[nuuid] = append(byNode[nuuid], ServerBindingItem{
			TargetID:            tid,
			CheckCNReachability: cn == 1,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out := make([]ServerBindingView, 0, len(servers))
	for _, srv := range servers {
		items := byNode[srv.UUID]
		if items == nil {
			items = []ServerBindingItem{}
		}
		out = append(out, ServerBindingView{
			ServerUUID: srv.UUID,
			ServerName: srv.Name,
			Online:     srv.Online,
			Bindings:   items,
		})
	}
	return out, nil
}

// SetBindingsByServer atomically replaces all bindings of kind for one server.
func (s *Service) SetBindingsByServer(ctx context.Context, serverUUID string, req SetServerBindingsRequest) error {
	if _, err := s.GetServer(ctx, serverUUID); err != nil {
		return err
	}
	if req.Kind != "latency" && req.Kind != "return_route" {
		return apierr.BadRequest(apierr.CodeValidationFailed, "kind must be latency or return_route").
			WithField("kind").
			WithAllowedValues("latency", "return_route")
	}
	if req.DryRun {
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		DELETE FROM monitor_bindings
		WHERE node_uuid = ? AND target_id IN (SELECT id FROM monitor_targets WHERE kind = ?)
	`, serverUUID, req.Kind); err != nil {
		return err
	}

	nowStr := db.FormatUTC(s.now().UTC())
	for _, b := range req.Bindings {
		if strings.TrimSpace(b.TargetID) == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO monitor_bindings(target_id, node_uuid, check_cn_reachability, created_at)
			VALUES(?, ?, ?, ?)
		`, b.TargetID, serverUUID, boolToInt(b.CheckCNReachability), nowStr); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GetBindingsByTarget returns the by-target dual-view binding projection for kind (latency | return_route).
func (s *Service) GetBindingsByTarget(ctx context.Context, kind string) ([]TargetBindingView, error) {
	targets, err := s.ListMonitorTargets(ctx, kind)
	if err != nil {
		return nil, err
	}
	// Load return_route_states BEFORE opening monitor_bindings rows (SQLite MaxOpenConns=1).
	rrStates := make(map[string]ReturnRouteStateRow)
	if rrList, rrErr := s.ListReturnRouteStates(ctx, ""); rrErr == nil {
		for _, rs := range rrList {
			rrStates[rs.NodeUUID+":"+rs.TargetID] = rs
		}
	}

	rows, err := s.db.QueryContext(ctx, `SELECT target_id, node_uuid, check_cn_reachability FROM monitor_bindings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byTarget := make(map[string][]TargetNodeBinding)
	for rows.Next() {
		var tid, nuuid string
		var cn int
		if err := rows.Scan(&tid, &nuuid, &cn); err != nil {
			return nil, err
		}
		binding := TargetNodeBinding{
			ServerUUID:          nuuid,
			CheckCNReachability: cn == 1,
		}
		s.mu.RLock()
		if nt, ok := s.telemetry[nuuid]; ok {
			if pts := nt.pingSamples[tid]; len(pts) > 0 {
				last := pts[len(pts)-1]
				rtt := math.Round(last.rttMs*100) / 100
				loss := math.Round(last.lossPct*100) / 100
				binding.AvgRTTMs = &rtt
				binding.LossPct = &loss
				binding.UpdatedAt = db.FormatUTC(last.ts)
			}
		}
		s.mu.RUnlock()
		if rs, ok := rrStates[nuuid+":"+tid]; ok {
			binding.CurrentRoute = rs.CurrentRoute
			binding.RouteState = rs.State
			if binding.UpdatedAt == "" {
				binding.UpdatedAt = rs.LastCheckedAt
			}
		}
		byTarget[tid] = append(byTarget[tid], binding)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out := make([]TargetBindingView, 0, len(targets))
	for _, t := range targets {
		b := byTarget[t.ID]
		if b == nil {
			b = []TargetNodeBinding{}
		}
		out = append(out, TargetBindingView{
			Target:   t,
			Bindings: b,
		})
	}
	return out, nil
}

// SetBindingsByTarget atomically replaces all servers bound to a single monitor target.
func (s *Service) SetBindingsByTarget(ctx context.Context, targetID string, req SetTargetBindingsRequest) error {
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM monitor_targets WHERE id = ?`, targetID).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return apierr.NotFound(apierr.CodeNotFound, "monitor target not found")
	}
	if req.DryRun {
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM monitor_bindings WHERE target_id = ?`, targetID); err != nil {
		return err
	}
	nowStr := db.FormatUTC(s.now().UTC())
	for _, b := range req.Bindings {
		if strings.TrimSpace(b.ServerUUID) == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO monitor_bindings(target_id, node_uuid, check_cn_reachability, created_at)
			VALUES(?, ?, ?, ?)
		`, targetID, b.ServerUUID, boolToInt(b.CheckCNReachability), nowStr); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func validateMonitorTargetInput(ctx context.Context, req UpsertMonitorTargetRequest, resolver netguard.Resolver) (MonitorTarget, error) {
	kind := strings.TrimSpace(req.Kind)
	if kind != "latency" && kind != "return_route" {
		return MonitorTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "kind must be latency or return_route").
			WithField("kind").
			WithAllowedValues("latency", "return_route")
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 100 {
		return MonitorTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "name must be 1..100 characters").WithField("name")
	}
	target := strings.TrimSpace(req.Target)
	if target == "" || len(target) > 255 {
		return MonitorTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "target is required").WithField("target")
	}

	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		if kind == "return_route" {
			mode = "traceroute"
		} else {
			mode = "tcping"
		}
	}
	switch mode {
	case "icmp", "tcping", "httping", "traceroute":
	default:
		return MonitorTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "invalid mode").
			WithField("mode").
			WithAllowedValues("icmp", "tcping", "httping", "traceroute")
	}

	ipVer := req.IPVersion
	if ipVer == 0 {
		ipVer = 4
	}
	if ipVer != 4 && ipVer != 6 {
		return MonitorTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "ip_version must be 4 or 6").WithField("ip_version")
	}

	if mode == "httping" {
		if _, err := validateHTTPingTarget(ctx, target, ipVer, resolver); err != nil {
			return MonitorTarget{}, err
		}
	} else {
		if _, err := validateExternalProbeTarget(ctx, target, ipVer, resolver); err != nil {
			return MonitorTarget{}, err
		}
	}

	interval := req.IntervalSec
	if interval <= 0 {
		if kind == "return_route" {
			interval = 180
		} else {
			interval = 60
		}
	}

	return MonitorTarget{
		Kind:          kind,
		Name:          name,
		Target:        target,
		Mode:          mode,
		IPVersion:     ipVer,
		ISP:           strings.ToLower(strings.TrimSpace(req.ISP)),
		ExpectedRoute: strings.TrimSpace(req.ExpectedRoute),
		DefaultOn:     req.DefaultOn,
		ApplyToNew:    req.ApplyToNew,
		IntervalSec:   interval,
	}, nil
}

// --- HTTP Handlers for Monitor Targets & Bindings ---

func (s *Service) handleListMonitorTargets(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListMonitorTargets(r.Context(), r.URL.Query().Get("kind"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateMonitorTarget(w http.ResponseWriter, r *http.Request) {
	raw, idemKey, reqHash, handled := s.readBodyAndCheckIdempotency(w, r, "monitor.targets.create")
	if handled {
		return
	}
	var req UpsertMonitorTargetRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	if strings.EqualFold(r.URL.Query().Get("dry_run"), "true") {
		req.DryRun = true
	}
	t, err := s.CreateMonitorTarget(r.Context(), req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if req.DryRun {
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"dry_run": true, "target": t})
		return
	}
	s.recordAudit(r, "monitor.targets.create", "monitor_target", t.ID, audit.StatusOK, map[string]any{"name": t.Name, "kind": t.Kind})
	s.writeIdempotentJSON(r.Context(), w, "monitor.targets.create", idemKey, reqHash, http.StatusCreated, t)
}

func (s *Service) handleUpdateMonitorTarget(w http.ResponseWriter, r *http.Request) {
	var req UpsertMonitorTargetRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	id := r.PathValue("id")
	t, err := s.UpdateMonitorTarget(r.Context(), id, req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "monitor.targets.update", "monitor_target", id, audit.StatusOK, map[string]any{"name": t.Name})
	apierr.WriteJSON(w, http.StatusOK, t)
}

func (s *Service) handleDeleteMonitorTarget(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.DeleteMonitorTarget(r.Context(), id); err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "monitor.targets.delete", "monitor_target", id, audit.StatusOK, nil)
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Service) handleGetBindingsByServer(w http.ResponseWriter, r *http.Request) {
	items, err := s.GetBindingsByServer(r.Context(), r.URL.Query().Get("kind"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleSetBindingsByServer(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	var req SetServerBindingsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	if err := s.SetBindingsByServer(r.Context(), uuid, req); err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "monitor.bindings.set_by_server", "server", uuid, audit.StatusOK, map[string]any{"kind": req.Kind, "count": len(req.Bindings)})
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Service) handleGetBindingsByTarget(w http.ResponseWriter, r *http.Request) {
	items, err := s.GetBindingsByTarget(r.Context(), r.URL.Query().Get("kind"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleSetBindingsByTarget(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req SetTargetBindingsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	if err := s.SetBindingsByTarget(r.Context(), id, req); err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "monitor.bindings.set_by_target", "monitor_target", id, audit.StatusOK, map[string]any{"count": len(req.Bindings)})
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Service) handleRunPingRPC(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeUUID   string `json:"node_uuid"`
		TargetID   string `json:"target_id,omitempty"`
		Target     string `json:"target"`
		Mode       string `json:"mode"`
		TimeoutSec int    `json:"timeout_sec,omitempty"`
		Count      int    `json:"count,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "tcping"
	}
	switch mode {
	case "icmp", "tcping", "httping", "tcp", "http":
	default:
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "invalid mode").
			WithField("mode").
			WithAllowedValues("icmp", "tcping", "httping"))
		return
	}
	var (
		resolved resolvedProbeTarget
		err      error
	)
	if mode == "httping" || mode == "http" {
		resolved, err = validateHTTPingTarget(r.Context(), req.Target, 0, s.getProbeResolver())
	} else {
		resolved, err = validateExternalProbeTarget(r.Context(), req.Target, 0, s.getProbeResolver())
	}
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if s.hub == nil {
		apierr.WriteError(w, apierr.New(http.StatusServiceUnavailable, apierr.CodeAgentOffline, "WSS hub unavailable"))
		return
	}
	frame, err := s.hub.CallRPC(r.Context(), req.NodeUUID, wsproto.TypeNetPing, wsproto.NetPingRequest{
		Target:     formatPingTargetForAgent(mode, resolved),
		Mode:       mode,
		TimeoutSec: req.TimeoutSec,
		Count:      req.Count,
	})
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	var resp wsproto.NetPingResponse
	_ = frame.DecodePayload(&resp)
	if req.TargetID != "" {
		s.RecordPingResult(r.Context(), req.NodeUUID, req.TargetID, resp, s.now().UTC())
	}
	apierr.WriteJSON(w, http.StatusOK, resp)
}

func (s *Service) handleRunTracerouteRPC(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeUUID      string `json:"node_uuid"`
		TargetID      string `json:"target_id,omitempty"`
		Target        string `json:"target"`
		IPVersion     int    `json:"ip_version"`
		ISP           string `json:"isp,omitempty"`
		ExpectedRoute string `json:"expected_route,omitempty"`
		MaxHops       int    `json:"max_hops,omitempty"`
		TimeoutMs     int    `json:"timeout_ms,omitempty"`
		Protocol      string `json:"protocol,omitempty"`
		Port          int    `json:"port,omitempty"`
		PacketSize    int    `json:"packet_size,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	resolved, err := validateExternalProbeTarget(r.Context(), req.Target, req.IPVersion, s.getProbeResolver())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if s.hub == nil {
		apierr.WriteError(w, apierr.New(http.StatusServiceUnavailable, apierr.CodeAgentOffline, "WSS hub unavailable"))
		return
	}
	maxHops := req.MaxHops
	if maxHops <= 0 {
		maxHops = 30
	} else if maxHops > 30 {
		maxHops = 30
	}
	timeoutMs := req.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = 900
	} else if timeoutMs < 100 {
		timeoutMs = 100
	} else if timeoutMs > 2000 {
		timeoutMs = 2000
	}
	protocol := strings.ToLower(strings.TrimSpace(req.Protocol))
	switch protocol {
	case "", "icmp", "tcp", "auto":
	default:
		protocol = "icmp"
	}
	port := req.Port
	if port < 0 {
		port = 0
	} else if port > 65535 {
		port = 80
	}
	if port <= 0 && (protocol == "tcp" || protocol == "auto") {
		if resolved.Port > 0 {
			port = resolved.Port
		} else {
			port = 80
		}
	}
	packetSize := req.PacketSize
	if packetSize <= 0 {
		packetSize = 0
	} else if packetSize < 48 {
		packetSize = 48
	} else if packetSize > 1472 {
		packetSize = 1472
	}

	rpcCtx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	frame, err := s.hub.CallRPC(rpcCtx, req.NodeUUID, wsproto.TypeNetTraceroute, wsproto.NetTracerouteRequest{
		Target:     resolved.ResolvedIP,
		IPVersion:  resolved.IPVersion,
		MaxHops:    maxHops,
		TimeoutMs:  timeoutMs,
		Protocol:   protocol,
		Port:       port,
		PacketSize: packetSize,
	})
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	var resp wsproto.NetTracerouteResponse
	if err := frame.DecodePayload(&resp); err != nil {
		apierr.WriteError(w, apierr.New(http.StatusBadGateway, apierr.CodeInternalError, "invalid traceroute RPC response payload"))
		return
	}
	if resp.Error == "" || len(resp.Hops) > 0 {
		classifyCtx, ccancel := context.WithTimeout(r.Context(), 8*time.Second)
		res := ClassifyReturnRouteDetailedContext(classifyCtx, req.ISP, resp.Hops, s.getReturnRouteClassifier())
		ccancel()
		resp.Hops = res.Hops
		resp.DetectedRoute = res.Route
		resp.Confidence = res.Confidence
		resp.Reason = res.Reason
		resp.TransitPath = res.TransitPath
		if req.TargetID != "" {
			_, _, _ = s.ProcessReturnRouteCheckWithConfidence(r.Context(), req.NodeUUID, req.TargetID, res.Route, res.Confidence, req.ExpectedRoute, 2, 3, s.now().UTC())
		}
	}
	apierr.WriteJSON(w, http.StatusOK, resp)
}
