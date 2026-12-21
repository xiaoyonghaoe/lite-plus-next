package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/panel/internal/ops"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

func buildToolCatalog() []ToolDefinition {
	return []ToolDefinition{
		// ── Read / Diagnostics (ai:read+) ───────────────────────────────────
		{
			Name:          "list_servers",
			Description:   "List managed VPS servers with online status, regions, IPs, SSH posture, and billing summary (redacted; never exposes agent tokens).",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"search": map[string]any{"type": "string", "description": "Optional name/IP substring filter"},
					"tag":    map[string]any{"type": "string", "description": "Optional tag filter"},
					"region": map[string]any{"type": "string", "description": "Optional region code filter"},
				},
			},
		},
		{
			Name:          "get_server_metrics",
			Description:   "Fetch real-time system metrics and 1m/5m/1h rollup telemetry for a managed server.",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"node_uuid"},
				"properties": map[string]any{
					"node_uuid": map[string]any{"type": "string", "description": "Target server UUID"},
				},
			},
		},
		{
			Name:          "list_inbounds",
			Description:   "List physical proxy inbounds and their virtual inbounds, optionally filtered by node_uuid or protocol.",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"node_uuid": map[string]any{"type": "string", "description": "Optional server UUID filter"},
					"protocol":  map[string]any{"type": "string", "description": "Optional protocol filter (vless/vmess/trojan/shadowsocks/hysteria2/tuic/anytls/http/socks)"},
				},
			},
		},
		{
			Name:          "list_outbounds",
			Description:   "List single-hop proxy outbounds (redacted; never returns plaintext outbound secrets).",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"node_uuid": map[string]any{"type": "string", "description": "Optional server UUID filter"},
				},
			},
		},
		{
			Name:          "probe_outbound_latency",
			Description:   "Run real-protocol end-to-end 204 + TCP handshake dual-metric latency probe across bound online nodes (supports saved outbound_id or unsaved draft).",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"outbound_id": map[string]any{"type": "string", "description": "Saved outbound UUID to probe"},
					"draft":       map[string]any{"type": "object", "description": "Unsaved OutboundInput spec for probe-before-save"},
					"node_uuids":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"test_url":    map[string]any{"type": "string", "description": "Optional 204 probe URL (default https://www.gstatic.com/generate_204)"},
					"timeout_sec": map[string]any{"type": "integer", "minimum": 1, "maximum": 30},
				},
			},
		},
		{
			Name:          "test_route",
			Description:   "Run offline proxy route hit-tester with full trace, optional user authorization check, and DNS/GeoIP evaluation.",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"node_uuid", "target"},
				"properties": map[string]any{
					"node_uuid":          map[string]any{"type": "string"},
					"inbound_id":         map[string]any{"type": "string"},
					"virtual_inbound_id": map[string]any{"type": "integer"},
					"user_id":            map[string]any{"type": "string"},
					"target":             map[string]any{"type": "string", "description": "Target domain, URL, or IP"},
					"port":               map[string]any{"type": "integer"},
					"network":            map[string]any{"type": "string", "enum": []string{"tcp", "udp"}},
					"protocol":           map[string]any{"type": "string", "enum": []string{"http", "tls", "quic", "bittorrent"}},
					"source_ip":          map[string]any{"type": "string"},
					"resolved_ips":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
			},
		},
		{
			Name:          "query_traffic_stats",
			Description:   "Query 3-tier rolling proxy traffic usage by node/inbound and Top-20 eTLD+1 root domain analytics.",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"range":         map[string]any{"type": "string", "enum": []string{"1d", "3d", "7d"}},
					"window":        map[string]any{"type": "string", "enum": []string{"30m", "24h", "7d", "custom"}},
					"node_uuid":     map[string]any{"type": "string"},
					"user_id":       map[string]any{"type": "string"},
					"domain_search": map[string]any{"type": "string"},
					"from":          map[string]any{"type": "string"},
					"to":            map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:          "get_billing_renewal_plan",
			Description:   "Compute the Beijing calendar-month renewal bill plan with end-of-month clamping and currency conversion.",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"month":    map[string]any{"type": "string", "description": "Target Beijing month YYYY-MM (default: next month)"},
					"currency": map[string]any{"type": "string", "description": "Display currency (CNY/USD/EUR/GBP/CAD/HKD)"},
				},
			},
		},
		{
			Name:          "list_active_alerts",
			Description:   "List recent alert events and configured alert rules (offline, load, latency, return_route, traffic).",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"kind":  map[string]any{"type": "string", "description": "Optional kind filter"},
					"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
				},
			},
		},
		{
			Name:          "get_audit_logs",
			Description:   "Query structured panel audit logs filtered by actor_type (admin/ai/system/cf_edge), action, or status.",
			RequiredScope: auth.ScopeAIRead,
			Mutating:      false,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"actor_type": map[string]any{"type": "string", "enum": []string{"admin", "ai", "system", "cf_edge"}},
					"action":     map[string]any{"type": "string"},
					"status":     map[string]any{"type": "string", "enum": []string{"ok", "denied", "error"}},
					"limit":      map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
					"offset":     map[string]any{"type": "integer", "minimum": 0},
				},
			},
		},

		// ── Write / Orchestrate (ai:operate+ with dry_run & idempotency_key) ──
		{
			Name:          "upsert_inbound",
			Description:   "Create or update a proxy inbound with dual-core validation, port collision check, firewall linkage, and single-IP conn limit sync. Supports dry_run=true and idempotency_key.",
			RequiredScope: auth.ScopeAIOperate,
			Mutating:      true,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":                   map[string]any{"type": "string", "description": "If set, updates existing inbound; otherwise creates new inbound"},
					"node_uuid":            map[string]any{"type": "string"},
					"name":                 map[string]any{"type": "string"},
					"enabled":              map[string]any{"type": "boolean"},
					"protocol":             map[string]any{"type": "string"},
					"core":                 map[string]any{"type": "string", "enum": []string{"sing-box", "xray"}},
					"listen":               map[string]any{"type": "string"},
					"stack":                map[string]any{"type": "string", "enum": []string{"ipv4", "ipv6", "dual"}},
					"port":                 map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
					"transport":            map[string]any{"type": "string"},
					"security":             map[string]any{"type": "string"},
					"cert_id":              map[string]any{"type": "string"},
					"flow":                 map[string]any{"type": "string"},
					"share_strategy":       map[string]any{"type": "string"},
					"public_host":          map[string]any{"type": "string"},
					"public_port":          map[string]any{"type": "integer"},
					"firewall_allow":       map[string]any{"type": "boolean"},
					"firewall_allow_nodes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"max_conns_per_ip":     map[string]any{"type": "integer", "minimum": 0},
					"settings":             map[string]any{"type": "object"},
					"dry_run":              map[string]any{"type": "boolean"},
					"idempotency_key":      map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:          "upsert_outbound",
			Description:   "Create or update a single-hop proxy outbound (no forward chains/via_outbound). Supports dry_run=true and idempotency_key.",
			RequiredScope: auth.ScopeAIOperate,
			Mutating:      true,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":                map[string]any{"type": "string"},
					"tag":               map[string]any{"type": "string"},
					"protocol":          map[string]any{"type": "string"},
					"address":           map[string]any{"type": "string"},
					"port":              map[string]any{"type": "integer"},
					"source_inbound_id": map[string]any{"type": "string"},
					"node_uuids":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"settings":          map[string]any{"type": "object"},
					"secrets":           map[string]any{"type": "object"},
					"enabled":           map[string]any{"type": "boolean"},
					"dry_run":           map[string]any{"type": "boolean"},
					"idempotency_key":   map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:          "upsert_route",
			Description:   "Create or update a prioritized routing rule with cross-core dialing validation. Supports dry_run=true and idempotency_key.",
			RequiredScope: auth.ScopeAIOperate,
			Mutating:      true,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":                  map[string]any{"type": "string"},
					"name":                map[string]any{"type": "string"},
					"priority":            map[string]any{"type": "integer"},
					"enabled":             map[string]any{"type": "boolean"},
					"node_uuids":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"route_sources":       map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
					"domains":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"ips":                 map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"ports":               map[string]any{"type": "string"},
					"network":             map[string]any{"type": "string"},
					"protocols":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"sources":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"target_outbound_tag": map[string]any{"type": "string"},
					"failover_policy":     map[string]any{"type": "string", "enum": []string{"none", "failover"}},
					"backup_outbound_tag": map[string]any{"type": "string"},
					"backup_direct":       map[string]any{"type": "boolean"},
					"dry_run":             map[string]any{"type": "boolean"},
					"idempotency_key":     map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:          "upsert_decoy_site",
			Description:   "Create or update a node-level built-in decoy static site (127.0.0.1:8443/8080, zero Caddy/root, Panel-only CF DNS sync). Supports dry_run=true and idempotency_key.",
			RequiredScope: auth.ScopeAIOperate,
			Mutating:      true,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":               map[string]any{"type": "string"},
					"node_uuid":        map[string]any{"type": "string"},
					"domain":           map[string]any{"type": "string"},
					"cert_id":          map[string]any{"type": "string"},
					"cf_credential_id": map[string]any{"type": "string"},
					"disable_cf_auto":  map[string]any{"type": "boolean"},
					"sync_dns":         map[string]any{"type": "boolean"},
					"template":         map[string]any{"type": "string", "enum": []string{"corporate", "blog", "saas", "status", "custom"}},
					"enable_http80":    map[string]any{"type": "boolean"},
					"max_conns":        map[string]any{"type": "integer"},
					"enabled":          map[string]any{"type": "boolean"},
					"dry_run":          map[string]any{"type": "boolean"},
					"idempotency_key":  map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:          "manage_user_grant",
			Description:   "Grant or revoke a proxy user's access to a physical or virtual inbound while preserving independent credentials (3-table separation). Supports dry_run=true and idempotency_key.",
			RequiredScope: auth.ScopeAIOperate,
			Mutating:      true,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"user_id", "action", "inbound_id"},
				"properties": map[string]any{
					"user_id":            map[string]any{"type": "string"},
					"action":             map[string]any{"type": "string", "enum": []string{"grant", "revoke", "replace"}},
					"inbound_id":         map[string]any{"type": "string"},
					"virtual_inbound_id": map[string]any{"type": "integer"},
					"grants":             map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
					"dry_run":            map[string]any{"type": "boolean"},
					"idempotency_key":    map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:          "manage_firewall_rule",
			Description:   "Create, update, or delete a Tab-1 port firewall rule on a server (never touches SSH rules or inbound-linked rules). Supports dry_run=true and idempotency_key.",
			RequiredScope: auth.ScopeAIOperate,
			Mutating:      true,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"node_uuid"},
				"properties": map[string]any{
					"operation":       map[string]any{"type": "string", "enum": []string{"create", "update", "delete"}, "description": "Default: create"},
					"node_uuid":       map[string]any{"type": "string"},
					"rule_id":         map[string]any{"type": "string"},
					"action":          map[string]any{"type": "string", "enum": []string{"allow", "deny"}},
					"protocol":        map[string]any{"type": "string", "enum": []string{"tcp", "udp", "both"}},
					"port":            map[string]any{"type": "string"},
					"source":          map[string]any{"type": "string"},
					"stack":           map[string]any{"type": "string", "enum": []string{"v4", "v6"}},
					"priority":        map[string]any{"type": "integer"},
					"enabled":         map[string]any{"type": "boolean"},
					"comment":         map[string]any{"type": "string"},
					"dry_run":         map[string]any{"type": "boolean"},
					"idempotency_key": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:          "toggle_ssh_access",
			Description:   "Open or close temporary kernel-TTL SSH access (@ssh_temp4/@ssh_temp6) on a server. Supports dry_run=true and idempotency_key.",
			RequiredScope: auth.ScopeAIOperate,
			Mutating:      true,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"node_uuid", "action"},
				"properties": map[string]any{
					"node_uuid":       map[string]any{"type": "string"},
					"action":          map[string]any{"type": "string", "enum": []string{"open", "close"}},
					"scope":           map[string]any{"type": "string", "enum": []string{"my_ip", "all"}},
					"client_ip":       map[string]any{"type": "string"},
					"ttl_sec":         map[string]any{"type": "integer", "minimum": 60, "maximum": 86400},
					"dry_run":         map[string]any{"type": "boolean"},
					"idempotency_key": map[string]any{"type": "string"},
				},
			},
		},
	}
}

func (s *Service) executeTool(ctx context.Context, r *http.Request, name string, raw json.RawMessage) (any, error) {
	switch name {
	case "list_servers":
		var in struct {
			Search string `json:"search"`
			Tag    string `json:"tag"`
			Region string `json:"region"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		items, err := s.ops.ListServers(ctx, in.Search, in.Tag, in.Region)
		if err != nil {
			return nil, err
		}
		return map[string]any{"items": items, "count": len(items)}, nil

	case "get_server_metrics":
		var in struct {
			NodeUUID string `json:"node_uuid"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.NodeUUID) == "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "node_uuid is required").WithField("node_uuid")
		}
		return s.ops.GetServerMetrics(ctx, strings.TrimSpace(in.NodeUUID))

	case "list_inbounds":
		var in struct {
			NodeUUID string `json:"node_uuid"`
			Protocol string `json:"protocol"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		items, err := s.nodemgt.ListInbounds(ctx, in.NodeUUID, in.Protocol)
		if err != nil {
			return nil, err
		}
		return map[string]any{"items": items, "count": len(items)}, nil

	case "list_outbounds":
		var in struct {
			NodeUUID string `json:"node_uuid"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		items, err := s.nodemgt.ListOutbounds(ctx, in.NodeUUID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"items": items, "count": len(items)}, nil

	case "probe_outbound_latency":
		var in nodemgt.OutboundProbeRequest
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		results, err := s.nodemgt.ProbeOutbound(ctx, in)
		if err != nil {
			return nil, err
		}
		return map[string]any{"results": results}, nil

	case "test_route":
		var in nodemgt.RouteTestRequest
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		return s.nodemgt.TestRoute(ctx, in)

	case "query_traffic_stats":
		var in struct {
			Range        string `json:"range"`
			Window       string `json:"window"`
			NodeUUID     string `json:"node_uuid"`
			UserID       string `json:"user_id"`
			DomainSearch string `json:"domain_search"`
			From         string `json:"from"`
			To           string `json:"to"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		nodeUsage, err := s.nodemgt.QueryNodeUsageStats(ctx, in.Range, in.UserID)
		if err != nil {
			return nil, err
		}
		domainStats, err := s.nodemgt.QueryDomainStats(ctx, in.Window, in.NodeUUID, in.UserID, in.DomainSearch, in.From, in.To)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"stats_enabled": s.nodemgt.GetStatsEnabled(ctx),
			"node_usage":    nodeUsage,
			"domain_stats":  domainStats,
		}, nil

	case "get_billing_renewal_plan":
		var in struct {
			Month    string `json:"month"`
			Currency string `json:"currency"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		return s.billing.GetRenewalPlan(ctx, in.Month, in.Currency)

	case "list_active_alerts":
		var in struct {
			Kind  string `json:"kind"`
			Limit int    `json:"limit"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		events, err := s.ops.ListAlertEvents(ctx, in.Kind, in.Limit)
		if err != nil {
			return nil, err
		}
		rules, err := s.ops.ListAlertRules(ctx, in.Kind)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"events": events,
			"rules":  rules,
		}, nil

	case "get_audit_logs":
		var in struct {
			ActorType string `json:"actor_type"`
			Action    string `json:"action"`
			Status    string `json:"status"`
			Limit     int    `json:"limit"`
			Offset    int    `json:"offset"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		items, total, err := s.audit.List(ctx, audit.QueryFilter{
			ActorType: in.ActorType,
			Action:    in.Action,
			Status:    in.Status,
			Limit:     in.Limit,
			Offset:    in.Offset,
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{"items": items, "total": total}, nil

	case "upsert_inbound":
		var in struct {
			ID string `json:"id"`
			nodemgt.InboundInput
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.ID) != "" {
			item, dry, err := s.nodemgt.UpdateInbound(ctx, strings.TrimSpace(in.ID), in.InboundInput)
			if err != nil {
				return nil, err
			}
			if dry != nil {
				return dry, nil
			}
			return item, nil
		}
		item, dry, err := s.nodemgt.CreateInbound(ctx, in.InboundInput)
		if err != nil {
			return nil, err
		}
		if dry != nil {
			return dry, nil
		}
		return item, nil

	case "upsert_outbound":
		var in struct {
			ID string `json:"id"`
			nodemgt.OutboundInput
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.ID) != "" {
			item, dry, err := s.nodemgt.UpdateOutbound(ctx, strings.TrimSpace(in.ID), in.OutboundInput)
			if err != nil {
				return nil, err
			}
			if dry != nil {
				return dry, nil
			}
			return item, nil
		}
		item, dry, err := s.nodemgt.CreateOutbound(ctx, in.OutboundInput)
		if err != nil {
			return nil, err
		}
		if dry != nil {
			return dry, nil
		}
		return item, nil

	case "upsert_route":
		var in struct {
			ID string `json:"id"`
			nodemgt.RouteInput
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.ID) != "" {
			item, dry, err := s.nodemgt.UpdateRoute(ctx, strings.TrimSpace(in.ID), in.RouteInput)
			if err != nil {
				return nil, err
			}
			if dry != nil {
				return dry, nil
			}
			return item, nil
		}
		item, dry, err := s.nodemgt.CreateRoute(ctx, in.RouteInput)
		if err != nil {
			return nil, err
		}
		if dry != nil {
			return dry, nil
		}
		return item, nil

	case "upsert_decoy_site":
		var in struct {
			ID string `json:"id"`
			nodemgt.DecoySiteInput
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.ID) != "" {
			item, dry, err := s.nodemgt.UpdateDecoySite(ctx, strings.TrimSpace(in.ID), in.DecoySiteInput)
			if err != nil {
				return nil, err
			}
			if dry != nil {
				return dry, nil
			}
			return item, nil
		}
		item, dry, err := s.nodemgt.CreateDecoySite(ctx, in.DecoySiteInput)
		if err != nil {
			return nil, err
		}
		if dry != nil {
			return dry, nil
		}
		return item, nil

	case "manage_user_grant":
		var in struct {
			UserID           string             `json:"user_id"`
			Action           string             `json:"action"` // grant | revoke | replace
			InboundID        string             `json:"inbound_id"`
			VirtualInboundID *int64             `json:"virtual_inbound_id,omitempty"`
			Grants           []nodemgt.GrantRef `json:"grants,omitempty"`
			DryRun           bool               `json:"dry_run"`
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		userID := strings.TrimSpace(in.UserID)
		if userID == "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "user_id is required").WithField("user_id")
		}
		action := strings.ToLower(strings.TrimSpace(in.Action))
		if action == "" {
			action = "grant"
		}
		if action != "grant" && action != "revoke" && action != "replace" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "action must be grant, revoke, or replace").
				WithField("action").WithAllowedValues("grant", "revoke", "replace")
		}
		user, err := s.nodemgt.GetUser(ctx, userID)
		if err != nil {
			return nil, err
		}

		nextGrants := make([]nodemgt.GrantRef, 0, len(user.Grants)+1)
		switch action {
		case "replace":
			nextGrants = append(nextGrants, in.Grants...)
		case "grant":
			if strings.TrimSpace(in.InboundID) == "" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "inbound_id is required for action=grant").WithField("inbound_id")
			}
			nextGrants = append(nextGrants, user.Grants...)
			exists := false
			for _, g := range nextGrants {
				if g.InboundID == in.InboundID && equalInt64Ptr(g.VirtualInboundID, in.VirtualInboundID) {
					exists = true
					break
				}
			}
			if !exists {
				nextGrants = append(nextGrants, nodemgt.GrantRef{
					InboundID:        strings.TrimSpace(in.InboundID),
					VirtualInboundID: in.VirtualInboundID,
				})
			}
		case "revoke":
			if strings.TrimSpace(in.InboundID) == "" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "inbound_id is required for action=revoke").WithField("inbound_id")
			}
			for _, g := range user.Grants {
				if g.InboundID == strings.TrimSpace(in.InboundID) && equalInt64Ptr(g.VirtualInboundID, in.VirtualInboundID) {
					continue
				}
				nextGrants = append(nextGrants, g)
			}
		}

		updated, dry, err := s.nodemgt.UpdateUser(ctx, userID, nodemgt.ProxyUserInput{
			Grants: &nextGrants,
			DryRun: in.DryRun,
		})
		if err != nil {
			return nil, err
		}
		if dry != nil {
			return dry, nil
		}
		return updated, nil

	case "manage_firewall_rule":
		var in struct {
			Operation string `json:"operation"` // create | update | delete
			NodeUUID  string `json:"node_uuid"`
			RuleID    string `json:"rule_id"`
			ops.UpsertFirewallRuleRequest
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		nodeUUID := strings.TrimSpace(in.NodeUUID)
		if nodeUUID == "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "node_uuid is required").WithField("node_uuid")
		}
		op := strings.ToLower(strings.TrimSpace(in.Operation))
		if op == "" {
			op = "create"
		}
		switch op {
		case "create":
			rules, err := s.ops.CreateFirewallRule(ctx, nodeUUID, in.UpsertFirewallRuleRequest)
			if err != nil {
				return nil, err
			}
			return map[string]any{"dry_run": in.DryRun, "items": rules}, nil
		case "update":
			if strings.TrimSpace(in.RuleID) == "" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "rule_id is required for operation=update").WithField("rule_id")
			}
			rule, err := s.ops.UpdateFirewallRule(ctx, nodeUUID, strings.TrimSpace(in.RuleID), in.UpsertFirewallRuleRequest)
			if err != nil {
				return nil, err
			}
			return map[string]any{"dry_run": in.DryRun, "rule": rule}, nil
		case "delete":
			if strings.TrimSpace(in.RuleID) == "" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "rule_id is required for operation=delete").WithField("rule_id")
			}
			if in.DryRun {
				return map[string]any{"dry_run": true, "operation": "delete", "node_uuid": nodeUUID, "rule_id": in.RuleID}, nil
			}
			if err := s.ops.DeleteFirewallRule(ctx, nodeUUID, strings.TrimSpace(in.RuleID)); err != nil {
				return nil, err
			}
			return map[string]any{"ok": true, "deleted_rule_id": in.RuleID}, nil
		default:
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "operation must be create, update, or delete").
				WithField("operation").WithAllowedValues("create", "update", "delete")
		}

	case "toggle_ssh_access":
		var in struct {
			NodeUUID string `json:"node_uuid"`
			ops.SSHTempAccessRequest
		}
		if err := decodeArgs(raw, &in); err != nil {
			return nil, err
		}
		nodeUUID := strings.TrimSpace(in.NodeUUID)
		if nodeUUID == "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "node_uuid is required").WithField("node_uuid")
		}
		if strings.TrimSpace(in.ClientIP) == "" && r != nil {
			in.ClientIP = auth.ClientIP(r)
		}
		grant, err := s.ops.ApplySSHTempAccess(ctx, nodeUUID, in.SSHTempAccessRequest, "panel")
		if err != nil {
			return nil, err
		}
		return map[string]any{"dry_run": in.DryRun, "grant": grant}, nil

	default:
		return nil, apierr.NotFound(apierr.CodeNotFound, fmt.Sprintf("unknown MCP tool %q", name))
	}
}

func decodeArgs(raw json.RawMessage, dst any) error {
	if len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return apierr.BadRequest(apierr.CodeInvalidArgument, "invalid tool arguments JSON: "+err.Error())
	}
	return nil
}

func equalInt64Ptr(a, b *int64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}
