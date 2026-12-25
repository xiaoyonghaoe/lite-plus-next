package nodemgt

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// TopologyServerSummary summarizes a managed server for the infinite canvas.
type TopologyServerSummary struct {
	UUID                   string `json:"uuid"`
	Name                   string `json:"name"`
	Region                 string `json:"region"`
	IPv4                   string `json:"ipv4,omitempty"`
	IPv6                   string `json:"ipv6,omitempty"`
	Online                 bool   `json:"online"`
	SSHPort                int    `json:"ssh_port"`
	SSHWhitelistEnabled    bool   `json:"ssh_whitelist_enabled"`
	DefaultDeny            bool   `json:"default_deny"`
	BlockPing              bool   `json:"block_ping"`
	ProtectionEnabled      bool   `json:"protection_enabled"`
	FirewallSupported      bool   `json:"firewall_supported"`
	FirewallGeoIPSupported bool   `json:"firewall_geoip_supported"`
}

// TopologyInboundItem extends Inbound with active authorized user counts per physical/virtual slot.
type TopologyInboundItem struct {
	Inbound
	PhysicalUserCount int              `json:"physical_user_count"`
	VirtualUserCounts map[int64]int    `json:"virtual_user_counts"`
	BoundGroupID      string           `json:"bound_group_id,omitempty"`
	VirtualGroupIDs   map[int64]string `json:"virtual_group_ids,omitempty"`
}

// TopologyManualFirewallRule describes a non-inbound/non-outbound host port rule (strictly excluding SSH).
type TopologyManualFirewallRule struct {
	ID         string `json:"id"`
	NodeUUID   string `json:"node_uuid"`
	Origin     string `json:"origin"`
	Action     string `json:"action"`
	Protocol   string `json:"protocol"`
	Port       string `json:"port"`
	Source     string `json:"source"`
	SourceKind string `json:"source_kind"`
	SourceRef  string `json:"source_ref"`
	Stack      string `json:"stack"`
	Priority   int    `json:"priority"`
	Enabled    bool   `json:"enabled"`
	Comment    string `json:"comment"`
}

// TopologyUserSummary provides user + owned inbound/virtual-inbound grants for the Path Simulator modal.
type TopologyUserSummary struct {
	ID       string           `json:"id"`
	Username string           `json:"username"`
	Status   string           `json:"status"`
	Grants   []RouteSourceRef `json:"grants"`
}

// TopologyLayout persists user canvas positions and viewport zoom/pan.
type TopologyLayout struct {
	ViewKey   string         `json:"view_key"`
	Viewport  map[string]any `json:"viewport"`
	Positions map[string]any `json:"positions"`
	UIPrefs   map[string]any `json:"ui_prefs"`
	UpdatedAt string         `json:"updated_at,omitempty"`
}

// TopologyGraphSnapshot is returned by GET /api/v1/topology/graph.
type TopologyGraphSnapshot struct {
	Servers             []TopologyServerSummary      `json:"servers"`
	Inbounds            []TopologyInboundItem        `json:"inbounds"`
	ExternalInbounds    []Inbound                    `json:"external_inbounds"`
	ManualFirewallRules []TopologyManualFirewallRule `json:"manual_firewall_rules"`
	Outbounds           []Outbound                   `json:"outbounds"`
	RouteGroups         []RouteGroup                 `json:"route_groups"`
	LegacyRoutes        []Route                      `json:"legacy_routes"`
	GeoCatalog          GeoCatalogResponse           `json:"geo_catalog"`
	Users               []TopologyUserSummary        `json:"users"`
	Layout              TopologyLayout               `json:"layout"`
}

// TopologyOperation represents one atomic intent in a batch canvas apply request.
type TopologyOperation struct {
	Kind string `json:"kind"`

	// set_inbound_firewall
	InboundID                     string             `json:"inbound_id,omitempty"`
	FirewallPublic                *bool              `json:"firewall_public,omitempty"`
	FirewallGeoRules              *[]FirewallGeoRule `json:"firewall_geo_rules,omitempty"`
	FirewallAllowExternalInbounds *[]string          `json:"firewall_allow_external_inbounds,omitempty"`
	FirewallAllowNodes            *[]string          `json:"firewall_allow_nodes,omitempty"`

	// set_host_policy
	NodeUUID    string `json:"node_uuid,omitempty"`
	DefaultDeny *bool  `json:"default_deny,omitempty"`
	BlockPing   *bool  `json:"block_ping,omitempty"`

	// link_relay_to_landing / unlink_outbound_firewall / set_outbound_chain
	RelayNodeUUID           string  `json:"relay_node_uuid,omitempty"`
	LandingInboundID        string  `json:"landing_inbound_id,omitempty"`
	LandingVirtualInboundID *int64  `json:"landing_virtual_inbound_id,omitempty"`
	OutboundID              string  `json:"outbound_id,omitempty"`
	OutboundTag             string  `json:"outbound_tag,omitempty"`
	ViaOutboundID           *string `json:"via_outbound_id,omitempty"`
	FirewallAuto            *bool   `json:"firewall_auto_allow,omitempty"`

	// bind_route_group / set_direct_outbound
	Source           *RouteSourceRef `json:"source,omitempty"`
	GroupID          string          `json:"group_id,omitempty"`
	TargetOutbound   string          `json:"target_outbound_tag,omitempty"`
	RouteGroupInput  *RouteGroupInput `json:"route_group,omitempty"`

	// create_manual_fw_rule / delete_manual_fw_rule
	RuleID     string `json:"rule_id,omitempty"`
	Action     string `json:"action,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Port       string `json:"port,omitempty"`
	SourceCIDR string `json:"source_cidr,omitempty"`
	SourceKind string `json:"source_kind,omitempty"`
	SourceRef  string `json:"source_ref,omitempty"`
	Stack      string `json:"stack,omitempty"`
	Comment    string `json:"comment,omitempty"`
}

// TopologyApplyRequest executes a batch of canvas edits with dry_run preview support.
type TopologyApplyRequest struct {
	DryRun     bool                `json:"dry_run"`
	Operations []TopologyOperation `json:"operations"`
}

// TopologyDiffItem describes one planned or applied change for the Dry-Run modal.
type TopologyDiffItem struct {
	Index         int      `json:"index"`
	Kind          string   `json:"kind"`
	Summary       string   `json:"summary"`
	Detail        string   `json:"detail,omitempty"`
	AffectedNodes []string `json:"affected_nodes,omitempty"`
}

// TopologyApplyResult is returned by POST /api/v1/topology/apply.
type TopologyApplyResult struct {
	DryRun        bool               `json:"dry_run"`
	AppliedCount  int                `json:"applied_count"`
	Changes       []TopologyDiffItem `json:"changes"`
	AffectedNodes []string           `json:"affected_nodes"`
	Warnings      []string           `json:"warnings,omitempty"`
}

// GetTopologyGraph aggregates servers, inbounds, external inbounds, manual firewall rules,
// outbounds, route groups, geodata catalog, users/grants, and layout in one consistent snapshot.
func (s *Service) GetTopologyGraph(ctx context.Context, viewKey string) (*TopologyGraphSnapshot, error) {
	if strings.TrimSpace(viewKey) == "" {
		viewKey = "default"
	}

	// 1. Servers + firewall policies + capabilities
	sRows, err := s.db.QueryContext(ctx, `
		SELECT sv.uuid, sv.name, COALESCE(NULLIF(sv.region_override, ''), sv.region),
		       sv.ipv4, sv.ipv6, sv.online, sv.ssh_port, sv.ssh_whitelist_enabled, sv.capabilities_json,
		       COALESCE(fp.default_deny_v4, 0), COALESCE(fp.block_ping_v4, 0),
		       COALESCE(pc.enabled, 0)
		FROM servers sv
		LEFT JOIN firewall_node_policies fp ON fp.node_uuid = sv.uuid
		LEFT JOIN protection_node_configs pc ON pc.node_uuid = sv.uuid
		ORDER BY sv.weight ASC, sv.name ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("topology query servers: %w", err)
	}
	servers := make([]TopologyServerSummary, 0)
	sshPortByNode := make(map[string]int)
	for sRows.Next() {
		var item TopologyServerSummary
		var onInt, sshWL, dDeny, bPing, protOn int
		var capsJSON string
		if err := sRows.Scan(
			&item.UUID, &item.Name, &item.Region, &item.IPv4, &item.IPv6,
			&onInt, &item.SSHPort, &sshWL, &capsJSON, &dDeny, &bPing, &protOn,
		); err != nil {
			_ = sRows.Close()
			return nil, err
		}
		item.Online = onInt == 1 || s.isNodeOnline(item.UUID)
		item.SSHWhitelistEnabled = sshWL == 1
		item.DefaultDeny = dDeny == 1
		item.BlockPing = bPing == 1
		item.ProtectionEnabled = protOn == 1
		var caps wsproto.AgentCaps
		if capsJSON != "" && capsJSON != "{}" {
			_ = json.Unmarshal([]byte(capsJSON), &caps)
		}
		item.FirewallSupported = caps.Firewall && caps.FirewallVersion >= 1
		item.FirewallGeoIPSupported = caps.FirewallGeoIP
		sshPortByNode[item.UUID] = item.SSHPort
		servers = append(servers, item)
	}
	_ = sRows.Close()

	// 2. All inbounds split cleanly into managed vs external
	allInbounds, err := s.ListInbounds(ctx, "", "")
	if err != nil {
		return nil, err
	}

	// Count active granted users per (inbound_id, virtual_inbound_id)
	physCounts := make(map[string]int)
	virtCounts := make(map[string]map[int64]int)
	if gRows, gerr := s.db.QueryContext(ctx, `
		SELECT g.inbound_id, g.virtual_inbound_id, COUNT(DISTINCT g.user_id)
		FROM user_grants g
		JOIN proxy_users u ON u.id = g.user_id
		WHERE u.status = 'active'
		GROUP BY g.inbound_id, g.virtual_inbound_id
	`); gerr == nil {
		for gRows.Next() {
			var inbID string
			var vid sql.NullInt64
			var cnt int
			if gRows.Scan(&inbID, &vid, &cnt) == nil {
				if !vid.Valid {
					physCounts[inbID] = cnt
				} else {
					if virtCounts[inbID] == nil {
						virtCounts[inbID] = make(map[int64]int)
					}
					virtCounts[inbID][vid.Int64] = cnt
				}
			}
		}
		_ = gRows.Close()
	}

	// Load 1:1 route group bindings lookup
	physGroup := make(map[string]string)
	virtGroup := make(map[string]map[int64]string)
	if bRows, berr := s.db.QueryContext(ctx, `SELECT group_id, inbound_id, virtual_inbound_id FROM route_group_bindings`); berr == nil {
		for bRows.Next() {
			var gid, inbID string
			var vid sql.NullInt64
			if bRows.Scan(&gid, &inbID, &vid) == nil {
				if !vid.Valid {
					physGroup[inbID] = gid
				} else {
					if virtGroup[inbID] == nil {
						virtGroup[inbID] = make(map[int64]string)
					}
					virtGroup[inbID][vid.Int64] = gid
				}
			}
		}
		_ = bRows.Close()
	}

	managedInbounds := make([]TopologyInboundItem, 0, len(allInbounds))
	externalInbounds := make([]Inbound, 0)
	for _, inb := range allInbounds {
		if inb.SourceType == InboundSourceExternal {
			externalInbounds = append(externalInbounds, inb)
			continue
		}
		vc := virtCounts[inb.ID]
		if vc == nil {
			vc = map[int64]int{}
		}
		vg := virtGroup[inb.ID]
		if vg == nil {
			vg = map[int64]string{}
		}
		managedInbounds = append(managedInbounds, TopologyInboundItem{
			Inbound:           inb,
			PhysicalUserCount: physCounts[inb.ID],
			VirtualUserCounts: vc,
			BoundGroupID:      physGroup[inb.ID],
			VirtualGroupIDs:   vg,
		})
	}

	// 3. Manual host firewall rules (non-inbound, non-outbound, strictly excluding SSH port rules!)
	manualRules := make([]TopologyManualFirewallRule, 0)
	if fwRows, ferr := s.db.QueryContext(ctx, `
		SELECT id, node_uuid, origin, action, protocol, port, source, source_kind, source_ref, stack, priority, enabled, comment
		FROM firewall_rules
		WHERE origin NOT IN ('inbound', 'outbound')
		ORDER BY node_uuid ASC, priority ASC, created_at ASC
	`); ferr == nil {
		for fwRows.Next() {
			var r TopologyManualFirewallRule
			var en int
			if fwRows.Scan(&r.ID, &r.NodeUUID, &r.Origin, &r.Action, &r.Protocol, &r.Port, &r.Source, &r.SourceKind, &r.SourceRef, &r.Stack, &r.Priority, &en, &r.Comment) == nil {
				r.Enabled = en == 1
				sshPort := sshPortByNode[r.NodeUUID]
				if sshPort <= 0 {
					sshPort = 22
				}
				if r.Protocol == "tcp" && r.Port == strconv.Itoa(sshPort) {
					continue
				}
				if r.Priority == 1 && strings.Contains(strings.ToLower(r.Comment), "ssh") {
					continue
				}
				manualRules = append(manualRules, r)
			}
		}
		_ = fwRows.Close()
	}

	// 4. Outbounds, RouteGroups, LegacyRoutes, GeoCatalog
	outbounds, err := s.ListOutbounds(ctx, "")
	if err != nil {
		return nil, err
	}
	routeGroups, err := s.ListRouteGroups(ctx)
	if err != nil {
		return nil, err
	}
	legacyRoutes, err := s.ListRoutes(ctx, "")
	if err != nil {
		return nil, err
	}
	geoCatalog, err := s.GetGeoCatalog(ctx)
	if err != nil {
		return nil, err
	}

	// 5. Proxy users + their granted managed inbounds/virtual inbounds for Path Simulator modal
	users := make([]TopologyUserSummary, 0)
	if uRows, uerr := s.db.QueryContext(ctx, `SELECT id, username, status FROM proxy_users ORDER BY created_at ASC`); uerr == nil {
		for uRows.Next() {
			var u TopologyUserSummary
			if uRows.Scan(&u.ID, &u.Username, &u.Status) == nil {
				u.Grants = []RouteSourceRef{}
				users = append(users, u)
			}
		}
		_ = uRows.Close()
	}
	userIdx := make(map[string]int, len(users))
	for i, u := range users {
		userIdx[u.ID] = i
	}
	if ugRows, ugErr := s.db.QueryContext(ctx, `
		SELECT g.user_id, g.inbound_id, COALESCE(i.name, ''), COALESCE(i.core, ''),
		       g.virtual_inbound_id, COALESCE(v.name, '')
		FROM user_grants g
		JOIN inbounds i ON i.id = g.inbound_id
		LEFT JOIN virtual_inbounds v ON v.id = g.virtual_inbound_id
		WHERE i.source_type = 'managed'
		ORDER BY i.sort_index ASC, g.id ASC
	`); ugErr == nil {
		for ugRows.Next() {
			var uid string
			var ref RouteSourceRef
			var vid sql.NullInt64
			if ugRows.Scan(&uid, &ref.InboundID, &ref.InboundName, &ref.Core, &vid, &ref.VirtualInboundName) == nil {
				if vid.Valid {
					v := vid.Int64
					ref.VirtualInboundID = &v
				}
				if idx, ok := userIdx[uid]; ok {
					users[idx].Grants = append(users[idx].Grants, ref)
				}
			}
		}
		_ = ugRows.Close()
	}

	// 6. Persisted canvas layout
	layout := s.GetTopologyLayout(ctx, viewKey)

	return &TopologyGraphSnapshot{
		Servers:             servers,
		Inbounds:            managedInbounds,
		ExternalInbounds:    externalInbounds,
		ManualFirewallRules: manualRules,
		Outbounds:           outbounds,
		RouteGroups:         routeGroups,
		LegacyRoutes:        legacyRoutes,
		GeoCatalog:          geoCatalog,
		Users:               users,
		Layout:              layout,
	}, nil
}

// GetTopologyLayout loads persisted node coordinates & viewport settings.
func (s *Service) GetTopologyLayout(ctx context.Context, viewKey string) TopologyLayout {
	if strings.TrimSpace(viewKey) == "" {
		viewKey = "default"
	}
	out := TopologyLayout{
		ViewKey:   viewKey,
		Viewport:  map[string]any{},
		Positions: map[string]any{},
		UIPrefs:   map[string]any{},
	}
	var vpJSON, posJSON, prefJSON, updatedAt string
	err := s.db.QueryRowContext(ctx, `
		SELECT viewport_json, positions_json, ui_prefs_json, updated_at
		FROM topology_canvas_layouts WHERE view_key = ?
	`, viewKey).Scan(&vpJSON, &posJSON, &prefJSON, &updatedAt)
	if err != nil {
		return out
	}
	_ = json.Unmarshal([]byte(vpJSON), &out.Viewport)
	_ = json.Unmarshal([]byte(posJSON), &out.Positions)
	_ = json.Unmarshal([]byte(prefJSON), &out.UIPrefs)
	if out.Viewport == nil {
		out.Viewport = map[string]any{}
	}
	if out.Positions == nil {
		out.Positions = map[string]any{}
	}
	if out.UIPrefs == nil {
		out.UIPrefs = map[string]any{}
	}
	out.UpdatedAt = updatedAt
	return out
}

// SaveTopologyLayout persists canvas viewport & node positions without touching any node agents.
func (s *Service) SaveTopologyLayout(ctx context.Context, in TopologyLayout) (TopologyLayout, error) {
	if strings.TrimSpace(in.ViewKey) == "" {
		in.ViewKey = "default"
	}
	if in.Viewport == nil {
		in.Viewport = map[string]any{}
	}
	if in.Positions == nil {
		in.Positions = map[string]any{}
	}
	if in.UIPrefs == nil {
		in.UIPrefs = map[string]any{}
	}
	vpBytes, _ := json.Marshal(in.Viewport)
	posBytes, _ := json.Marshal(in.Positions)
	prefBytes, _ := json.Marshal(in.UIPrefs)
	nowStr := db.FormatUTC(s.now())

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO topology_canvas_layouts(view_key, viewport_json, positions_json, ui_prefs_json, updated_at)
		VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(view_key) DO UPDATE SET
			viewport_json = excluded.viewport_json,
			positions_json = excluded.positions_json,
			ui_prefs_json = excluded.ui_prefs_json,
			updated_at = excluded.updated_at
	`, in.ViewKey, string(vpBytes), string(posBytes), string(prefBytes), nowStr); err != nil {
		return TopologyLayout{}, err
	}
	in.UpdatedAt = nowStr
	return in, nil
}

// ApplyTopologyBatch validates (and optionally commits) a staged batch of canvas operations.
// When req.DryRun == true, zero database mutations occur and a structured diff preview is returned.
func (s *Service) ApplyTopologyBatch(ctx context.Context, req TopologyApplyRequest) (*TopologyApplyResult, error) {
	res := &TopologyApplyResult{
		DryRun:        req.DryRun,
		Changes:       make([]TopologyDiffItem, 0, len(req.Operations)),
		AffectedNodes: make([]string, 0),
		Warnings:      make([]string, 0),
	}
	if len(req.Operations) == 0 {
		return res, nil
	}

	affectedSet := make(map[string]struct{})
	addAffected := func(nodes ...string) {
		for _, n := range nodes {
			if strings.TrimSpace(n) != "" {
				affectedSet[n] = struct{}{}
			}
		}
	}

	// Track sources unbound earlier in this same batch so dry-run & orphan-outbound checks are accurate.
	type unboundKey struct {
		inbID string
		vid   int64
		hasV  bool
	}
	unboundSources := make(map[unboundKey]struct{})
	// Track client-side draft RouteGroup IDs (draft-rg-*) created earlier in this same batch
	// so users can create a switchboard and immediately wire inbounds/outbounds on canvas in one commit.
	draftGroupIDMap := make(map[string]string)
	draftGroupNames := make(map[string]string)
	// Track client-side draft manual firewall rules (draft-fw-*) & duplicate deletes in this same batch.
	type draftFwInfo struct {
		realID   string
		nodeUUID string
		port     string
	}
	draftFwByKey := make(map[string]draftFwInfo)
	draftFwQueue := make([]draftFwInfo, 0)
	deletedManualRules := make(map[string]struct{})
	// Track client-side draft outbounds (draft-ob-<landingInboundID>) created earlier in this same batch.
	draftOutboundIDMap := make(map[string]string)
	draftOutboundTags := make(map[string]string)

	for idx, op := range req.Operations {
		kind := strings.ToLower(strings.TrimSpace(op.Kind))
		switch kind {
		case "set_inbound_firewall":
			inb, err := s.GetInbound(ctx, op.InboundID)
			if err != nil {
				return nil, err
			}
			if inb.SourceType == InboundSourceExternal {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "external inbounds do not have host firewall rules")
			}
			upd := InboundInput{
				NodeUUID:         inb.NodeUUID,
				FirewallPublic:   op.FirewallPublic,
				FirewallGeoRules: op.FirewallGeoRules,
				DryRun:           req.DryRun,
			}
			if op.FirewallAllowExternalInbounds != nil {
				upd.FirewallAllowExternalInbounds = *op.FirewallAllowExternalInbounds
			}
			if op.FirewallAllowNodes != nil {
				upd.FirewallAllowNodes = *op.FirewallAllowNodes
			}
			if _, dry, err := s.UpdateInbound(ctx, inb.ID, upd); err != nil {
				return nil, err
			} else if dry != nil {
				res.Warnings = append(res.Warnings, dry.Warnings...)
			}
			addAffected(inb.NodeUUID)
			res.Changes = append(res.Changes, TopologyDiffItem{
				Index:         idx + 1,
				Kind:          kind,
				Summary:       fmt.Sprintf("更新入站「%s」(:%d) 防火墙流量入口规则", inb.Name, inb.Port),
				Detail:        describeInboundFWOp(op),
				AffectedNodes: []string{inb.NodeUUID},
			})

		case "set_host_policy":
			srv, err := s.loadServer(ctx, op.NodeUUID)
			if err != nil {
				return nil, err
			}
			addAffected(srv.UUID)
			var desc []string
			if op.DefaultDeny != nil {
				desc = append(desc, fmt.Sprintf("默认拒绝=%v", *op.DefaultDeny))
			}
			if op.BlockPing != nil {
				desc = append(desc, fmt.Sprintf("禁Ping=%v", *op.BlockPing))
			}
			if !req.DryRun {
				nowStr := db.FormatUTC(s.now())
				var curD4, curB4 int
				_ = s.db.QueryRowContext(ctx, `SELECT default_deny_v4, block_ping_v4 FROM firewall_node_policies WHERE node_uuid = ?`, srv.UUID).Scan(&curD4, &curB4)
				nextDeny := curD4 == 1
				if op.DefaultDeny != nil {
					nextDeny = *op.DefaultDeny
				}
				nextPing := curB4 == 1
				if op.BlockPing != nil {
					nextPing = *op.BlockPing
				}
				if _, err := s.db.ExecContext(ctx, `
					INSERT INTO firewall_node_policies(node_uuid, revision, default_deny_v4, default_deny_v6, block_ping_v4, block_ping_v6, updated_at)
					VALUES(?, 1, ?, ?, ?, ?, ?)
					ON CONFLICT(node_uuid) DO UPDATE SET
						revision = revision + 1,
						default_deny_v4 = excluded.default_deny_v4,
						default_deny_v6 = excluded.default_deny_v6,
						block_ping_v4 = excluded.block_ping_v4,
						block_ping_v6 = excluded.block_ping_v6,
						updated_at = excluded.updated_at
				`, srv.UUID, boolToInt(nextDeny), boolToInt(nextDeny), boolToInt(nextPing), boolToInt(nextPing), nowStr); err != nil {
					return nil, err
				}
				_ = s.pushFirewallApply(ctx, srv.UUID)
			}
			res.Changes = append(res.Changes, TopologyDiffItem{
				Index:         idx + 1,
				Kind:          kind,
				Summary:       fmt.Sprintf("更新节点「%s」主机安全加固策略", srv.Name),
				Detail:        strings.Join(desc, " · "),
				AffectedNodes: []string{srv.UUID},
			})

		case "link_relay_to_landing":
			relaySrv, err := s.loadServer(ctx, op.RelayNodeUUID)
			if err != nil {
				return nil, err
			}
			landingInb, err := s.GetInbound(ctx, op.LandingInboundID)
			if err != nil {
				return nil, err
			}
			if landingInb.SourceType == InboundSourceExternal || landingInb.NodeUUID == "" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "landing_inbound_id must be a managed inbound")
			}
			if landingInb.NodeUUID == relaySrv.UUID {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "relay node cannot link to an inbound on the same server")
			}
			landingSrv, _ := s.loadServer(ctx, landingInb.NodeUUID)
			landingSrvName := landingInb.NodeUUID
			if landingSrv != nil {
				landingSrvName = landingSrv.Name
			}
			var landingVirtName string
			if op.LandingVirtualInboundID != nil {
				if err := s.db.QueryRowContext(ctx, `SELECT name FROM virtual_inbounds WHERE id = ? AND inbound_id = ?`,
					*op.LandingVirtualInboundID, landingInb.ID).Scan(&landingVirtName); err != nil {
					return nil, apierr.BadRequest(apierr.CodeValidationFailed, "landing_virtual_inbound_id does not belong to landing_inbound_id")
				}
			}
			autoAllow := true
			if op.FirewallAuto != nil {
				autoAllow = *op.FirewallAuto
			}

			// Reuse an existing outbound referencing (landingInb, landingVirtualInboundID) if present, otherwise create one.
			var existingObID string
			if op.LandingVirtualInboundID != nil {
				_ = s.db.QueryRowContext(ctx, `
					SELECT id FROM outbounds
					WHERE source_inbound_id = ? AND source_virtual_inbound_id = ?
					ORDER BY created_at ASC LIMIT 1
				`, landingInb.ID, *op.LandingVirtualInboundID).Scan(&existingObID)
			} else {
				_ = s.db.QueryRowContext(ctx, `
					SELECT id FROM outbounds
					WHERE source_inbound_id = ? AND source_virtual_inbound_id IS NULL
					ORDER BY created_at ASC LIMIT 1
				`, landingInb.ID).Scan(&existingObID)
			}
			var targetTag string
			if existingObID != "" {
				ob, gerr := s.GetOutbound(ctx, existingObID)
				if gerr != nil {
					return nil, gerr
				}
				targetTag = ob.Tag
				if !req.DryRun {
					nodes := dedupStrings(append(ob.NodeUUIDs, relaySrv.UUID))
					en := true
					if _, _, err := s.UpdateOutbound(ctx, ob.ID, OutboundInput{
						NodeUUIDs:         nodes,
						FirewallAutoAllow: &autoAllow,
						Enabled:           &en,
					}); err != nil {
						return nil, err
					}
				}
			} else {
				draft, derr := s.BuildOutboundFromInbound(ctx, landingInb.ID)
				if derr != nil {
					return nil, derr
				}
				if strings.TrimSpace(op.OutboundTag) != "" {
					draft.Tag = strings.TrimSpace(op.OutboundTag)
				} else if landingVirtName != "" {
					draft.Tag = fmt.Sprintf("%s-%s-out", landingInb.Name, landingVirtName)
				}
				draft.SourceVirtualInboundID = op.LandingVirtualInboundID
				draft.NodeUUIDs = []string{relaySrv.UUID}
				draft.FirewallAutoAllow = &autoAllow
				draft.DryRun = req.DryRun
				targetTag = draft.Tag
				createdOb, _, err := s.CreateOutbound(ctx, *draft)
				if err != nil {
					return nil, err
				}
				draftObKey := "draft-ob-" + landingInb.ID
				if op.LandingVirtualInboundID != nil {
					draftObKey += "::" + strconv.FormatInt(*op.LandingVirtualInboundID, 10)
				}
				draftOutboundTags[draftObKey] = targetTag
				if !req.DryRun && createdOb != nil {
					draftOutboundIDMap[draftObKey] = createdOb.ID
				}
			}

			// Optionally bind the relay's source inbound/virtual inbound 1:1 directly to this outbound.
			if op.Source != nil && op.Source.InboundID != "" && !req.DryRun {
				if err := s.bindSourceToDirectOutbound(ctx, *op.Source, targetTag); err != nil {
					return nil, err
				}
			}
			addAffected(relaySrv.UUID, landingInb.NodeUUID)
			landingDisplay := fmt.Sprintf("落地「%s:%d」", landingSrvName, landingInb.Port)
			if landingVirtName != "" {
				landingDisplay = fmt.Sprintf("落地「%s:%d / [%s]」", landingSrvName, landingInb.Port, landingVirtName)
			}
			res.Changes = append(res.Changes, TopologyDiffItem{
				Index:         idx + 1,
				Kind:          kind,
				Summary:       fmt.Sprintf("中转「%s」→ %s一体化联动", relaySrv.Name, landingDisplay),
				Detail:        fmt.Sprintf("出站 %s · firewall_auto_allow=%v（自动放行中转 IP 并豁免限流）", targetTag, autoAllow),
				AffectedNodes: []string{relaySrv.UUID, landingInb.NodeUUID},
			})

		case "unlink_outbound_firewall":
			rawObID := strings.TrimSpace(op.OutboundID)
			resolvedObID := rawObID
			if realID, ok := draftOutboundIDMap[rawObID]; ok {
				resolvedObID = realID
			}
			if strings.HasPrefix(rawObID, "draft-") && resolvedObID == rawObID {
				tag := draftOutboundTags[rawObID]
				if tag == "" {
					tag = rawObID
				}
				res.Changes = append(res.Changes, TopologyDiffItem{
					Index:   idx + 1,
					Kind:    kind,
					Summary: fmt.Sprintf("取消本次暂存的出站联动「%s」", tag),
				})
				break
			}
			ob, err := s.GetOutbound(ctx, resolvedObID)
			if err != nil {
				return nil, err
			}
			var landingNode string
			if ob.SourceInboundID != "" {
				if li, lerr := s.GetInbound(ctx, ob.SourceInboundID); lerr == nil {
					landingNode = li.NodeUUID
				}
			}

			// Helper: count active bindings/routes/chains still referencing this outbound
			// (excluding sources unbound earlier in the same batch).
			isStillUsedOnNode := func(nodeUUID string) bool {
				// 1. Bound route groups whose final_outbound_tag == ob.Tag
				if rows, rerr := s.db.QueryContext(ctx, `
					SELECT b.inbound_id, b.virtual_inbound_id, i.node_uuid
					FROM route_group_bindings b
					JOIN route_groups g ON g.id = b.group_id
					JOIN inbounds i ON i.id = b.inbound_id
					WHERE LOWER(g.final_outbound_tag) = LOWER(?)
				`, ob.Tag); rerr == nil {
					defer rows.Close()
					for rows.Next() {
						var inbID, nUUID string
						var vid sql.NullInt64
						if rows.Scan(&inbID, &vid, &nUUID) == nil {
							k := unboundKey{inbID: inbID, vid: vid.Int64, hasV: vid.Valid}
							if _, wasUnbound := unboundSources[k]; wasUnbound {
								continue
							}
							if nodeUUID == "" || nUUID == nodeUUID {
								return true
							}
						}
					}
				}
				// 2. Routes (in route groups or legacy flat routes) targeting or failing over to ob.Tag
				if rows, rerr := s.db.QueryContext(ctx, `
					SELECT r.group_id, r.node_uuids_json
					FROM routes r
					WHERE LOWER(r.target_outbound_tag) = LOWER(?) OR LOWER(r.backup_outbound_tag) = LOWER(?)
				`, ob.Tag, ob.Tag); rerr == nil {
					defer rows.Close()
					for rows.Next() {
						var gid sql.NullString
						var nodesJSON string
						if rows.Scan(&gid, &nodesJSON) == nil {
							if nodeUUID == "" {
								return true
							}
							if gid.Valid && gid.String != "" {
								// Check if any bound inbound of this group belongs to nodeUUID
								var cnt int
								_ = s.db.QueryRowContext(ctx, `
									SELECT COUNT(1) FROM route_group_bindings b
									JOIN inbounds i ON i.id = b.inbound_id
									WHERE b.group_id = ? AND i.node_uuid = ?
								`, gid.String, nodeUUID).Scan(&cnt)
								if cnt > 0 {
									return true
								}
							} else {
								var nlist []string
								_ = json.Unmarshal([]byte(nodesJSON), &nlist)
								if len(nlist) == 0 {
									return true
								}
								for _, u := range nlist {
									if u == nodeUUID {
										return true
									}
								}
							}
						}
					}
				}
				// 3. Downstream outbounds chaining via this outbound
				var depCount int
				if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbounds WHERE via_outbound_id = ?`, ob.ID).Scan(&depCount); err == nil && depCount > 0 {
					return true
				}
				return false
			}

			nextNodes := make([]string, 0, len(ob.NodeUUIDs))
			if op.RelayNodeUUID != "" {
				stillOnRelay := isStillUsedOnNode(op.RelayNodeUUID)
				for _, n := range ob.NodeUUIDs {
					if n == op.RelayNodeUUID && !stillOnRelay {
						continue
					}
					nextNodes = append(nextNodes, n)
				}
			} else {
				nextNodes = ob.NodeUUIDs
			}

			willDeleteOutbound := ob.SourceInboundID != "" && len(nextNodes) == 0 && !isStillUsedOnNode("")

			if !req.DryRun {
				// Clean up empty auto-created "直通 · <tag>" route groups with zero bindings
				_, _ = s.db.ExecContext(ctx, `
					DELETE FROM route_groups
					WHERE LOWER(final_outbound_tag) = LOWER(?)
					  AND name LIKE '直通 · %'
					  AND NOT EXISTS (SELECT 1 FROM route_group_bindings b WHERE b.group_id = route_groups.id)
					  AND NOT EXISTS (SELECT 1 FROM routes r WHERE r.group_id = route_groups.id)
				`, ob.Tag)

				if willDeleteOutbound {
					if err := s.DeleteOutbound(ctx, ob.ID); err != nil {
						return nil, err
					}
				} else if op.RelayNodeUUID != "" {
					if _, _, err := s.UpdateOutbound(ctx, ob.ID, OutboundInput{NodeUUIDs: nextNodes}); err != nil {
						return nil, err
					}
				} else {
					off := false
					if _, _, err := s.UpdateOutbound(ctx, ob.ID, OutboundInput{FirewallAutoAllow: &off}); err != nil {
						return nil, err
					}
				}
			}
			addAffected(ob.NodeUUIDs...)
			addAffected(landingNode)
			summary := fmt.Sprintf("解除出站「%s」落地白名单联动", ob.Tag)
			detail := "目标落地入站将同步撤回对应中转机白名单"
			if willDeleteOutbound {
				summary = fmt.Sprintf("解除连线并同步删除无引用出站「%s」", ob.Tag)
				detail = "无其他入站或路由引用此出站，将自动删除该出站并撤回落地机白名单"
			}
			res.Changes = append(res.Changes, TopologyDiffItem{
				Index:         idx + 1,
				Kind:          kind,
				Summary:       summary,
				Detail:        detail,
				AffectedNodes: dedupStrings(append(ob.NodeUUIDs, landingNode)),
			})

		case "set_outbound_chain":
			rawObID := strings.TrimSpace(op.OutboundID)
			resolvedObID := rawObID
			if realID, ok := draftOutboundIDMap[rawObID]; ok {
				resolvedObID = realID
			}
			viaVal := ""
			if op.ViaOutboundID != nil {
				viaVal = strings.TrimSpace(*op.ViaOutboundID)
				if realVia, ok := draftOutboundIDMap[viaVal]; ok {
					viaVal = realVia
				}
			}
			if strings.HasPrefix(rawObID, "draft-") && resolvedObID == rawObID {
				tag := draftOutboundTags[rawObID]
				if tag == "" {
					tag = rawObID
				}
				res.Changes = append(res.Changes, TopologyDiffItem{
					Index:   idx + 1,
					Kind:    kind,
					Summary: fmt.Sprintf("更新暂存出站「%s」链式前置跳 (via_outbound_id)", tag),
				})
				break
			}
			ob, err := s.GetOutbound(ctx, resolvedObID)
			if err != nil {
				return nil, err
			}
			if strings.HasPrefix(viaVal, "draft-") && req.DryRun {
				res.Changes = append(res.Changes, TopologyDiffItem{
					Index:         idx + 1,
					Kind:          kind,
					Summary:       fmt.Sprintf("更新出站「%s」链式前置跳 (via_outbound_id)", ob.Tag),
					Detail:        "前置跳（暂存出站）: " + viaVal,
					AffectedNodes: ob.NodeUUIDs,
				})
				break
			}
			if _, _, err := s.UpdateOutbound(ctx, ob.ID, OutboundInput{
				ViaOutboundID: &viaVal,
				DryRun:        req.DryRun,
			}); err != nil {
				return nil, err
			}
			addAffected(ob.NodeUUIDs...)
			res.Changes = append(res.Changes, TopologyDiffItem{
				Index:         idx + 1,
				Kind:          kind,
				Summary:       fmt.Sprintf("更新出站「%s」链式前置跳 (via_outbound_id)", ob.Tag),
				Detail:        func() string { if viaVal == "" { return "解除前置跳，改为直拨" }; return "前置跳 ID: " + viaVal }(),
				AffectedNodes: ob.NodeUUIDs,
			})

		case "bind_route_group":
			if op.Source == nil || op.Source.InboundID == "" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "source.inbound_id is required for bind_route_group")
			}
			nodes, err := s.validateRouteGroupBindings(ctx, []RouteSourceRef{*op.Source})
			if err != nil {
				return nil, err
			}
			rawGroupID := strings.TrimSpace(op.GroupID)
			resolvedGroupID := rawGroupID
			if realID, ok := draftGroupIDMap[rawGroupID]; ok {
				resolvedGroupID = realID
			}
			grpLabel := "解除绑定（恢复默认）"
			if resolvedGroupID != "" {
				if draftName, isDraft := draftGroupNames[rawGroupID]; isDraft && req.DryRun {
					grpLabel = fmt.Sprintf("1:1 绑定到分流路由组「%s」", draftName)
				} else {
					g, gerr := s.GetRouteGroup(ctx, resolvedGroupID)
					if gerr != nil {
						return nil, gerr
					}
					grpLabel = fmt.Sprintf("1:1 绑定到分流路由组「%s」", g.Name)
				}
			}
			if resolvedGroupID == "" {
				k := unboundKey{inbID: op.Source.InboundID}
				if op.Source.VirtualInboundID != nil {
					k.vid = *op.Source.VirtualInboundID
					k.hasV = true
				}
				unboundSources[k] = struct{}{}
			}
			if !req.DryRun {
				if err := s.BindSourceToRouteGroup(ctx, *op.Source, resolvedGroupID); err != nil {
					return nil, err
				}
			}
			addAffected(nodes...)
			res.Changes = append(res.Changes, TopologyDiffItem{
				Index:         idx + 1,
				Kind:          kind,
				Summary:       grpLabel,
				Detail:        fmt.Sprintf("入站 %s（自动替换旧路由绑定）", op.Source.InboundID),
				AffectedNodes: nodes,
			})

		case "set_direct_outbound":
			if op.Source == nil || op.Source.InboundID == "" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "source.inbound_id is required for set_direct_outbound")
			}
			targetTag := strings.TrimSpace(op.TargetOutbound)
			if targetTag == "" {
				targetTag = "direct"
			}
			nodes, err := s.validateRouteGroupBindings(ctx, []RouteSourceRef{*op.Source})
			if err != nil {
				return nil, err
			}
			if !req.DryRun {
				if err := s.bindSourceToDirectOutbound(ctx, *op.Source, targetTag); err != nil {
					return nil, err
				}
			}
			addAffected(nodes...)
			res.Changes = append(res.Changes, TopologyDiffItem{
				Index:         idx + 1,
				Kind:          kind,
				Summary:       fmt.Sprintf("专线直通 → 出站「%s」（1:1 唯一路由）", targetTag),
				AffectedNodes: nodes,
			})

		case "upsert_route_group":
			if op.RouteGroupInput == nil {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "route_group payload is required")
			}
			if strings.TrimSpace(op.RouteGroupInput.Name) == "" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "route group name is required")
			}
			if op.RouteGroupInput.Rules != nil {
				for _, r := range *op.RouteGroupInput.Rules {
					rc := r
					if err := s.validateRouteGroupRuleInput(&rc); err != nil {
						return nil, err
					}
				}
			}
			rawGroupID := strings.TrimSpace(op.GroupID)
			isDraftID := strings.HasPrefix(rawGroupID, "draft-")
			resolvedGroupID := rawGroupID
			if realID, ok := draftGroupIDMap[rawGroupID]; ok {
				resolvedGroupID = realID
			} else if isDraftID {
				resolvedGroupID = ""
			}
			if isDraftID {
				draftGroupNames[rawGroupID] = strings.TrimSpace(op.RouteGroupInput.Name)
			}
			if !req.DryRun {
				if resolvedGroupID != "" {
					if _, err := s.UpdateRouteGroup(ctx, resolvedGroupID, *op.RouteGroupInput); err != nil {
						return nil, err
					}
				} else {
					created, err := s.CreateRouteGroup(ctx, *op.RouteGroupInput)
					if err != nil {
						return nil, err
					}
					if isDraftID {
						draftGroupIDMap[rawGroupID] = created.ID
					}
				}
			}
			res.Changes = append(res.Changes, TopologyDiffItem{
				Index:   idx + 1,
				Kind:    kind,
				Summary: fmt.Sprintf("保存虚拟路由组「%s」", op.RouteGroupInput.Name),
			})

		case "delete_route_group":
			rawGroupID := strings.TrimSpace(op.GroupID)
			resolvedGroupID := rawGroupID
			if realID, ok := draftGroupIDMap[rawGroupID]; ok {
				resolvedGroupID = realID
			}
			if draftName, isDraft := draftGroupNames[rawGroupID]; isDraft && req.DryRun {
				delete(draftGroupNames, rawGroupID)
				res.Changes = append(res.Changes, TopologyDiffItem{
					Index:   idx + 1,
					Kind:    kind,
					Summary: fmt.Sprintf("删除虚拟路由组「%s」", draftName),
				})
				break
			}
			g, err := s.GetRouteGroup(ctx, resolvedGroupID)
			if err != nil {
				return nil, err
			}
			nodes := s.nodeUUIDsForBindings(ctx, g.Bindings)
			if !req.DryRun {
				if err := s.DeleteRouteGroup(ctx, resolvedGroupID); err != nil {
					return nil, err
				}
				if strings.HasPrefix(rawGroupID, "draft-") {
					delete(draftGroupIDMap, rawGroupID)
					delete(draftGroupNames, rawGroupID)
				}
			}
			addAffected(nodes...)
			res.Changes = append(res.Changes, TopologyDiffItem{
				Index:         idx + 1,
				Kind:          kind,
				Summary:       fmt.Sprintf("删除虚拟路由组「%s」", g.Name),
				AffectedNodes: nodes,
			})

		case "create_manual_fw_rule":
			srv, err := s.loadServer(ctx, op.NodeUUID)
			if err != nil {
				return nil, err
			}
			port := strings.TrimSpace(op.Port)
			if port == "" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "port is required")
			}
			proto := strings.ToLower(strings.TrimSpace(op.Protocol))
			if proto == "" {
				proto = "tcp"
			}
			action := strings.ToLower(strings.TrimSpace(op.Action))
			if action == "" {
				action = "allow"
			}
			stack := strings.ToLower(strings.TrimSpace(op.Stack))
			if stack == "" {
				stack = "v4"
			}
			srcKind := strings.ToLower(strings.TrimSpace(op.SourceKind))
			if srcKind == "" {
				if strings.TrimSpace(op.SourceCIDR) != "" {
					srcKind = "cidr"
				} else {
					srcKind = "any"
				}
			}
			if (srcKind == "geoip" || srcKind == "geoip_not") && op.SourceRef != "" {
				if err := checkServerFirewallGeoIPCapability(srv); err != nil {
					return nil, err
				}
			}
			var createdFwID string
			if !req.DryRun {
				rid, err := crypto.NewUUIDv4()
				if err != nil {
					return nil, err
				}
				createdFwID = rid
				nowStr := db.FormatUTC(s.now())
				if _, err := s.db.ExecContext(ctx, `
					INSERT INTO firewall_rules(
						id, node_uuid, origin, inbound_id, action, protocol, port,
						source, source_kind, source_ref, stack, priority, enabled, comment, created_at, updated_at
					) VALUES(?, ?, 'web', NULL, ?, ?, ?, ?, ?, ?, ?, 100, 1, ?, ?, ?)
				`, rid, srv.UUID, action, proto, port, strings.TrimSpace(op.SourceCIDR), srcKind, strings.ToLower(strings.TrimSpace(op.SourceRef)),
					stack, strings.TrimSpace(op.Comment), nowStr, nowStr); err != nil {
					return nil, err
				}
				_, _ = s.db.ExecContext(ctx, `
					INSERT INTO firewall_node_policies(node_uuid, revision, updated_at) VALUES(?, 1, ?)
					ON CONFLICT(node_uuid) DO UPDATE SET revision = revision + 1, updated_at = excluded.updated_at
				`, srv.UUID, nowStr)
				_ = s.pushFirewallApply(ctx, srv.UUID)
			}
			fwInfo := draftFwInfo{realID: createdFwID, nodeUUID: srv.UUID, port: port}
			if rawKey := strings.TrimSpace(op.RuleID); rawKey != "" {
				draftFwByKey[rawKey] = fwInfo
			}
			draftFwQueue = append(draftFwQueue, fwInfo)
			addAffected(srv.UUID)
			res.Changes = append(res.Changes, TopologyDiffItem{
				Index:         idx + 1,
				Kind:          kind,
				Summary:       fmt.Sprintf("节点「%s」新增宿主机端口防火墙规则 :%s/%s (%s)", srv.Name, port, proto, srcKind),
				AffectedNodes: []string{srv.UUID},
			})

		case "delete_manual_fw_rule":
			rawRuleID := strings.TrimSpace(op.RuleID)
			if _, dup := deletedManualRules[rawRuleID]; dup {
				res.Changes = append(res.Changes, TopologyDiffItem{
					Index:   idx + 1,
					Kind:    kind,
					Summary: "跳过重复删除的宿主机防火墙规则",
				})
				break
			}
			// Handle deletion of a draft firewall rule created earlier in this same batch (or stale draft-fw-* ID).
			if strings.HasPrefix(rawRuleID, "draft-") {
				info, ok := draftFwByKey[rawRuleID]
				if ok {
					delete(draftFwByKey, rawRuleID)
				} else if len(draftFwQueue) > 0 {
					info = draftFwQueue[0]
					draftFwQueue = draftFwQueue[1:]
					ok = true
				}
				if ok && !req.DryRun && info.realID != "" {
					if _, err := s.db.ExecContext(ctx, `DELETE FROM firewall_rules WHERE id = ?`, info.realID); err != nil {
						return nil, err
					}
					nowStr := db.FormatUTC(s.now())
					_, _ = s.db.ExecContext(ctx, `UPDATE firewall_node_policies SET revision = revision + 1, updated_at = ? WHERE node_uuid = ?`, nowStr, info.nodeUUID)
					_ = s.pushFirewallApply(ctx, info.nodeUUID)
				}
				deletedManualRules[rawRuleID] = struct{}{}
				if info.nodeUUID != "" {
					addAffected(info.nodeUUID)
				}
				res.Changes = append(res.Changes, TopologyDiffItem{
					Index:         idx + 1,
					Kind:          kind,
					Summary:       "取消本次暂存的宿主机防火墙规则",
					AffectedNodes: func() []string { if info.nodeUUID != "" { return []string{info.nodeUUID} }; return nil }(),
				})
				break
			}
			var nodeUUID, origin, port string
			err := s.db.QueryRowContext(ctx, `SELECT node_uuid, origin, port FROM firewall_rules WHERE id = ?`, rawRuleID).
				Scan(&nodeUUID, &origin, &port)
			if errors.Is(err, sql.ErrNoRows) {
				deletedManualRules[rawRuleID] = struct{}{}
				res.Warnings = append(res.Warnings, fmt.Sprintf("宿主机防火墙规则 %s 已不存在，将自动跳过删除", rawRuleID))
				res.Changes = append(res.Changes, TopologyDiffItem{
					Index:   idx + 1,
					Kind:    kind,
					Summary: "跳过已不存在的宿主机防火墙规则",
					Detail:  rawRuleID,
				})
				break
			}
			if err != nil {
				return nil, err
			}
			if origin == "inbound" || origin == "outbound" {
				return nil, apierr.Conflict(apierr.CodeConflict, "linked inbound/outbound rules must be unlinked via inbound/outbound operations")
			}
			deletedManualRules[rawRuleID] = struct{}{}
			if !req.DryRun {
				if _, err := s.db.ExecContext(ctx, `DELETE FROM firewall_rules WHERE id = ?`, rawRuleID); err != nil {
					return nil, err
				}
				nowStr := db.FormatUTC(s.now())
				_, _ = s.db.ExecContext(ctx, `UPDATE firewall_node_policies SET revision = revision + 1, updated_at = ? WHERE node_uuid = ?`, nowStr, nodeUUID)
				_ = s.pushFirewallApply(ctx, nodeUUID)
			}
			addAffected(nodeUUID)
			res.Changes = append(res.Changes, TopologyDiffItem{
				Index:         idx + 1,
				Kind:          kind,
				Summary:       fmt.Sprintf("删除宿主机手动防火墙规则 :%s", port),
				AffectedNodes: []string{nodeUUID},
			})

		default:
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("unsupported topology operation kind %q", op.Kind))
		}
	}

	for nid := range affectedSet {
		res.AffectedNodes = append(res.AffectedNodes, nid)
	}
	if !req.DryRun {
		res.AppliedCount = len(res.Changes)
	}
	return res, nil
}

// bindSourceToDirectOutbound creates or reuses a lightweight 1:1 direct-pass RouteGroup targeting targetTag.
func (s *Service) bindSourceToDirectOutbound(ctx context.Context, src RouteSourceRef, targetTag string) error {
	name := "直通 · " + targetTag
	var existingID string
	err := s.db.QueryRowContext(ctx, `
		SELECT id FROM route_groups
		WHERE is_global_base = 0 AND inherit_global_base = 0 AND final_outbound_tag = ? AND name = ?
		LIMIT 1
	`, targetTag, name).Scan(&existingID)
	if err == nil && existingID != "" {
		return s.BindSourceToRouteGroup(ctx, src, existingID)
	}
	inherit := false
	g, err := s.CreateRouteGroup(ctx, RouteGroupInput{
		Name:              name,
		Description:       "画布专线直通自动创建",
		InheritGlobalBase: &inherit,
		FinalOutboundTag:  targetTag,
		Bindings:          &[]RouteSourceRef{src},
		Rules:             &[]RouteGroupRuleInput{},
	})
	if err != nil {
		return err
	}
	_ = g
	return nil
}

func describeInboundFWOp(op TopologyOperation) string {
	var parts []string
	if op.FirewallPublic != nil {
		if *op.FirewallPublic {
			parts = append(parts, "所有互联网放行=开启")
		} else {
			parts = append(parts, "所有互联网放行=关闭")
		}
	}
	if op.FirewallGeoRules != nil {
		if len(*op.FirewallGeoRules) == 0 {
			parts = append(parts, "GeoData 规则=清空")
		} else {
			var gs []string
			for _, g := range *op.FirewallGeoRules {
				if g.Mode == "exclude" {
					gs = append(gs, "!geoip:"+g.Code)
				} else {
					gs = append(gs, "geoip:"+g.Code)
				}
			}
			parts = append(parts, "GeoData="+strings.Join(gs, ","))
		}
	}
	if op.FirewallAllowExternalInbounds != nil {
		parts = append(parts, fmt.Sprintf("外部入站白名单=%d 项", len(*op.FirewallAllowExternalInbounds)))
	}
	if len(parts) == 0 {
		return "同步入站防火墙规则"
	}
	return strings.Join(parts, " · ")
}

// ============================================================================
// HTTP Handlers for Topology Canvas & Virtual Route Groups
// ============================================================================

func (s *Service) handleGetTopologyGraph(w http.ResponseWriter, r *http.Request) {
	snap, err := s.GetTopologyGraph(r.Context(), r.URL.Query().Get("view_key"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, snap)
}

func (s *Service) handleSaveTopologyLayout(w http.ResponseWriter, r *http.Request) {
	var in TopologyLayout
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
		return
	}
	saved, err := s.SaveTopologyLayout(r.Context(), in)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, saved)
}

func (s *Service) handleApplyTopologyBatch(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := readBodyLimited(r)
		if err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "failed to read body"))
			return
		}
		var req TopologyApplyRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		res, err := s.ApplyTopologyBatch(r.Context(), req)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		if !req.DryRun {
			recordAudit(r, auditSvc, "nodemgt.topology.apply", "topology", "default", map[string]any{
				"operations":     len(req.Operations),
				"applied_count":  res.AppliedCount,
				"affected_nodes": res.AffectedNodes,
			})
		}
		apierr.WriteJSON(w, http.StatusOK, res)
	}
}

func (s *Service) handleListRouteGroups(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListRouteGroups(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleGetRouteGroup(w http.ResponseWriter, r *http.Request) {
	item, err := s.GetRouteGroup(r.Context(), r.PathValue("id"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, item)
}

func (s *Service) handleCreateRouteGroup(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in RouteGroupInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		g, err := s.CreateRouteGroup(r.Context(), in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.route_group.create", "route_group", g.ID, map[string]any{"name": g.Name})
		apierr.WriteJSON(w, http.StatusCreated, g)
	}
}

func (s *Service) handleUpdateRouteGroup(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var in RouteGroupInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		g, err := s.UpdateRouteGroup(r.Context(), id, in)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.route_group.update", "route_group", g.ID, map[string]any{"name": g.Name})
		apierr.WriteJSON(w, http.StatusOK, g)
	}
}

func (s *Service) handleDeleteRouteGroup(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := s.DeleteRouteGroup(r.Context(), id); err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.route_group.delete", "route_group", id, nil)
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

func (s *Service) handleBindRouteGroupSource(auditSvc *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Source  RouteSourceRef `json:"source"`
			GroupID string         `json:"group_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid json payload"))
			return
		}
		if err := s.BindSourceToRouteGroup(r.Context(), body.Source, body.GroupID); err != nil {
			apierr.WriteError(w, err)
			return
		}
		recordAudit(r, auditSvc, "nodemgt.route_group.bind", "route_group", body.GroupID, map[string]any{
			"inbound_id":         body.Source.InboundID,
			"virtual_inbound_id": body.Source.VirtualInboundID,
		})
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}
