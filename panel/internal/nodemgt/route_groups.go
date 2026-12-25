package nodemgt

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/georule"
)

// RouteGroup represents a virtual router ("分流开关板") that can be bound 1:1 to physical or virtual inbounds.
// Each physical/virtual inbound can bind at most ONE RouteGroup, eliminating parallel route priority conflicts.
type RouteGroup struct {
	ID                string           `json:"id"`
	Name              string           `json:"name"`
	Description       string           `json:"description,omitempty"`
	InheritGlobalBase bool             `json:"inherit_global_base"`
	FinalOutboundTag  string           `json:"final_outbound_tag"`
	IsGlobalBase      bool             `json:"is_global_base"`
	Bindings          []RouteSourceRef `json:"bindings"`
	Rules             []Route          `json:"rules"`
	CreatedAt         string           `json:"created_at"`
	UpdatedAt         string           `json:"updated_at"`
}

// RouteGroupRuleInput defines one ordered rule inside a RouteGroup.
type RouteGroupRuleInput struct {
	ID                string   `json:"id,omitempty"`
	Name              string   `json:"name"`
	Priority          int      `json:"priority,omitempty"`
	Enabled           *bool    `json:"enabled,omitempty"`
	Domains           []string `json:"domains,omitempty"`
	IPs               []string `json:"ips,omitempty"`
	Ports             string   `json:"ports,omitempty"`
	Network           string   `json:"network,omitempty"`
	Protocols         []string `json:"protocols,omitempty"`
	SourceCIDRs       []string `json:"sources,omitempty"`
	TargetOutboundTag string   `json:"target_outbound_tag"`
	FailoverPolicy    string   `json:"failover_policy,omitempty"`
	BackupOutboundTag string   `json:"backup_outbound_tag,omitempty"`
}

// RouteGroupInput creates or updates a RouteGroup along with optional bindings and rules.
type RouteGroupInput struct {
	Name              string                 `json:"name"`
	Description       string                 `json:"description,omitempty"`
	InheritGlobalBase *bool                  `json:"inherit_global_base,omitempty"`
	FinalOutboundTag  string                 `json:"final_outbound_tag,omitempty"`
	IsGlobalBase      *bool                  `json:"is_global_base,omitempty"`
	Bindings          *[]RouteSourceRef      `json:"bindings,omitempty"`
	Rules             *[]RouteGroupRuleInput `json:"rules,omitempty"`
}

// ListRouteGroups returns all virtual route groups with their 1:1 bound sources and ordered rules.
func (s *Service) ListRouteGroups(ctx context.Context) ([]RouteGroup, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, description, inherit_global_base, final_outbound_tag, is_global_base, created_at, updated_at
		FROM route_groups
		ORDER BY is_global_base DESC, created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]RouteGroup, 0)
	for rows.Next() {
		var g RouteGroup
		var inh, isGlob int
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &inh, &g.FinalOutboundTag, &isGlob, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, err
		}
		g.InheritGlobalBase = inh == 1
		g.IsGlobalBase = isGlob == 1
		g.Bindings = []RouteSourceRef{}
		g.Rules = []Route{}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Bindings = s.loadRouteGroupBindings(ctx, out[i].ID)
		out[i].Rules = s.loadRouteGroupRules(ctx, out[i].ID)
	}
	return out, nil
}

// GetRouteGroup fetches one RouteGroup with bindings and rules.
func (s *Service) GetRouteGroup(ctx context.Context, id string) (*RouteGroup, error) {
	var g RouteGroup
	var inh, isGlob int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, description, inherit_global_base, final_outbound_tag, is_global_base, created_at, updated_at
		FROM route_groups WHERE id = ?
	`, strings.TrimSpace(id)).Scan(&g.ID, &g.Name, &g.Description, &inh, &g.FinalOutboundTag, &isGlob, &g.CreatedAt, &g.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, apierr.NotFound(apierr.CodeNotFound, "route group not found")
		}
		return nil, err
	}
	g.InheritGlobalBase = inh == 1
	g.IsGlobalBase = isGlob == 1
	g.Bindings = s.loadRouteGroupBindings(ctx, g.ID)
	g.Rules = s.loadRouteGroupRules(ctx, g.ID)
	return &g, nil
}

func (s *Service) loadRouteGroupBindings(ctx context.Context, groupID string) []RouteSourceRef {
	rows, err := s.db.QueryContext(ctx, `
		SELECT b.inbound_id, COALESCE(i.name, ''), COALESCE(i.core, ''),
		       b.virtual_inbound_id, COALESCE(v.name, '')
		FROM route_group_bindings b
		LEFT JOIN inbounds i ON i.id = b.inbound_id
		LEFT JOIN virtual_inbounds v ON v.id = b.virtual_inbound_id
		WHERE b.group_id = ?
		ORDER BY b.id ASC
	`, groupID)
	if err != nil {
		return []RouteSourceRef{}
	}
	defer rows.Close()
	out := make([]RouteSourceRef, 0)
	for rows.Next() {
		var ref RouteSourceRef
		var vid sql.NullInt64
		if rows.Scan(&ref.InboundID, &ref.InboundName, &ref.Core, &vid, &ref.VirtualInboundName) == nil {
			if vid.Valid {
				v := vid.Int64
				ref.VirtualInboundID = &v
			}
			out = append(out, ref)
		}
	}
	return out
}

func (s *Service) loadRouteGroupRules(ctx context.Context, groupID string) []Route {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, priority, enabled, domains_json, ips_json, ports,
		       network, protocols_json, sources_json, target_outbound_tag,
		       failover_policy, backup_outbound_tag, system_managed, system_kind,
		       user_ids_json, COALESCE(group_id, ''), created_at, updated_at
		FROM routes
		WHERE group_id = ?
		ORDER BY priority ASC, created_at ASC
	`, groupID)
	if err != nil {
		return []Route{}
	}
	defer rows.Close()
	out := make([]Route, 0)
	for rows.Next() {
		if rt, err := scanRouteRow(rows); err == nil {
			out = append(out, rt)
		}
	}
	return out
}

func (s *Service) validateRouteGroupRuleInput(in *RouteGroupRuleInput) error {
	in.Name = strings.TrimSpace(in.Name)
	in.TargetOutboundTag = strings.TrimSpace(in.TargetOutboundTag)
	if in.TargetOutboundTag == "" {
		in.TargetOutboundTag = "direct"
	}
	in.FailoverPolicy = strings.ToLower(strings.TrimSpace(in.FailoverPolicy))
	if in.FailoverPolicy == "" {
		in.FailoverPolicy = "none"
	}
	if in.FailoverPolicy != "none" && in.FailoverPolicy != "failover" {
		return apierr.BadRequest(apierr.CodeValidationFailed, "failover_policy must be none or failover")
	}
	in.BackupOutboundTag = strings.TrimSpace(in.BackupOutboundTag)
	if in.FailoverPolicy == "failover" && in.BackupOutboundTag == "" {
		return apierr.BadRequest(apierr.CodeValidationFailed, "backup_outbound_tag is required when failover_policy=failover")
	}

	normDomains := make([]string, 0, len(in.Domains))
	for _, d := range in.Domains {
		r, err := georule.ParseDomainRule(d)
		if err != nil {
			return apierr.BadRequest(apierr.CodeValidationFailed, err.Error()).WithField("domains")
		}
		normDomains = append(normDomains, r.Raw)
	}
	in.Domains = normDomains

	normIPs := make([]string, 0, len(in.IPs))
	for _, ip := range in.IPs {
		r, err := georule.ParseIPRule(ip)
		if err != nil {
			return apierr.BadRequest(apierr.CodeValidationFailed, err.Error()).WithField("ips")
		}
		normIPs = append(normIPs, r.Raw)
	}
	in.IPs = normIPs

	if _, err := georule.ParsePorts(in.Ports); err != nil {
		return apierr.BadRequest(apierr.CodeValidationFailed, err.Error()).WithField("ports")
	}
	normNet, err := georule.ParseNetwork(in.Network)
	if err != nil {
		return apierr.BadRequest(apierr.CodeValidationFailed, err.Error()).WithField("network")
	}
	in.Network = normNet

	if len(in.Protocols) > 0 {
		normProtos, err := georule.ParseProtocols(strings.Join(in.Protocols, ","))
		if err != nil {
			return apierr.BadRequest(apierr.CodeValidationFailed, err.Error()).WithField("protocols")
		}
		in.Protocols = normProtos
	}
	normSources := make([]string, 0, len(in.SourceCIDRs))
	for _, sc := range in.SourceCIDRs {
		r, err := georule.ParseIPRule(sc)
		if err != nil || (r.Kind != georule.IPKindCIDR && r.Kind != georule.IPKindIP) {
			return apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid source IP/CIDR %q", sc))
		}
		normSources = append(normSources, r.Raw)
	}
	in.SourceCIDRs = normSources
	return nil
}

func (s *Service) validateRouteGroupBindings(ctx context.Context, bindings []RouteSourceRef) ([]string, error) {
	nodeSet := make(map[string]struct{})
	for _, src := range bindings {
		var srcType, nodeUUID string
		err := s.db.QueryRowContext(ctx, `SELECT source_type, COALESCE(node_uuid, '') FROM inbounds WHERE id = ?`, src.InboundID).
			Scan(&srcType, &nodeUUID)
		if err != nil {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("route group binding inbound %q not found", src.InboundID))
		}
		if srcType == InboundSourceExternal {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "external inbounds cannot be bound to a route group")
		}
		if src.VirtualInboundID != nil {
			var cnt int
			_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM virtual_inbounds WHERE id = ? AND inbound_id = ?`,
				*src.VirtualInboundID, src.InboundID).Scan(&cnt)
			if cnt == 0 {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "referenced virtual_inbound_id does not belong to inbound")
			}
		}
		if nodeUUID != "" {
			nodeSet[nodeUUID] = struct{}{}
		}
	}
	nodes := make([]string, 0, len(nodeSet))
	for nid := range nodeSet {
		nodes = append(nodes, nid)
	}
	return nodes, nil
}

// CreateRouteGroup creates a virtual route group and optionally binds sources (1:1 replacing prior bindings) and rules.
func (s *Service) CreateRouteGroup(ctx context.Context, in RouteGroupInput) (*RouteGroup, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "route group name is required").WithField("name")
	}
	finalTag := strings.TrimSpace(in.FinalOutboundTag)
	if finalTag == "" {
		finalTag = "direct"
	}
	inherit := true
	if in.InheritGlobalBase != nil {
		inherit = *in.InheritGlobalBase
	}
	isGlobal := false
	if in.IsGlobalBase != nil {
		isGlobal = *in.IsGlobalBase
	}
	if isGlobal {
		inherit = false
	}

	var affectedNodes []string
	if in.Bindings != nil && !isGlobal {
		nodes, err := s.validateRouteGroupBindings(ctx, *in.Bindings)
		if err != nil {
			return nil, err
		}
		affectedNodes = append(affectedNodes, nodes...)
	}
	var rules []RouteGroupRuleInput
	if in.Rules != nil {
		rules = append([]RouteGroupRuleInput(nil), (*in.Rules)...)
		for i := range rules {
			if err := s.validateRouteGroupRuleInput(&rules[i]); err != nil {
				return nil, err
			}
		}
	}

	id, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	nowStr := db.FormatUTC(s.now())

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO route_groups(id, name, description, inherit_global_base, final_outbound_tag, is_global_base, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)
	`, id, in.Name, strings.TrimSpace(in.Description), boolToInt(inherit), finalTag, boolToInt(isGlobal), nowStr, nowStr); err != nil {
		return nil, err
	}

	if in.Bindings != nil && !isGlobal {
		if err := replaceGroupBindingsTx(ctx, tx, id, *in.Bindings, nowStr); err != nil {
			return nil, err
		}
	}
	if in.Rules != nil {
		if err := replaceGroupRulesTx(ctx, tx, id, rules, nowStr); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	if isGlobal {
		s.pushSnapshotsToAllNodes(ctx)
	} else {
		for _, nid := range dedupStrings(affectedNodes) {
			_ = s.PushNodeSnapshot(ctx, nid)
		}
	}
	return s.GetRouteGroup(ctx, id)
}

// UpdateRouteGroup updates a virtual route group, enforcing 1:1 binding semantics and pushing snapshots.
func (s *Service) UpdateRouteGroup(ctx context.Context, id string, in RouteGroupInput) (*RouteGroup, error) {
	existing, err := s.GetRouteGroup(ctx, id)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = existing.Name
	}
	desc := existing.Description
	if in.Description != "" {
		desc = strings.TrimSpace(in.Description)
	}
	finalTag := strings.TrimSpace(in.FinalOutboundTag)
	if finalTag == "" {
		finalTag = existing.FinalOutboundTag
	}
	inherit := existing.InheritGlobalBase
	if in.InheritGlobalBase != nil {
		inherit = *in.InheritGlobalBase
	}
	isGlobal := existing.IsGlobalBase
	if in.IsGlobalBase != nil {
		isGlobal = *in.IsGlobalBase
	}
	if isGlobal {
		inherit = false
	}

	affectedNodes := s.nodeUUIDsForBindings(ctx, existing.Bindings)
	if in.Bindings != nil && !isGlobal {
		nodes, err := s.validateRouteGroupBindings(ctx, *in.Bindings)
		if err != nil {
			return nil, err
		}
		affectedNodes = append(affectedNodes, nodes...)
	}

	var rules []RouteGroupRuleInput
	if in.Rules != nil {
		rules = append([]RouteGroupRuleInput(nil), (*in.Rules)...)
		for i := range rules {
			if err := s.validateRouteGroupRuleInput(&rules[i]); err != nil {
				return nil, err
			}
		}
	}

	nowStr := db.FormatUTC(s.now())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		UPDATE route_groups
		SET name = ?, description = ?, inherit_global_base = ?, final_outbound_tag = ?, is_global_base = ?, updated_at = ?
		WHERE id = ?
	`, name, desc, boolToInt(inherit), finalTag, boolToInt(isGlobal), nowStr, id); err != nil {
		return nil, err
	}
	if in.Bindings != nil {
		if isGlobal {
			_, _ = tx.ExecContext(ctx, `DELETE FROM route_group_bindings WHERE group_id = ?`, id)
		} else if err := replaceGroupBindingsTx(ctx, tx, id, *in.Bindings, nowStr); err != nil {
			return nil, err
		}
	}
	if in.Rules != nil {
		if err := replaceGroupRulesTx(ctx, tx, id, rules, nowStr); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	if isGlobal || existing.IsGlobalBase {
		s.pushSnapshotsToAllNodes(ctx)
	} else {
		for _, nid := range dedupStrings(affectedNodes) {
			_ = s.PushNodeSnapshot(ctx, nid)
		}
	}
	return s.GetRouteGroup(ctx, id)
}

// DeleteRouteGroup deletes a RouteGroup, cascades its rules and bindings, and pushes affected nodes.
func (s *Service) DeleteRouteGroup(ctx context.Context, id string) error {
	existing, err := s.GetRouteGroup(ctx, id)
	if err != nil {
		return err
	}
	affectedNodes := s.nodeUUIDsForBindings(ctx, existing.Bindings)
	if _, err := s.db.ExecContext(ctx, `DELETE FROM route_groups WHERE id = ?`, id); err != nil {
		return err
	}
	if existing.IsGlobalBase {
		s.pushSnapshotsToAllNodes(ctx)
	} else {
		for _, nid := range dedupStrings(affectedNodes) {
			_ = s.PushNodeSnapshot(ctx, nid)
		}
	}
	return nil
}

// BindSourceToRouteGroup atomically assigns a physical or virtual inbound to at most one RouteGroup (1:1).
// Passing empty groupID unbinds the source.
func (s *Service) BindSourceToRouteGroup(ctx context.Context, src RouteSourceRef, groupID string) error {
	nodes, err := s.validateRouteGroupBindings(ctx, []RouteSourceRef{src})
	if err != nil {
		return err
	}
	groupID = strings.TrimSpace(groupID)
	if groupID != "" {
		g, err := s.GetRouteGroup(ctx, groupID)
		if err != nil {
			return err
		}
		if g.IsGlobalBase {
			return apierr.BadRequest(apierr.CodeValidationFailed, "global base route group is inherited automatically and cannot be directly bound")
		}
	}

	nowStr := db.FormatUTC(s.now())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := clearSourceBindingTx(ctx, tx, src); err != nil {
		return err
	}
	if groupID != "" {
		var vidSQL sql.NullInt64
		if src.VirtualInboundID != nil {
			vidSQL = sql.NullInt64{Int64: *src.VirtualInboundID, Valid: true}
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO route_group_bindings(group_id, inbound_id, virtual_inbound_id, created_at)
			VALUES(?, ?, ?, ?)
		`, groupID, src.InboundID, vidSQL, nowStr); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, nid := range dedupStrings(nodes) {
		_ = s.PushNodeSnapshot(ctx, nid)
	}
	return nil
}

func clearSourceBindingTx(ctx context.Context, tx *sql.Tx, src RouteSourceRef) error {
	if src.VirtualInboundID == nil {
		_, err := tx.ExecContext(ctx, `
			DELETE FROM route_group_bindings WHERE inbound_id = ? AND virtual_inbound_id IS NULL
		`, src.InboundID)
		return err
	}
	_, err := tx.ExecContext(ctx, `
		DELETE FROM route_group_bindings WHERE inbound_id = ? AND virtual_inbound_id = ?
	`, src.InboundID, *src.VirtualInboundID)
	return err
}

func replaceGroupBindingsTx(ctx context.Context, tx *sql.Tx, groupID string, bindings []RouteSourceRef, nowStr string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM route_group_bindings WHERE group_id = ?`, groupID); err != nil {
		return err
	}
	for _, src := range bindings {
		// Enforce 1:1 binding by clearing any prior binding on this source across all groups.
		if err := clearSourceBindingTx(ctx, tx, src); err != nil {
			return err
		}
		var vidSQL sql.NullInt64
		if src.VirtualInboundID != nil {
			vidSQL = sql.NullInt64{Int64: *src.VirtualInboundID, Valid: true}
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO route_group_bindings(group_id, inbound_id, virtual_inbound_id, created_at)
			VALUES(?, ?, ?, ?)
		`, groupID, src.InboundID, vidSQL, nowStr); err != nil {
			return err
		}
	}
	return nil
}

func replaceGroupRulesTx(ctx context.Context, tx *sql.Tx, groupID string, rules []RouteGroupRuleInput, nowStr string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM routes WHERE group_id = ?`, groupID); err != nil {
		return err
	}
	for idx, r := range rules {
		rid := strings.TrimSpace(r.ID)
		if rid == "" {
			var err error
			rid, err = crypto.NewUUIDv4()
			if err != nil {
				return err
			}
		}
		prio := r.Priority
		if prio <= 0 {
			prio = (idx + 1) * 10
		}
		enabled := true
		if r.Enabled != nil {
			enabled = *r.Enabled
		}
		domJSON, _ := json.Marshal(nonNilSlice(r.Domains))
		ipJSON, _ := json.Marshal(nonNilSlice(r.IPs))
		protoJSON, _ := json.Marshal(nonNilSlice(r.Protocols))
		srcJSON, _ := json.Marshal(nonNilSlice(r.SourceCIDRs))

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO routes(
				id, name, priority, enabled, domains_json, ips_json, ports, network,
				protocols_json, sources_json, target_outbound_tag, failover_policy, backup_outbound_tag,
				group_id, created_at, updated_at
			) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, rid, r.Name, prio, boolToInt(enabled), string(domJSON), string(ipJSON), r.Ports, r.Network,
			string(protoJSON), string(srcJSON), r.TargetOutboundTag, r.FailoverPolicy, r.BackupOutboundTag,
			groupID, nowStr, nowStr); err != nil {
			return err
		}
	}
	return nil
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (s *Service) nodeUUIDsForBindings(ctx context.Context, bindings []RouteSourceRef) []string {
	out := make([]string, 0, len(bindings))
	for _, b := range bindings {
		var nid string
		if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(node_uuid, '') FROM inbounds WHERE id = ?`, b.InboundID).Scan(&nid); err == nil && nid != "" {
			out = append(out, nid)
		}
	}
	return dedupStrings(out)
}

// findBoundRouteGroup returns the unique RouteGroup bound to (inboundID, virtualInboundID), if any.
func (s *Service) findBoundRouteGroup(ctx context.Context, inboundID string, virtualInboundID *int64) (*RouteGroup, error) {
	var groupID string
	var err error
	if virtualInboundID == nil {
		err = s.db.QueryRowContext(ctx, `
			SELECT group_id FROM route_group_bindings WHERE inbound_id = ? AND virtual_inbound_id IS NULL LIMIT 1
		`, inboundID).Scan(&groupID)
	} else {
		err = s.db.QueryRowContext(ctx, `
			SELECT group_id FROM route_group_bindings WHERE inbound_id = ? AND virtual_inbound_id = ? LIMIT 1
		`, inboundID, *virtualInboundID).Scan(&groupID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.GetRouteGroup(ctx, groupID)
}

func (s *Service) loadGlobalBaseRules(ctx context.Context) []Route {
	rows, err := s.db.QueryContext(ctx, `
		SELECT r.id, r.name, r.priority, r.enabled, r.domains_json, r.ips_json, r.ports,
		       r.network, r.protocols_json, r.sources_json, r.target_outbound_tag,
		       r.failover_policy, r.backup_outbound_tag, r.system_managed, r.system_kind,
		       r.user_ids_json, COALESCE(r.group_id, ''), r.created_at, r.updated_at
		FROM routes r
		JOIN route_groups g ON g.id = r.group_id
		WHERE g.is_global_base = 1 AND r.enabled = 1
		ORDER BY r.priority ASC, r.created_at ASC
	`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Route
	for rows.Next() {
		if rt, err := scanRouteRow(rows); err == nil {
			out = append(out, rt)
		}
	}
	return out
}
