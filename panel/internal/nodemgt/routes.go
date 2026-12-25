package nodemgt

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/georule"
)

// RouteSourceRef identifies a physical inbound (VirtualInboundID==nil) or virtual inbound source.
type RouteSourceRef struct {
	InboundID          string `json:"inbound_id"`
	InboundName        string `json:"inbound_name,omitempty"`
	VirtualInboundID   *int64 `json:"virtual_inbound_id,omitempty"`
	VirtualInboundName string `json:"virtual_inbound_name,omitempty"`
	Core               string `json:"core,omitempty"`
}

// Route represents a prioritized proxy routing rule (AND across non-empty conditions).
type Route struct {
	ID                string           `json:"id"`
	Name              string           `json:"name"`
	Priority          int              `json:"priority"`
	Enabled           bool             `json:"enabled"`
	SystemManaged     bool             `json:"system_managed,omitempty"`
	SystemKind        string           `json:"system_kind,omitempty"`
	GroupID           string           `json:"group_id,omitempty"`
	UserIDs           []string         `json:"user_ids,omitempty"`
	UserNames         []string         `json:"user_names,omitempty"`
	NodeUUIDs         []string         `json:"node_uuids"`
	Sources           []RouteSourceRef `json:"route_sources"`
	Domains           []string         `json:"domains"`
	IPs               []string         `json:"ips"`
	Ports             string           `json:"ports,omitempty"`
	Network           string           `json:"network,omitempty"`
	Protocols         []string         `json:"protocols"`
	SourceCIDRs       []string         `json:"sources"`
	TargetOutboundTag string           `json:"target_outbound_tag"`
	FailoverPolicy    string           `json:"failover_policy"` // none | failover
	BackupOutboundTag string           `json:"backup_outbound_tag,omitempty"`
	CreatedAt         string           `json:"created_at"`
	UpdatedAt         string           `json:"updated_at"`
}

// RouteInput creates or updates a routing rule.
type RouteInput struct {
	Name              string           `json:"name"`
	Priority          *int             `json:"priority,omitempty"`
	Enabled           *bool            `json:"enabled,omitempty"`
	NodeUUIDs         []string         `json:"node_uuids"`
	Sources           []RouteSourceRef `json:"route_sources,omitempty"`
	Domains           []string         `json:"domains,omitempty"`
	IPs               []string         `json:"ips,omitempty"`
	Ports             string           `json:"ports,omitempty"`
	Network           string           `json:"network,omitempty"`
	Protocols         []string         `json:"protocols,omitempty"`
	SourceCIDRs       []string         `json:"sources,omitempty"`
	TargetOutboundTag string           `json:"target_outbound_tag"`
	FailoverPolicy    string           `json:"failover_policy,omitempty"`
	BackupOutboundTag string           `json:"backup_outbound_tag,omitempty"`
	BackupDirect      bool             `json:"backup_direct,omitempty"`
	DryRun            bool             `json:"dry_run,omitempty"`
}

// RouteTestRequest drives POST /api/v1/routes/test (Spec Section 2.6.C).
type RouteTestRequest struct {
	NodeUUID         string `json:"node_uuid"`
	InboundID        string `json:"inbound_id"`
	VirtualInboundID *int64 `json:"virtual_inbound_id,omitempty"`
	UserID           string `json:"user_id,omitempty"`
	Target           string `json:"target"` // domain, URL, or IP
	Port             int    `json:"port,omitempty"`
	Network          string `json:"network,omitempty"`  // tcp | udp
	Protocol         string `json:"protocol,omitempty"` // http | tls | quic | bittorrent
	SourceIP         string `json:"source_ip,omitempty"`
	ResolvedIPs      []string `json:"resolved_ips,omitempty"` // optional deterministic DNS override for tests
}

// RouteTraceEntry records per-rule evaluation during route hit testing.
type RouteTraceEntry struct {
	RouteID   string `json:"route_id"`
	RouteName string `json:"route_name"`
	Priority  int    `json:"priority"`
	Matched   bool   `json:"matched"`
	Reason    string `json:"reason"`
	Outbound  string `json:"outbound"`
}

// GrantCheckResult reports whether the optional user_id in RouteTestRequest is authorized.
type GrantCheckResult struct {
	Checked bool   `json:"checked"`
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
}

// RouteTraceHop represents one visual hop along the topology canvas during multi-hop path simulation.
type RouteTraceHop struct {
	HopIndex         int    `json:"hop_index"`
	Kind             string `json:"kind"` // firewall | inbound | router | rule | outbound | server | external | direct | block
	NodeUUID         string `json:"node_uuid,omitempty"`
	NodeName         string `json:"node_name,omitempty"`
	InboundID        string `json:"inbound_id,omitempty"`
	VirtualInboundID *int64 `json:"virtual_inbound_id,omitempty"`
	GroupID          string `json:"group_id,omitempty"`
	RouteID          string `json:"route_id,omitempty"`
	OutboundID       string `json:"outbound_id,omitempty"`
	OutboundTag      string `json:"outbound_tag,omitempty"`
	Label            string `json:"label"`
	Status           string `json:"status"` // ok | hit | warn | blocked
}

// RouteTestResult is returned by POST /api/v1/routes/test.
type RouteTestResult struct {
	FinalOutbound    string            `json:"final_outbound"`
	MatchedRouteID   string            `json:"matched_route_id,omitempty"`
	MatchedRouteName string            `json:"matched_route_name,omitempty"`
	MatchedGroupID   string            `json:"matched_group_id,omitempty"`
	TargetDomain     string            `json:"target_domain,omitempty"`
	ResolvedIPs      []string          `json:"resolved_ips,omitempty"`
	GrantCheck       GrantCheckResult  `json:"grant_check"`
	Warnings         []string          `json:"warnings,omitempty"`
	Trace            []RouteTraceEntry `json:"trace"`
	TraceHops        []RouteTraceHop   `json:"trace_hops,omitempty"`
}

func isBuiltinOutboundTag(tag string) bool {
	t := strings.ToLower(strings.TrimSpace(tag))
	return t == "direct" || t == "block"
}

func (s *Service) validateRouteInput(ctx context.Context, in *RouteInput) error {
	in.TargetOutboundTag = strings.TrimSpace(in.TargetOutboundTag)
	if in.TargetOutboundTag == "" {
		return apierr.BadRequest(apierr.CodeValidationFailed, "target_outbound_tag is required").WithField("target_outbound_tag")
	}

	in.FailoverPolicy = strings.ToLower(strings.TrimSpace(in.FailoverPolicy))
	if in.FailoverPolicy == "" {
		in.FailoverPolicy = "none"
	}
	if in.FailoverPolicy != "none" && in.FailoverPolicy != "failover" {
		return apierr.BadRequest(apierr.CodeValidationFailed, "failover_policy must be 'none' or 'failover'").
			WithField("failover_policy").WithAllowedValues("none", "failover")
	}
	if in.BackupDirect {
		in.FailoverPolicy = "failover"
		in.BackupOutboundTag = "direct"
	}
	in.BackupOutboundTag = strings.TrimSpace(in.BackupOutboundTag)
	if in.FailoverPolicy == "failover" && in.BackupOutboundTag == "" {
		return apierr.BadRequest(apierr.CodeValidationFailed, "backup_outbound_tag (or backup_direct=true) is required when failover_policy=failover").
			WithField("backup_outbound_tag")
	}

	// Validate matchers using shared/georule parsers.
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
			return apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid source IP/CIDR %q", sc)).WithField("sources")
		}
		normSources = append(normSources, r.Raw)
	}
	in.SourceCIDRs = normSources

	in.NodeUUIDs = dedupStrings(in.NodeUUIDs)
	if len(in.NodeUUIDs) == 0 {
		derived, derr := s.deriveRouteNodeUUIDs(ctx, in)
		if derr != nil {
			return derr
		}
		in.NodeUUIDs = dedupStrings(derived)
	}
	if len(in.NodeUUIDs) == 0 {
		return apierr.BadRequest(apierr.CodeValidationFailed, "at least one server is required for this route").
			WithField("target_outbound_tag").
			WithSuggestion("bind the selected outbound to a server or add a server first")
	}

	// Verify multi-node outbound coverage AND collect outbound protocols per node for cross-core dialing guard.
	targetProtoByNode := make(map[string]string, len(in.NodeUUIDs))
	backupProtoByNode := make(map[string]string, len(in.NodeUUIDs))

	for _, nid := range in.NodeUUIDs {
		srv, err := s.loadServer(ctx, nid)
		if err != nil {
			return err
		}
		if !isBuiltinOutboundTag(in.TargetOutboundTag) {
			proto, ok := s.findNodeOutboundProtocol(ctx, nid, in.TargetOutboundTag)
			if !ok {
				return apierr.BadRequest(apierr.CodeValidationFailed,
					fmt.Sprintf("target outbound %q is not bound to node %q", in.TargetOutboundTag, srv.Name)).
					WithField("target_outbound_tag").
					WithSuggestion("bind outbound " + in.TargetOutboundTag + " to node " + srv.Name + " first")
			}
			targetProtoByNode[nid] = proto
		}
		if in.FailoverPolicy == "failover" && !isBuiltinOutboundTag(in.BackupOutboundTag) {
			proto, ok := s.findNodeOutboundProtocol(ctx, nid, in.BackupOutboundTag)
			if !ok {
				return apierr.BadRequest(apierr.CodeValidationFailed,
					fmt.Sprintf("backup outbound %q is not bound to node %q", in.BackupOutboundTag, srv.Name)).
					WithField("backup_outbound_tag")
			}
			backupProtoByNode[nid] = proto
		}
	}

	// Verify route source inbound / virtual_inbound references exist.
	// Note: Cross-core routing (e.g. Xray inbound -> Hysteria2/AnyTLS/TUIC outbound or sing-box inbound -> XHTTP outbound)
	// is now fully supported via Xray native Hysteria2 outbound and on-demand loopback cross-core bridging on Agent.
	for _, src := range in.Sources {
		var inbCore, inbName, inbSourceType string
		var inbNode sql.NullString
		err := s.db.QueryRowContext(ctx, `SELECT core, name, source_type, node_uuid FROM inbounds WHERE id = ?`, src.InboundID).
			Scan(&inbCore, &inbName, &inbSourceType, &inbNode)
		if err != nil {
			return apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("route source inbound %q not found", src.InboundID)).
				WithField("route_sources")
		}
		if inbSourceType == InboundSourceExternal || !inbNode.Valid || inbNode.String == "" {
			return apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("external inbound %q cannot be used as a routing rule source", inbName)).
				WithField("route_sources")
		}
		if src.VirtualInboundID != nil {
			var cnt int
			_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM virtual_inbounds WHERE id = ? AND inbound_id = ?`,
				*src.VirtualInboundID, src.InboundID).Scan(&cnt)
			if cnt == 0 {
				return apierr.BadRequest(apierr.CodeValidationFailed, "referenced virtual_inbound_id does not belong to inbound").
					WithField("route_sources")
			}
		}
		_ = inbCore
		_ = inbName
		_ = inbNode
	}
	_ = targetProtoByNode
	_ = backupProtoByNode

	return nil
}

func (s *Service) findNodeOutboundProtocol(ctx context.Context, nodeUUID, tag string) (string, bool) {
	var proto string
	err := s.db.QueryRowContext(ctx, `
		SELECT o.protocol FROM outbounds o
		JOIN outbound_nodes onode ON onode.outbound_id = o.id
		WHERE onode.node_uuid = ? AND lower(o.tag) = lower(?) AND o.enabled = 1
		LIMIT 1
	`, nodeUUID, tag).Scan(&proto)
	if err != nil {
		return "", false
	}
	return proto, true
}

// deriveRouteNodeUUIDs infers target nodes when node_uuids is omitted:
// 1) If specific route_sources are chosen, target their owning nodes.
// 2) Otherwise if target_outbound_tag is a custom outbound, target all nodes bound to that outbound.
// 3) Otherwise (direct/block with no source restriction), target all registered servers.
func (s *Service) deriveRouteNodeUUIDs(ctx context.Context, in *RouteInput) ([]string, error) {
	if len(in.Sources) > 0 {
		nodes := make([]string, 0, len(in.Sources))
		for _, src := range in.Sources {
			var nid sql.NullString
			var srcType string
			if err := s.db.QueryRowContext(ctx, `SELECT source_type, node_uuid FROM inbounds WHERE id = ?`, src.InboundID).Scan(&srcType, &nid); err != nil {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("route source inbound %q not found", src.InboundID)).
					WithField("route_sources")
			}
			if srcType == InboundSourceExternal {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "external inbounds cannot be used as routing rule sources").
					WithField("route_sources")
			}
			if nid.Valid && nid.String != "" {
				nodes = append(nodes, nid.String)
			}
		}
		if len(nodes) > 0 {
			return nodes, nil
		}
	}

	if !isBuiltinOutboundTag(in.TargetOutboundTag) {
		rows, err := s.db.QueryContext(ctx, `
			SELECT DISTINCT onode.node_uuid
			FROM outbounds o
			JOIN outbound_nodes onode ON onode.outbound_id = o.id
			WHERE lower(o.tag) = lower(?) AND o.enabled = 1
			ORDER BY onode.node_uuid ASC
		`, in.TargetOutboundTag)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var nodes []string
		for rows.Next() {
			var nid string
			if rows.Scan(&nid) == nil && nid != "" {
				nodes = append(nodes, nid)
			}
		}
		if len(nodes) == 0 {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed,
				fmt.Sprintf("target outbound %q is not bound to any enabled server", in.TargetOutboundTag)).
				WithField("target_outbound_tag").
				WithSuggestion("bind outbound " + in.TargetOutboundTag + " to at least one server first")
		}
		return nodes, nil
	}

	rows, err := s.db.QueryContext(ctx, `SELECT uuid FROM servers ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var nodes []string
	for rows.Next() {
		var nid string
		if rows.Scan(&nid) == nil && nid != "" {
			nodes = append(nodes, nid)
		}
	}
	return nodes, nil
}

func (s *Service) ListRoutes(ctx context.Context, nodeUUID string) ([]Route, error) {
	var rows *sql.Rows
	var err error
	if strings.TrimSpace(nodeUUID) != "" {
		rows, err = s.db.QueryContext(ctx, `
			SELECT r.id, r.name, r.priority, r.enabled, r.domains_json, r.ips_json, r.ports,
			       r.network, r.protocols_json, r.sources_json, r.target_outbound_tag,
			       r.failover_policy, r.backup_outbound_tag, r.system_managed, r.system_kind,
			       r.user_ids_json, COALESCE(r.group_id, ''), r.created_at, r.updated_at
			FROM routes r
			WHERE r.group_id IS NULL AND (
			      r.system_managed = 1
			   OR EXISTS (SELECT 1 FROM route_nodes rn WHERE rn.route_id = r.id AND rn.node_uuid = ?)
			)
			ORDER BY r.priority ASC, r.created_at ASC
		`, strings.TrimSpace(nodeUUID))
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, name, priority, enabled, domains_json, ips_json, ports,
			       network, protocols_json, sources_json, target_outbound_tag,
			       failover_policy, backup_outbound_tag, system_managed, system_kind,
			       user_ids_json, COALESCE(group_id, ''), created_at, updated_at
			FROM routes
			WHERE group_id IS NULL
			ORDER BY priority ASC, created_at ASC
		`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Route, 0)
	for rows.Next() {
		rt, err := scanRouteRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rt)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].NodeUUIDs = s.loadRouteNodes(ctx, out[i].ID)
		out[i].Sources = s.loadRouteSources(ctx, out[i].ID)
		if len(out[i].UserIDs) > 0 {
			out[i].UserNames = s.loadRouteUserNames(ctx, out[i].UserIDs)
		}
	}
	return out, nil
}

func (s *Service) GetRoute(ctx context.Context, id string) (*Route, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, priority, enabled, domains_json, ips_json, ports,
		       network, protocols_json, sources_json, target_outbound_tag,
		       failover_policy, backup_outbound_tag, system_managed, system_kind,
		       user_ids_json, COALESCE(group_id, ''), created_at, updated_at
		FROM routes WHERE id = ?
	`, id)
	rt, err := scanRouteRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, apierr.NotFound(apierr.CodeNotFound, "route not found")
		}
		return nil, err
	}
	rt.NodeUUIDs = s.loadRouteNodes(ctx, rt.ID)
	rt.Sources = s.loadRouteSources(ctx, rt.ID)
	if len(rt.UserIDs) > 0 {
		rt.UserNames = s.loadRouteUserNames(ctx, rt.UserIDs)
	}
	return &rt, nil
}

func scanRouteRow(sc rowScanner) (Route, error) {
	var rt Route
	var enabled, sysManaged int
	var domJSON, ipJSON, protoJSON, srcJSON, userIDsJSON string
	err := sc.Scan(
		&rt.ID, &rt.Name, &rt.Priority, &enabled, &domJSON, &ipJSON, &rt.Ports,
		&rt.Network, &protoJSON, &srcJSON, &rt.TargetOutboundTag,
		&rt.FailoverPolicy, &rt.BackupOutboundTag, &sysManaged, &rt.SystemKind,
		&userIDsJSON, &rt.GroupID, &rt.CreatedAt, &rt.UpdatedAt,
	)
	if err != nil {
		return Route{}, err
	}
	rt.Enabled = enabled == 1
	rt.SystemManaged = sysManaged == 1
	_ = json.Unmarshal([]byte(domJSON), &rt.Domains)
	_ = json.Unmarshal([]byte(ipJSON), &rt.IPs)
	_ = json.Unmarshal([]byte(protoJSON), &rt.Protocols)
	_ = json.Unmarshal([]byte(srcJSON), &rt.SourceCIDRs)
	if userIDsJSON != "" {
		_ = json.Unmarshal([]byte(userIDsJSON), &rt.UserIDs)
	}
	if rt.Domains == nil {
		rt.Domains = []string{}
	}
	if rt.IPs == nil {
		rt.IPs = []string{}
	}
	if rt.Protocols == nil {
		rt.Protocols = []string{}
	}
	if rt.SourceCIDRs == nil {
		rt.SourceCIDRs = []string{}
	}
	rt.NodeUUIDs = []string{}
	rt.Sources = []RouteSourceRef{}
	return rt, nil
}

func (s *Service) loadRouteUserNames(ctx context.Context, userIDs []string) []string {
	out := make([]string, 0, len(userIDs))
	for _, uid := range userIDs {
		var uname string
		if err := s.db.QueryRowContext(ctx, `SELECT username FROM proxy_users WHERE id = ?`, uid).Scan(&uname); err == nil && uname != "" {
			out = append(out, uname)
		}
	}
	return out
}

func (s *Service) loadRouteNodes(ctx context.Context, routeID string) []string {
	rows, err := s.db.QueryContext(ctx, `SELECT node_uuid FROM route_nodes WHERE route_id = ? ORDER BY node_uuid`, routeID)
	if err != nil {
		return []string{}
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var nid string
		if rows.Scan(&nid) == nil {
			out = append(out, nid)
		}
	}
	return out
}

func (s *Service) loadRouteSources(ctx context.Context, routeID string) []RouteSourceRef {
	rows, err := s.db.QueryContext(ctx, `
		SELECT rs.inbound_id, COALESCE(i.name, ''), COALESCE(i.core, ''),
		       rs.virtual_inbound_id, COALESCE(v.name, '')
		FROM route_sources rs
		LEFT JOIN inbounds i ON i.id = rs.inbound_id
		LEFT JOIN virtual_inbounds v ON v.id = rs.virtual_inbound_id
		WHERE rs.route_id = ?
		ORDER BY rs.id ASC
	`, routeID)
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

func (s *Service) CreateRoute(ctx context.Context, in RouteInput) (*Route, *DryRunResult, error) {
	if err := s.validateRouteInput(ctx, &in); err != nil {
		return nil, nil, err
	}
	prio := 100
	if in.Priority != nil {
		prio = *in.Priority
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	if in.DryRun {
		return nil, &DryRunResult{
			DryRun:        true,
			Action:        "route.create",
			Summary:       fmt.Sprintf("Create route %q (priority %d) -> %s on %d nodes", in.Name, prio, in.TargetOutboundTag, len(in.NodeUUIDs)),
			AffectedNodes: in.NodeUUIDs,
		}, nil
	}

	id, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, nil, err
	}
	domJSON, _ := json.Marshal(in.Domains)
	ipJSON, _ := json.Marshal(in.IPs)
	protoJSON, _ := json.Marshal(in.Protocols)
	srcJSON, _ := json.Marshal(in.SourceCIDRs)
	nowStr := db.FormatUTC(s.now())

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO routes(
			id, name, priority, enabled, domains_json, ips_json, ports, network,
			protocols_json, sources_json, target_outbound_tag, failover_policy, backup_outbound_tag,
			created_at, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, id, strings.TrimSpace(in.Name), prio, boolToInt(enabled), string(domJSON), string(ipJSON),
		in.Ports, in.Network, string(protoJSON), string(srcJSON), in.TargetOutboundTag,
		in.FailoverPolicy, in.BackupOutboundTag, nowStr, nowStr); err != nil {
		return nil, nil, err
	}
	for _, nid := range in.NodeUUIDs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO route_nodes(route_id, node_uuid) VALUES(?, ?)`, id, nid); err != nil {
			return nil, nil, err
		}
	}
	for _, rs := range in.Sources {
		var vidSQL sql.NullInt64
		if rs.VirtualInboundID != nil {
			vidSQL = sql.NullInt64{Int64: *rs.VirtualInboundID, Valid: true}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO route_sources(route_id, inbound_id, virtual_inbound_id) VALUES(?, ?, ?)`,
			id, rs.InboundID, vidSQL); err != nil {
			return nil, nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}

	for _, nid := range in.NodeUUIDs {
		_ = s.PushNodeSnapshot(ctx, nid)
	}
	rt, err := s.GetRoute(ctx, id)
	return rt, nil, err
}

func (s *Service) UpdateRoute(ctx context.Context, id string, in RouteInput) (*Route, *DryRunResult, error) {
	existing, err := s.GetRoute(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if existing.SystemManaged {
		return nil, nil, apierr.Forbidden(apierr.CodeValidationFailed, "系统托管路由不可直接编辑，请在「设置与安全 → 面板访问控制」开关处修改")
	}
	if in.Name == "" {
		in.Name = existing.Name
	}
	if in.TargetOutboundTag == "" {
		in.TargetOutboundTag = existing.TargetOutboundTag
	}
	if in.NodeUUIDs == nil {
		in.NodeUUIDs = existing.NodeUUIDs
	}
	if in.Sources == nil {
		in.Sources = existing.Sources
	}
	if in.Domains == nil {
		in.Domains = existing.Domains
	}
	if in.IPs == nil {
		in.IPs = existing.IPs
	}
	if in.Protocols == nil {
		in.Protocols = existing.Protocols
	}
	if in.SourceCIDRs == nil {
		in.SourceCIDRs = existing.SourceCIDRs
	}
	if err := s.validateRouteInput(ctx, &in); err != nil {
		return nil, nil, err
	}
	prio := existing.Priority
	if in.Priority != nil {
		prio = *in.Priority
	}
	enabled := existing.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	if in.DryRun {
		return nil, &DryRunResult{
			DryRun:        true,
			Action:        "route.update",
			Summary:       fmt.Sprintf("Update route %q", in.Name),
			AffectedNodes: dedupStrings(append(existing.NodeUUIDs, in.NodeUUIDs...)),
		}, nil
	}

	domJSON, _ := json.Marshal(in.Domains)
	ipJSON, _ := json.Marshal(in.IPs)
	protoJSON, _ := json.Marshal(in.Protocols)
	srcJSON, _ := json.Marshal(in.SourceCIDRs)
	nowStr := db.FormatUTC(s.now())

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		UPDATE routes
		SET name = ?, priority = ?, enabled = ?, domains_json = ?, ips_json = ?, ports = ?,
		    network = ?, protocols_json = ?, sources_json = ?, target_outbound_tag = ?,
		    failover_policy = ?, backup_outbound_tag = ?, updated_at = ?
		WHERE id = ?
	`, strings.TrimSpace(in.Name), prio, boolToInt(enabled), string(domJSON), string(ipJSON),
		in.Ports, in.Network, string(protoJSON), string(srcJSON), in.TargetOutboundTag,
		in.FailoverPolicy, in.BackupOutboundTag, nowStr, id); err != nil {
		return nil, nil, err
	}
	_, _ = tx.ExecContext(ctx, `DELETE FROM route_nodes WHERE route_id = ?`, id)
	_, _ = tx.ExecContext(ctx, `DELETE FROM route_sources WHERE route_id = ?`, id)
	for _, nid := range in.NodeUUIDs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO route_nodes(route_id, node_uuid) VALUES(?, ?)`, id, nid); err != nil {
			return nil, nil, err
		}
	}
	for _, rs := range in.Sources {
		var vidSQL sql.NullInt64
		if rs.VirtualInboundID != nil {
			vidSQL = sql.NullInt64{Int64: *rs.VirtualInboundID, Valid: true}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO route_sources(route_id, inbound_id, virtual_inbound_id) VALUES(?, ?, ?)`,
			id, rs.InboundID, vidSQL); err != nil {
			return nil, nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}

	for _, nid := range dedupStrings(append(existing.NodeUUIDs, in.NodeUUIDs...)) {
		_ = s.PushNodeSnapshot(ctx, nid)
	}
	rt, err := s.GetRoute(ctx, id)
	return rt, nil, err
}

func (s *Service) DeleteRoute(ctx context.Context, id string) error {
	existing, err := s.GetRoute(ctx, id)
	if err != nil {
		return err
	}
	if existing.SystemManaged {
		return apierr.Forbidden(apierr.CodeValidationFailed, "系统托管路由不可直接删除，请在「设置与安全 → 面板访问控制」开关处关闭")
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM routes WHERE id = ?`, id); err != nil {
		return err
	}
	for _, nid := range existing.NodeUUIDs {
		_ = s.PushNodeSnapshot(ctx, nid)
	}
	return nil
}

// ReorderRoutes atomically updates route priority (1..N) in the given order and pushes updated snapshots to affected nodes.
func (s *Service) ReorderRoutes(ctx context.Context, orderedIDs []string) error {
	if len(orderedIDs) == 0 {
		return apierr.BadRequest(apierr.CodeValidationFailed, "ids list cannot be empty").WithField("ids")
	}
	cleanIDs := make([]string, 0, len(orderedIDs))
	seen := make(map[string]struct{}, len(orderedIDs))
	for _, raw := range orderedIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		cleanIDs = append(cleanIDs, id)
	}
	if len(cleanIDs) == 0 {
		return apierr.BadRequest(apierr.CodeValidationFailed, "ids list cannot be empty").WithField("ids")
	}

	nowStr := db.FormatUTC(s.now())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for idx, id := range cleanIDs {
		if _, err := tx.ExecContext(ctx, `
			UPDATE routes SET priority = ?, updated_at = ? WHERE id = ? AND system_managed = 0
		`, idx+1, nowStr, id); err != nil {
			return fmt.Errorf("reorder route %s: %w", id, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}

	// Push updated snapshots to every node referenced by the reordered routes.
	nodeSet := make(map[string]struct{})
	for _, id := range cleanIDs {
		rows, rerr := s.db.QueryContext(ctx, `SELECT node_uuid FROM route_nodes WHERE route_id = ?`, id)
		if rerr != nil {
			continue
		}
		for rows.Next() {
			var nid string
			if rows.Scan(&nid) == nil && nid != "" {
				nodeSet[nid] = struct{}{}
			}
		}
		_ = rows.Close()
	}
	for nid := range nodeSet {
		_ = s.PushNodeSnapshot(ctx, nid)
	}
	return nil
}

// TestRoute evaluates a target domain/URL/IP against enabled routes for node_uuid in strict priority order,
// using the built-in pure-Go .srs matcher, verifying optional user grants, and returning a full trace log.
func (s *Service) TestRoute(ctx context.Context, req RouteTestRequest) (RouteTestResult, error) {
	if _, err := s.loadServer(ctx, req.NodeUUID); err != nil {
		return RouteTestResult{}, err
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return RouteTestResult{}, apierr.BadRequest(apierr.CodeValidationFailed, "target is required").WithField("target")
	}

	// Parse target as URL, IP, or bare domain.
	var targetDomain string
	var targetAddrs []netip.Addr
	port := req.Port
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil {
			h := u.Hostname()
			if addr, aerr := netip.ParseAddr(h); aerr == nil {
				targetAddrs = append(targetAddrs, addr.Unmap())
			} else {
				targetDomain = strings.ToLower(strings.TrimSuffix(h, "."))
			}
			if port == 0 {
				if p := u.Port(); p != "" {
					fmt.Sscanf(p, "%d", &port)
				} else if u.Scheme == "https" {
					port = 443
				} else if u.Scheme == "http" {
					port = 80
				}
			}
		}
	} else if addr, err := netip.ParseAddr(target); err == nil {
		targetAddrs = append(targetAddrs, addr.Unmap())
	} else {
		targetDomain = strings.ToLower(strings.TrimSuffix(target, "."))
	}

	for _, rip := range req.ResolvedIPs {
		if addr, err := netip.ParseAddr(strings.TrimSpace(rip)); err == nil {
			targetAddrs = append(targetAddrs, addr.Unmap())
		}
	}
	if targetDomain != "" && len(targetAddrs) == 0 {
		dnsCtx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
		if ips, derr := net.DefaultResolver.LookupNetIP(dnsCtx, "ip", targetDomain); derr == nil {
			for _, a := range ips {
				targetAddrs = append(targetAddrs, a.Unmap())
			}
		}
		cancel()
	}

	resolvedStrs := make([]string, 0, len(targetAddrs))
	for _, a := range targetAddrs {
		resolvedStrs = append(resolvedStrs, a.String())
	}

	res := RouteTestResult{
		FinalOutbound: "direct",
		TargetDomain:  targetDomain,
		ResolvedIPs:   resolvedStrs,
		Trace:         make([]RouteTraceEntry, 0),
	}

	// Optional user grant check.
	if strings.TrimSpace(req.UserID) != "" {
		res.GrantCheck.Checked = true
		var status string
		var quota, used int64
		var exp sql.NullString
		err := s.db.QueryRowContext(ctx, `SELECT status, quota_bytes, used_bytes, expires_at FROM proxy_users WHERE id = ?`, req.UserID).
			Scan(&status, &quota, &used, &exp)
		if err != nil {
			res.GrantCheck.Allowed = false
			res.GrantCheck.Reason = "user not found"
			res.Warnings = append(res.Warnings, "specified user does not exist")
		} else {
			granted := false
			if req.InboundID != "" {
				var cnt int
				if req.VirtualInboundID == nil {
					_ = s.db.QueryRowContext(ctx, `
						SELECT COUNT(1) FROM user_grants WHERE user_id = ? AND inbound_id = ? AND virtual_inbound_id IS NULL
					`, req.UserID, req.InboundID).Scan(&cnt)
				} else {
					_ = s.db.QueryRowContext(ctx, `
						SELECT COUNT(1) FROM user_grants WHERE user_id = ? AND inbound_id = ? AND virtual_inbound_id = ?
					`, req.UserID, req.InboundID, *req.VirtualInboundID).Scan(&cnt)
				}
				granted = cnt > 0
			}
			switch {
			case status != "active":
				res.GrantCheck.Allowed = false
				res.GrantCheck.Reason = "user status is " + status
			case quota > 0 && used >= quota:
				res.GrantCheck.Allowed = false
				res.GrantCheck.Reason = "user traffic quota exhausted"
			case exp.Valid && exp.String != "" && func() bool { t, e := db.ParseUTC(exp.String); return e == nil && !t.After(s.now()) }():
				res.GrantCheck.Allowed = false
				res.GrantCheck.Reason = "user expired"
			case req.InboundID != "" && !granted:
				res.GrantCheck.Allowed = false
				res.GrantCheck.Reason = "user is not granted access to the selected inbound/virtual inbound"
				res.Warnings = append(res.Warnings, res.GrantCheck.Reason)
			default:
				res.GrantCheck.Allowed = true
				res.GrantCheck.Reason = "granted"
			}
		}
	}

	// Evaluate in exact snapshot order:
	// 1. System-managed routes (priority < 0)
	// 2. If (req.InboundID, req.VirtualInboundID) is bound 1:1 to a RouteGroup, evaluate Global Base (if inherited) -> Group Rules -> Group Final.
	// 3. Otherwise evaluate legacy flat routes on node_uuid.
	routes, err := s.ListRoutes(ctx, req.NodeUUID)
	if err != nil {
		return RouteTestResult{}, err
	}
	var boundGroup *RouteGroup
	if req.InboundID != "" {
		boundGroup, _ = s.findBoundRouteGroup(ctx, req.InboundID, req.VirtualInboundID)
	}

	netProto := strings.ToLower(strings.TrimSpace(req.Network))
	if netProto == "" {
		netProto = "tcp"
	}
	sniffProto := strings.ToLower(strings.TrimSpace(req.Protocol))
	var srcAddr netip.Addr
	if req.SourceIP != "" {
		if a, aerr := netip.ParseAddr(strings.TrimSpace(req.SourceIP)); aerr == nil {
			srcAddr = a.Unmap()
		}
	}

	evalList := make([]Route, 0, len(routes))
	for _, rt := range routes {
		if rt.SystemManaged {
			evalList = append(evalList, rt)
		}
	}
	if boundGroup != nil {
		res.MatchedGroupID = boundGroup.ID
		if boundGroup.InheritGlobalBase {
			evalList = append(evalList, s.loadGlobalBaseRules(ctx)...)
		}
		evalList = append(evalList, boundGroup.Rules...)
	} else {
		for _, rt := range routes {
			if !rt.SystemManaged {
				evalList = append(evalList, rt)
			}
		}
	}

	for _, rt := range evalList {
		if !rt.Enabled {
			continue
		}
		matched, reason := s.evaluateRouteRule(ctx, rt, req.InboundID, req.VirtualInboundID, targetDomain, targetAddrs, port, netProto, sniffProto, srcAddr)
		res.Trace = append(res.Trace, RouteTraceEntry{
			RouteID:   rt.ID,
			RouteName: rt.Name,
			Priority:  rt.Priority,
			Matched:   matched,
			Reason:    reason,
			Outbound:  rt.TargetOutboundTag,
		})
		if matched && res.MatchedRouteID == "" {
			res.FinalOutbound = rt.TargetOutboundTag
			res.MatchedRouteID = rt.ID
			res.MatchedRouteName = rt.Name
		}
	}
	if res.MatchedRouteID == "" && boundGroup != nil && strings.TrimSpace(boundGroup.FinalOutboundTag) != "" {
		res.FinalOutbound = boundGroup.FinalOutboundTag
	}

	// Build multi-hop visual TraceHops for the infinite canvas simulator.
	res.TraceHops = s.buildMultiHopTrace(ctx, req, &res, boundGroup, targetDomain, targetAddrs, port, netProto, sniffProto, srcAddr)
	return res, nil
}

func (s *Service) buildMultiHopTrace(
	ctx context.Context,
	req RouteTestRequest,
	res *RouteTestResult,
	firstGroup *RouteGroup,
	targetDomain string,
	targetAddrs []netip.Addr,
	port int,
	netProto string,
	sniffProto string,
	srcAddr netip.Addr,
) []RouteTraceHop {
	hops := make([]RouteTraceHop, 0, 8)
	hopIdx := 0
	addHop := func(h RouteTraceHop) {
		hopIdx++
		h.HopIndex = hopIdx
		hops = append(hops, h)
	}

	curNode := req.NodeUUID
	curInbID := req.InboundID
	curVID := req.VirtualInboundID
	curGroup := firstGroup
	curOutboundTag := res.FinalOutbound
	curMatchedRouteID := res.MatchedRouteID
	curMatchedRouteName := res.MatchedRouteName

	visited := make(map[string]struct{})
	for depth := 0; depth < 6; depth++ {
		if curNode == "" {
			break
		}
		visitKey := fmt.Sprintf("%s|%s|%v", curNode, curInbID, curVID)
		if _, dup := visited[visitKey]; dup {
			break
		}
		visited[visitKey] = struct{}{}

		srv, _ := s.loadServer(ctx, curNode)
		srvName := curNode
		if srv != nil {
			srvName = srv.Name
		}

		if curInbID != "" {
			if inb, err := s.GetInbound(ctx, curInbID); err == nil {
				// On first hop, check firewall exposure status.
				if depth == 0 {
					if inb.FirewallAllow {
						fwLabel := "防火墙已放行"
						if inb.FirewallPublic {
							fwLabel = "所有互联网放行"
						} else if len(inb.FirewallGeoRules) > 0 {
							fwLabel = fmt.Sprintf("GeoData (%s:%s)", inb.FirewallGeoRules[0].Mode, inb.FirewallGeoRules[0].Code)
						} else if len(inb.FirewallAllowExternalInbounds) > 0 || len(inb.FirewallLinkedOutbounds) > 0 {
							fwLabel = "白名单放行"
						}
						addHop(RouteTraceHop{
							Kind:      "firewall",
							NodeUUID:  curNode,
							NodeName:  srvName,
							InboundID: inb.ID,
							Label:     fwLabel,
							Status:    "ok",
						})
					} else {
						addHop(RouteTraceHop{
							Kind:      "firewall",
							NodeUUID:  curNode,
							NodeName:  srvName,
							InboundID: inb.ID,
							Label:     "端口未配置防火墙入站放行",
							Status:    "warn",
						})
					}
				}
				inbLabel := fmt.Sprintf("%s :%d (%s)", inb.Name, inb.Port, strings.ToUpper(inb.Protocol))
				if curVID != nil {
					for _, v := range inb.VirtualInbounds {
						if v.ID == *curVID {
							inbLabel += " [" + v.Name + "]"
							break
						}
					}
				}
				addHop(RouteTraceHop{
					Kind:             "inbound",
					NodeUUID:         curNode,
					NodeName:         srvName,
					InboundID:        inb.ID,
					VirtualInboundID: curVID,
					Label:            inbLabel,
					Status:           "hit",
				})
			}
		}

		// For hops beyond depth 0, re-evaluate routing on the landing node itself.
		if depth > 0 {
			curGroup = nil
			curMatchedRouteID = ""
			curMatchedRouteName = ""
			curOutboundTag = "direct"
			if curInbID != "" {
				curGroup, _ = s.findBoundRouteGroup(ctx, curInbID, curVID)
			}
			var eval []Route
			if curGroup != nil {
				if curGroup.InheritGlobalBase {
					eval = append(eval, s.loadGlobalBaseRules(ctx)...)
				}
				eval = append(eval, curGroup.Rules...)
			} else if nodeRoutes, rerr := s.ListRoutes(ctx, curNode); rerr == nil {
				eval = nodeRoutes
			}
			for _, rt := range eval {
				if !rt.Enabled {
					continue
				}
				if ok, _ := s.evaluateRouteRule(ctx, rt, curInbID, curVID, targetDomain, targetAddrs, port, netProto, sniffProto, srcAddr); ok {
					curOutboundTag = rt.TargetOutboundTag
					curMatchedRouteID = rt.ID
					curMatchedRouteName = rt.Name
					break
				}
			}
			if curMatchedRouteID == "" && curGroup != nil && curGroup.FinalOutboundTag != "" {
				curOutboundTag = curGroup.FinalOutboundTag
			}
		}

		if curGroup != nil {
			addHop(RouteTraceHop{
				Kind:     "router",
				NodeUUID: curNode,
				NodeName: srvName,
				GroupID:  curGroup.ID,
				RouteID:  curMatchedRouteID,
				Label:    curGroup.Name,
				Status:   "hit",
			})
		}
		if curMatchedRouteID != "" {
			addHop(RouteTraceHop{
				Kind:        "rule",
				NodeUUID:    curNode,
				NodeName:    srvName,
				GroupID:     func() string { if curGroup != nil { return curGroup.ID }; return "" }(),
				RouteID:     curMatchedRouteID,
				OutboundTag: curOutboundTag,
				Label:       curMatchedRouteName,
				Status:      "hit",
			})
		}

		lowerOut := strings.ToLower(strings.TrimSpace(curOutboundTag))
		if lowerOut == "" || lowerOut == "direct" {
			addHop(RouteTraceHop{Kind: "direct", NodeUUID: curNode, NodeName: srvName, OutboundTag: "direct", Label: srvName + " → Direct 直连", Status: "ok"})
			break
		}
		if lowerOut == "block" {
			addHop(RouteTraceHop{Kind: "block", NodeUUID: curNode, NodeName: srvName, OutboundTag: "block", Label: "Block 阻断", Status: "blocked"})
			break
		}

		// Resolve outbound on curNode by tag; follow via_outbound chain and managed source_inbound_id!
		ob, err := s.findOutboundByNodeAndTag(ctx, curNode, curOutboundTag)
		if err != nil || ob == nil {
			addHop(RouteTraceHop{Kind: "outbound", NodeUUID: curNode, NodeName: srvName, OutboundTag: curOutboundTag, Label: curOutboundTag, Status: "hit"})
			break
		}

		// Record upstream via_outbound hops (root-first) when chained.
		if ob.ViaOutboundID != "" {
			if chainSpecs, _, cerr := s.resolveOutboundChainSpecs(ctx, ob.ViaOutboundID); cerr == nil {
				for _, hopSpec := range chainSpecs {
					addHop(RouteTraceHop{
						Kind:        "external",
						OutboundID:  hopSpec.ID,
						OutboundTag: hopSpec.Tag,
						Label:       fmt.Sprintf("前置跳 %s (%s:%d)", hopSpec.Tag, hopSpec.Address, hopSpec.Port),
						Status:      "hit",
					})
				}
			}
		}

		if ob.SourceInboundID != "" {
			if nextInb, ierr := s.GetInbound(ctx, ob.SourceInboundID); ierr == nil && nextInb.SourceType == InboundSourceManaged && nextInb.NodeUUID != "" {
				addHop(RouteTraceHop{
					Kind:             "outbound",
					NodeUUID:         curNode,
					NodeName:         srvName,
					OutboundID:       ob.ID,
					OutboundTag:      ob.Tag,
					InboundID:        nextInb.ID,
					VirtualInboundID: ob.SourceVirtualInboundID,
					Label:            fmt.Sprintf("出站 %s (%s)", ob.Tag, strings.ToUpper(ob.Protocol)),
					Status:           "hit",
				})
				curNode = nextInb.NodeUUID
				curInbID = nextInb.ID
				curVID = ob.SourceVirtualInboundID
				continue
			}
		}

		addHop(RouteTraceHop{
			Kind:        "external",
			NodeUUID:    curNode,
			NodeName:    srvName,
			OutboundID:  ob.ID,
			OutboundTag: ob.Tag,
			Label:       fmt.Sprintf("%s (%s · %s:%d)", ob.Tag, strings.ToUpper(ob.Protocol), ob.Address, ob.Port),
			Status:      "hit",
		})
		break
	}
	return hops
}

func (s *Service) findOutboundByNodeAndTag(ctx context.Context, nodeUUID, tag string) (*Outbound, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `
		SELECT o.id FROM outbounds o
		JOIN outbound_nodes onode ON onode.outbound_id = o.id
		WHERE onode.node_uuid = ? AND lower(o.tag) = lower(?) AND o.enabled = 1
		LIMIT 1
	`, nodeUUID, tag).Scan(&id)
	if err != nil {
		return nil, err
	}
	return s.GetOutbound(ctx, id)
}

func (s *Service) evaluateRouteRule(
	ctx context.Context,
	rt Route,
	inboundID string,
	virtualInboundID *int64,
	targetDomain string,
	targetAddrs []netip.Addr,
	port int,
	netProto string,
	sniffProto string,
	srcAddr netip.Addr,
) (bool, string) {
	// 1. Source inbound / virtual inbound filter
	if len(rt.Sources) > 0 {
		srcMatched := false
		for _, rs := range rt.Sources {
			if rs.InboundID != inboundID {
				continue
			}
			if rs.VirtualInboundID == nil && virtualInboundID == nil {
				srcMatched = true
				break
			}
			if rs.VirtualInboundID != nil && virtualInboundID != nil && *rs.VirtualInboundID == *virtualInboundID {
				srcMatched = true
				break
			}
		}
		if !srcMatched {
			return false, "source inbound/virtual_inbound mismatch"
		}
	}

	// 2. Network filter
	if rt.Network != "" && !strings.Contains(rt.Network, netProto) {
		return false, "network mismatch"
	}

	// 3. Port filter
	if rt.Ports != "" {
		ranges, err := georule.ParsePorts(rt.Ports)
		if err != nil || port <= 0 {
			return false, "port not provided or mismatch"
		}
		portHit := false
		for _, pr := range ranges {
			if uint16(port) >= pr.Start && uint16(port) <= pr.End {
				portHit = true
				break
			}
		}
		if !portHit {
			return false, "port outside rule range"
		}
	}

	// 4. Sniffed protocol filter
	if len(rt.Protocols) > 0 {
		if sniffProto == "" || !containsString(rt.Protocols, sniffProto) {
			return false, "protocol mismatch"
		}
	}

	// 5. Source IP/CIDR filter
	if len(rt.SourceCIDRs) > 0 {
		if !srcAddr.IsValid() {
			return false, "source IP missing"
		}
		srcHit := false
		for _, raw := range rt.SourceCIDRs {
			if matchRawIPOrCIDR(raw, srcAddr) {
				srcHit = true
				break
			}
		}
		if !srcHit {
			return false, "source IP mismatch"
		}
	}

	// 6. Domain filter
	if len(rt.Domains) > 0 {
		if targetDomain == "" {
			return false, "no target domain for domain matcher"
		}
		domHit := false
		for _, raw := range rt.Domains {
			dr, err := georule.ParseDomainRule(raw)
			if err != nil {
				continue
			}
			switch dr.Kind {
			case georule.DomainKindFull:
				if targetDomain == dr.Value {
					domHit = true
				}
			case georule.DomainKindDomain:
				if targetDomain == dr.Value || strings.HasSuffix(targetDomain, "."+dr.Value) {
					domHit = true
				}
			case georule.DomainKindKeyword:
				if strings.Contains(targetDomain, dr.Value) {
					domHit = true
				}
			case georule.DomainKindRegexp:
				if re, err := regexp.Compile(dr.Value); err == nil && re.MatchString(targetDomain) {
					domHit = true
				}
			case georule.DomainKindGeosite:
				if m, err := s.LoadSRSMatcher(ctx, "geosite", dr.Value); err == nil && m.MatchDomain(targetDomain) {
					domHit = true
				}
			}
			if domHit {
				break
			}
		}
		if !domHit {
			return false, "domain rules did not match"
		}
	}

	// 7. IP filter
	if len(rt.IPs) > 0 {
		if len(targetAddrs) == 0 {
			return false, "no target/resolved IP for IP matcher"
		}
		ipHit := false
		for _, raw := range rt.IPs {
			ir, err := georule.ParseIPRule(raw)
			if err != nil {
				continue
			}
			for _, addr := range targetAddrs {
				switch ir.Kind {
				case georule.IPKindIP, georule.IPKindCIDR:
					if matchRawIPOrCIDR(ir.Value, addr) {
						ipHit = true
					}
				case georule.IPKindGeoIPPrivate:
					if m, err := s.LoadSRSMatcher(ctx, "geoip", "private"); err == nil && m.MatchIP(addr) {
						ipHit = true
					}
				case georule.IPKindGeoIP:
					if m, err := s.LoadSRSMatcher(ctx, "geoip", ir.Value); err == nil && m.MatchIP(addr) {
						ipHit = true
					}
				}
				if ipHit {
					break
				}
			}
			if ipHit {
				break
			}
		}
		if !ipHit {
			return false, "IP rules did not match"
		}
	}

	return true, "all conditions matched"
}

func matchRawIPOrCIDR(raw string, addr netip.Addr) bool {
	if strings.Contains(raw, "/") {
		if pfx, err := netip.ParsePrefix(raw); err == nil {
			return pfx.Contains(addr)
		}
		return false
	}
	if a, err := netip.ParseAddr(raw); err == nil {
		return a.Unmap() == addr.Unmap()
	}
	return false
}
