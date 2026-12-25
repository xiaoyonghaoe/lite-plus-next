package nodemgt

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

var allowedOutboundProtocols = []string{
	"freedom", "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "http", "socks",
}

var allowedOutboundProtocolSet = map[string]struct{}{
	"freedom":     {},
	"vless":       {},
	"vmess":       {},
	"trojan":      {},
	"shadowsocks": {},
	"hysteria2":   {},
	"tuic":        {},
	"anytls":      {},
	"http":        {},
	"socks":       {},
}

// Outbound represents a proxy outbound supporting optional multi-hop chained dialing via via_outbound_id.
type Outbound struct {
	ID                     string         `json:"id"`
	Tag                    string         `json:"tag"`
	Protocol               string         `json:"protocol"`
	Address                string         `json:"address"`
	Port                   int            `json:"port"`
	SourceInboundID        string         `json:"source_inbound_id,omitempty"`
	SourceVirtualInboundID *int64         `json:"source_virtual_inbound_id,omitempty"`
	ViaOutboundID          string         `json:"via_outbound_id,omitempty"`
	ViaOutboundTag         string         `json:"via_outbound_tag,omitempty"`
	FirewallAutoAllow      bool           `json:"firewall_auto_allow"`
	NodeUUIDs              []string       `json:"node_uuids"`
	Settings               map[string]any `json:"settings"`
	Enabled                bool           `json:"enabled"`
	CreatedAt              string         `json:"created_at"`
	UpdatedAt              string         `json:"updated_at"`
}

// OutboundInput creates or updates an outbound (single-hop or chained via via_outbound_id).
type OutboundInput struct {
	Tag                    string         `json:"tag"`
	Protocol               string         `json:"protocol"`
	Address                string         `json:"address"`
	Port                   int            `json:"port"`
	SourceInboundID        string         `json:"source_inbound_id,omitempty"`
	SourceVirtualInboundID *int64         `json:"source_virtual_inbound_id,omitempty"`
	ViaOutboundID          *string        `json:"via_outbound_id,omitempty"`
	FirewallAutoAllow      *bool          `json:"firewall_auto_allow,omitempty"`
	NodeUUIDs              []string       `json:"node_uuids"`
	Settings               map[string]any `json:"settings,omitempty"`
	Secrets                map[string]any `json:"secrets,omitempty"` // password, uuid, ss_password, etc.
	Enabled                *bool          `json:"enabled,omitempty"`
	DryRun                 bool           `json:"dry_run,omitempty"`
}

const maxOutboundChainDepth = 5

// OutboundProbeNodeResult is one row of the standardized parallel multi-node outbound probe matrix (Spec 7.2).
type OutboundProbeNodeResult struct {
	NodeUUID      string   `json:"node_uuid"`
	NodeName      string   `json:"node_name"`
	OK            bool     `json:"ok"`
	TCPRTTMs      *float64 `json:"tcp_rtt_ms"`
	HTTPRTTMs     *float64 `json:"http_rtt_ms"`
	EgressIP      string   `json:"egress_ip,omitempty"`
	ErrorCategory string   `json:"error_category,omitempty"`
	ErrorDetail   string   `json:"error_detail,omitempty"`
}

// OutboundProbeRequest supports probing either a saved outbound ID OR an unsaved draft spec ("probe before save").
type OutboundProbeRequest struct {
	OutboundID string         `json:"outbound_id,omitempty"`
	Draft      *OutboundInput `json:"draft,omitempty"`
	NodeUUIDs  []string       `json:"node_uuids,omitempty"`
	TestURL    string         `json:"test_url,omitempty"`
	TimeoutSec int            `json:"timeout_sec,omitempty"`
}

func outboundSecretsAAD(outboundID string) []byte {
	return []byte("outbounds:secrets:" + outboundID)
}

func (s *Service) validateOutboundInput(ctx context.Context, in *OutboundInput, excludeID string) error {
	in.Tag = strings.TrimSpace(in.Tag)
	if in.Tag == "" {
		return apierr.BadRequest(apierr.CodeValidationFailed, "outbound tag is required").WithField("tag")
	}
	lowerTag := strings.ToLower(in.Tag)
	if lowerTag == "direct" || lowerTag == "block" {
		return apierr.BadRequest(apierr.CodeValidationFailed,
			fmt.Sprintf("tag %q is reserved for built-in outbounds", in.Tag)).
			WithField("tag").
			WithSuggestion("choose a custom outbound tag other than 'direct' or 'block'")
	}

	in.Protocol = strings.ToLower(strings.TrimSpace(in.Protocol))
	if in.Protocol == "" {
		in.Protocol = "freedom"
	}
	if _, ok := allowedOutboundProtocolSet[in.Protocol]; !ok {
		return apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("unsupported outbound protocol %q", in.Protocol)).
			WithField("protocol").WithAllowedValues(allowedOutboundProtocols...)
	}

	// Validate optional multi-hop chained dialing (via_outbound_id): DAG cycle detection + max hop depth.
	viaID := ""
	if in.ViaOutboundID != nil {
		viaID = strings.TrimSpace(*in.ViaOutboundID)
	}
	if viaID != "" {
		if in.Protocol == "freedom" {
			return apierr.BadRequest(apierr.CodeValidationFailed,
				"freedom (direct) outbound cannot chain through via_outbound_id").
				WithField("via_outbound_id")
		}
		if excludeID != "" && viaID == excludeID {
			return apierr.BadRequest(apierr.CodeValidationFailed,
				"outbound cannot reference itself as via_outbound_id").
				WithField("via_outbound_id")
		}
		if err := s.validateOutboundChainDAG(ctx, excludeID, viaID); err != nil {
			return err
		}
	}
	if in.Settings != nil {
		delete(in.Settings, "via_outbound")
	}

	if in.Protocol != "freedom" {
		in.Address = strings.TrimSpace(in.Address)
		if in.Address == "" {
			return apierr.BadRequest(apierr.CodeValidationFailed, "address is required for proxy outbound").WithField("address")
		}
		if in.Port < 1 || in.Port > 65535 {
			return apierr.BadRequest(apierr.CodeValidationFailed, "port must be 1..65535").WithField("port")
		}
	}

	in.NodeUUIDs = dedupStrings(in.NodeUUIDs)
	// Verify servers exist & enforce per-node unique tag across outbound_nodes.
	for _, nid := range in.NodeUUIDs {
		srv, err := s.loadServer(ctx, nid)
		if err != nil {
			return err
		}
		var conflictID string
		err = s.db.QueryRowContext(ctx, `
			SELECT o.id FROM outbounds o
			JOIN outbound_nodes onode ON onode.outbound_id = o.id
			WHERE onode.node_uuid = ? AND lower(o.tag) = lower(?) AND o.id != ?
			LIMIT 1
		`, nid, in.Tag, excludeID).Scan(&conflictID)
		if err == nil && conflictID != "" {
			return apierr.Conflict(apierr.CodeConflict,
				fmt.Sprintf("outbound tag %q already exists on node %q", in.Tag, srv.Name)).
				WithField("tag")
		}
	}

	return nil
}

func (s *Service) ListOutbounds(ctx context.Context, nodeUUID string) ([]Outbound, error) {
	var rows *sql.Rows
	var err error
	if strings.TrimSpace(nodeUUID) != "" {
		rows, err = s.db.QueryContext(ctx, `
			SELECT o.id, o.tag, o.protocol, o.address, o.port, o.source_inbound_id, o.source_virtual_inbound_id,
			       o.via_outbound_id, COALESCE(v.tag, ''), o.firewall_auto_allow,
			       o.settings_json, o.enabled, o.created_at, o.updated_at
			FROM outbounds o
			JOIN outbound_nodes onode ON onode.outbound_id = o.id
			LEFT JOIN outbounds v ON v.id = o.via_outbound_id
			WHERE onode.node_uuid = ?
			ORDER BY o.created_at DESC
		`, strings.TrimSpace(nodeUUID))
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT o.id, o.tag, o.protocol, o.address, o.port, o.source_inbound_id, o.source_virtual_inbound_id,
			       o.via_outbound_id, COALESCE(v.tag, ''), o.firewall_auto_allow,
			       o.settings_json, o.enabled, o.created_at, o.updated_at
			FROM outbounds o
			LEFT JOIN outbounds v ON v.id = o.via_outbound_id
			ORDER BY o.created_at DESC
		`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Outbound, 0)
	for rows.Next() {
		ob, err := scanOutboundRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ob)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].NodeUUIDs = s.loadOutboundNodes(ctx, out[i].ID)
	}
	return out, nil
}

func (s *Service) GetOutbound(ctx context.Context, id string) (*Outbound, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT o.id, o.tag, o.protocol, o.address, o.port, o.source_inbound_id, o.source_virtual_inbound_id,
		       o.via_outbound_id, COALESCE(v.tag, ''), o.firewall_auto_allow,
		       o.settings_json, o.enabled, o.created_at, o.updated_at
		FROM outbounds o
		LEFT JOIN outbounds v ON v.id = o.via_outbound_id
		WHERE o.id = ?
	`, id)
	ob, err := scanOutboundRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, apierr.NotFound(apierr.CodeNotFound, "outbound not found")
		}
		return nil, err
	}
	ob.NodeUUIDs = s.loadOutboundNodes(ctx, ob.ID)
	return &ob, nil
}

func scanOutboundRow(sc rowScanner) (Outbound, error) {
	var ob Outbound
	var srcInb, viaID sql.NullString
	var srcVID sql.NullInt64
	var settingsJSON string
	var fwAuto, enabled int
	err := sc.Scan(&ob.ID, &ob.Tag, &ob.Protocol, &ob.Address, &ob.Port, &srcInb, &srcVID,
		&viaID, &ob.ViaOutboundTag, &fwAuto,
		&settingsJSON, &enabled, &ob.CreatedAt, &ob.UpdatedAt)
	if err != nil {
		return Outbound{}, err
	}
	if srcInb.Valid {
		ob.SourceInboundID = srcInb.String
	}
	if srcVID.Valid {
		v := srcVID.Int64
		ob.SourceVirtualInboundID = &v
	}
	if viaID.Valid {
		ob.ViaOutboundID = viaID.String
	}
	ob.FirewallAutoAllow = fwAuto == 1
	ob.Enabled = enabled == 1
	ob.Settings = make(map[string]any)
	_ = json.Unmarshal([]byte(settingsJSON), &ob.Settings)
	ob.NodeUUIDs = []string{}
	return ob, nil
}

func (s *Service) loadOutboundNodes(ctx context.Context, outboundID string) []string {
	rows, err := s.db.QueryContext(ctx, `SELECT node_uuid FROM outbound_nodes WHERE outbound_id = ? ORDER BY node_uuid`, outboundID)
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

func (s *Service) CreateOutbound(ctx context.Context, in OutboundInput) (*Outbound, *DryRunResult, error) {
	if err := s.validateOutboundInput(ctx, &in, ""); err != nil {
		return nil, nil, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	fwAutoAllow := false
	if in.FirewallAutoAllow != nil {
		fwAutoAllow = *in.FirewallAutoAllow
	}
	srcInboundID := strings.TrimSpace(in.SourceInboundID)
	if fwAutoAllow {
		if srcInboundID == "" || in.Protocol == "freedom" {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed,
				"firewall_auto_allow requires importing a managed landing inbound (source_inbound_id)").
				WithField("firewall_auto_allow")
		}
		srcInb, serr := s.GetInbound(ctx, srcInboundID)
		if serr != nil {
			return nil, nil, serr
		}
		if srcInb.SourceType != InboundSourceManaged || srcInb.NodeUUID == "" {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed,
				"firewall_auto_allow is only supported when source_inbound_id is a managed inbound").
				WithField("firewall_auto_allow")
		}
		if enabled && srcInb.Enabled {
			if landingSrv, lerr := s.loadServer(ctx, srcInb.NodeUUID); lerr == nil {
				if cerr := checkServerFirewallCapability(landingSrv); cerr != nil {
					return nil, nil, cerr
				}
			}
		}
	}
	if in.DryRun {
		return nil, &DryRunResult{
			DryRun:        true,
			Action:        "outbound.create",
			Summary:       fmt.Sprintf("Create %s outbound %q on %d nodes", in.Protocol, in.Tag, len(in.NodeUUIDs)),
			AffectedNodes: in.NodeUUIDs,
		}, nil
	}

	id, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, nil, err
	}
	if srcInboundID != "" && in.Protocol != "freedom" {
		s.hydrateLinkedOutboundSecrets(ctx, id, srcInboundID, &in)
	}
	settingsMap := in.Settings
	if settingsMap == nil {
		settingsMap = map[string]any{}
	}
	settingsJSON, _ := json.Marshal(settingsMap)

	secretsEnc := ""
	if len(in.Secrets) > 0 {
		raw, _ := json.Marshal(in.Secrets)
		secretsEnc, err = s.keys.Encrypt(crypto.PurposeDBSecrets, raw, outboundSecretsAAD(id))
		if err != nil {
			return nil, nil, err
		}
	}

	var srcSQL sql.NullString
	var srcVIDSQL sql.NullInt64
	if srcInboundID != "" {
		srcSQL = sql.NullString{String: srcInboundID, Valid: true}
		if in.SourceVirtualInboundID != nil {
			var cnt int
			_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM virtual_inbounds WHERE id = ? AND inbound_id = ?`,
				*in.SourceVirtualInboundID, srcInboundID).Scan(&cnt)
			if cnt == 0 {
				return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "source_virtual_inbound_id does not belong to source_inbound_id")
			}
			srcVIDSQL = sql.NullInt64{Int64: *in.SourceVirtualInboundID, Valid: true}
		}
	}
	var viaSQL sql.NullString
	if in.ViaOutboundID != nil && strings.TrimSpace(*in.ViaOutboundID) != "" {
		viaSQL = sql.NullString{String: strings.TrimSpace(*in.ViaOutboundID), Valid: true}
	}
	nowStr := db.FormatUTC(s.now())

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO outbounds(id, tag, protocol, address, port, source_inbound_id, source_virtual_inbound_id, via_outbound_id, firewall_auto_allow, settings_json, secrets_enc, enabled, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, id, in.Tag, in.Protocol, in.Address, in.Port, srcSQL, srcVIDSQL, viaSQL, boolToInt(fwAutoAllow), string(settingsJSON), secretsEnc, boolToInt(enabled), nowStr, nowStr); err != nil {
		return nil, nil, fmt.Errorf("insert outbound: %w", err)
	}
	for _, nid := range in.NodeUUIDs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO outbound_nodes(outbound_id, node_uuid) VALUES(?, ?)`, id, nid); err != nil {
			return nil, nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}

	// Sync landing inbound firewall FIRST so landing port allows relay IPs before relay starts dialing.
	if fwAutoAllow && srcInboundID != "" {
		s.recomputeInboundFirewallByID(ctx, srcInboundID)
	}

	// Push landing inbound's node FIRST so it accepts the injected __relay:<id> credential
	// before relay nodes start dialing this outbound.
	var pushNodes []string
	if srcInboundID != "" {
		if srcInb, serr := s.GetInbound(ctx, srcInboundID); serr == nil && srcInb.NodeUUID != "" {
			pushNodes = append(pushNodes, srcInb.NodeUUID)
		}
	}
	pushNodes = dedupStrings(append(pushNodes, in.NodeUUIDs...))
	for _, nid := range pushNodes {
		_ = s.PushNodeSnapshot(ctx, nid)
	}
	ob, err := s.GetOutbound(ctx, id)
	return ob, nil, err
}

func (s *Service) UpdateOutbound(ctx context.Context, id string, in OutboundInput) (*Outbound, *DryRunResult, error) {
	existing, err := s.GetOutbound(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if in.Tag == "" {
		in.Tag = existing.Tag
	}
	if in.Protocol == "" {
		in.Protocol = existing.Protocol
	}
	if in.Address == "" {
		in.Address = existing.Address
	}
	if in.Port == 0 {
		in.Port = existing.Port
	}
	if in.NodeUUIDs == nil {
		in.NodeUUIDs = existing.NodeUUIDs
	}
	if in.Settings == nil {
		in.Settings = existing.Settings
	}
	if in.ViaOutboundID == nil {
		curVia := existing.ViaOutboundID
		in.ViaOutboundID = &curVia
	}
	if err := s.validateOutboundInput(ctx, &in, id); err != nil {
		return nil, nil, err
	}
	enabled := existing.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	var srcSQL sql.NullString
	var srcVIDSQL sql.NullInt64
	src := strings.TrimSpace(in.SourceInboundID)
	if src == "" {
		src = existing.SourceInboundID
	}
	if in.Protocol == "freedom" {
		src = ""
	}
	if src != "" {
		srcSQL = sql.NullString{String: src, Valid: true}
		effVID := existing.SourceVirtualInboundID
		if in.SourceVirtualInboundID != nil {
			effVID = in.SourceVirtualInboundID
		} else if src != existing.SourceInboundID {
			effVID = nil
		}
		if effVID != nil {
			srcVIDSQL = sql.NullInt64{Int64: *effVID, Valid: true}
		}
	}

	fwAutoAllow := existing.FirewallAutoAllow
	if in.FirewallAutoAllow != nil {
		fwAutoAllow = *in.FirewallAutoAllow
	}
	if src == "" || in.Protocol == "freedom" {
		fwAutoAllow = false
	}
	if fwAutoAllow {
		srcInb, serr := s.GetInbound(ctx, src)
		if serr != nil {
			return nil, nil, serr
		}
		if srcInb.SourceType != InboundSourceManaged || srcInb.NodeUUID == "" {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed,
				"firewall_auto_allow is only supported when source_inbound_id is a managed inbound").
				WithField("firewall_auto_allow")
		}
		if enabled && srcInb.Enabled {
			if landingSrv, lerr := s.loadServer(ctx, srcInb.NodeUUID); lerr == nil {
				if cerr := checkServerFirewallCapability(landingSrv); cerr != nil {
					return nil, nil, cerr
				}
			}
		}
	}

	if in.DryRun {
		return nil, &DryRunResult{
			DryRun:        true,
			Action:        "outbound.update",
			Summary:       fmt.Sprintf("Update outbound %q", in.Tag),
			AffectedNodes: dedupStrings(append(existing.NodeUUIDs, in.NodeUUIDs...)),
		}, nil
	}

	var viaSQL sql.NullString
	if in.ViaOutboundID != nil && strings.TrimSpace(*in.ViaOutboundID) != "" {
		viaSQL = sql.NullString{String: strings.TrimSpace(*in.ViaOutboundID), Valid: true}
	}

	settingsJSON, _ := json.Marshal(in.Settings)
	var curSecretsEnc string
	_ = s.db.QueryRowContext(ctx, `SELECT secrets_enc FROM outbounds WHERE id = ?`, id).Scan(&curSecretsEnc)
	secretsEnc := curSecretsEnc
	if src != "" && !strings.EqualFold(in.Protocol, "freedom") {
		curSec := make(map[string]any)
		if curSecretsEnc != "" {
			if rawOld, derr := s.keys.Decrypt(crypto.PurposeDBSecrets, curSecretsEnc, outboundSecretsAAD(id)); derr == nil {
				_ = json.Unmarshal(rawOld, &curSec)
			}
		}
		if srcInb, serr := s.GetInbound(ctx, src); serr == nil && strings.EqualFold(srcInb.Protocol, in.Protocol) {
			ssMethod := srcInb.Settings.SSMethod
			ssServerKey := s.loadInboundSSServerKey(ctx, src)
			protocolChanged := !strings.EqualFold(existing.Protocol, in.Protocol) || existing.SourceInboundID != src
			nextSec := buildDedicatedRelaySecrets(in.Protocol, ssMethod, ssServerKey, id, curSec, protocolChanged)
			if len(nextSec) > 0 {
				raw, _ := json.Marshal(nextSec)
				secretsEnc, err = s.keys.Encrypt(crypto.PurposeDBSecrets, raw, outboundSecretsAAD(id))
				if err != nil {
					return nil, nil, err
				}
			}
		}
	} else if len(in.Secrets) > 0 {
		mergedSec := make(map[string]any)
		if curSecretsEnc != "" && strings.EqualFold(existing.Protocol, in.Protocol) {
			if rawOld, derr := s.keys.Decrypt(crypto.PurposeDBSecrets, curSecretsEnc, outboundSecretsAAD(id)); derr == nil {
				_ = json.Unmarshal(rawOld, &mergedSec)
			}
		}
		for k, v := range in.Secrets {
			mergedSec[k] = v
		}
		raw, _ := json.Marshal(mergedSec)
		secretsEnc, err = s.keys.Encrypt(crypto.PurposeDBSecrets, raw, outboundSecretsAAD(id))
		if err != nil {
			return nil, nil, err
		}
	}
	nowStr := db.FormatUTC(s.now())

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		UPDATE outbounds
		SET tag = ?, protocol = ?, address = ?, port = ?, source_inbound_id = ?, source_virtual_inbound_id = ?, via_outbound_id = ?,
		    firewall_auto_allow = ?, settings_json = ?, secrets_enc = ?, enabled = ?, updated_at = ?
		WHERE id = ?
	`, in.Tag, in.Protocol, in.Address, in.Port, srcSQL, srcVIDSQL, viaSQL, boolToInt(fwAutoAllow), string(settingsJSON), secretsEnc, boolToInt(enabled), nowStr, id); err != nil {
		return nil, nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM outbound_nodes WHERE outbound_id = ?`, id); err != nil {
		return nil, nil, err
	}
	for _, nid := range in.NodeUUIDs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO outbound_nodes(outbound_id, node_uuid) VALUES(?, ?)`, id, nid); err != nil {
			return nil, nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}

	// Recompute landing inbound firewall if firewall linkage, enabled status, tag, source inbound, or relay nodes changed.
	fwAffected := existing.FirewallAutoAllow != fwAutoAllow ||
		((existing.FirewallAutoAllow || fwAutoAllow) && (existing.Enabled != enabled || existing.Tag != in.Tag || existing.SourceInboundID != src || !sameStringSlice(existing.NodeUUIDs, in.NodeUUIDs)))
	if fwAffected {
		for _, sid := range dedupStrings([]string{existing.SourceInboundID, src}) {
			if sid != "" {
				s.recomputeInboundFirewallByID(ctx, sid)
			}
		}
	}

	var pushNodes []string
	for _, sid := range dedupStrings([]string{src, existing.SourceInboundID}) {
		if sid == "" {
			continue
		}
		if srcInb, serr := s.GetInbound(ctx, sid); serr == nil && srcInb.NodeUUID != "" {
			pushNodes = append(pushNodes, srcInb.NodeUUID)
		}
	}
	pushNodes = dedupStrings(append(pushNodes, append(existing.NodeUUIDs, in.NodeUUIDs...)...))
	pushNodes = dedupStrings(append(pushNodes, s.listDependentOutboundNodes(ctx, id)...))
	for _, nid := range pushNodes {
		_ = s.PushNodeSnapshot(ctx, nid)
	}
	ob, err := s.GetOutbound(ctx, id)
	return ob, nil, err
}

func (s *Service) DeleteOutbound(ctx context.Context, id string) error {
	existing, err := s.GetOutbound(ctx, id)
	if err != nil {
		return err
	}
	// Protect against deleting an outbound that is referenced as via_outbound_id by another outbound.
	var depTag string
	if err := s.db.QueryRowContext(ctx, `SELECT tag FROM outbounds WHERE via_outbound_id = ? LIMIT 1`, id).Scan(&depTag); err == nil && depTag != "" {
		return apierr.Conflict(apierr.CodeConflict,
			fmt.Sprintf("出站「%s」正在被出站「%s」作为前置跳依赖，请先解除链式关联后再删除", existing.Tag, depTag)).
			WithField("via_outbound_id")
	}
	var pushNodes []string
	if existing.SourceInboundID != "" {
		if srcInb, serr := s.GetInbound(ctx, existing.SourceInboundID); serr == nil && srcInb.NodeUUID != "" {
			pushNodes = append(pushNodes, srcInb.NodeUUID)
		}
	}
	pushNodes = dedupStrings(append(pushNodes, existing.NodeUUIDs...))
	if _, err := s.db.ExecContext(ctx, `DELETE FROM outbounds WHERE id = ?`, id); err != nil {
		return err
	}
	// Recompute landing inbound firewall AFTER deleting the outbound so its allow rules
	// (and [deny-others] if no other allowlist remains and not public) are cleanly closed.
	if existing.FirewallAutoAllow && existing.SourceInboundID != "" {
		s.recomputeInboundFirewallByID(ctx, existing.SourceInboundID)
	}
	for _, nid := range pushNodes {
		_ = s.PushNodeSnapshot(ctx, nid)
	}
	return nil
}

// validateOutboundChainDAG checks that following via_outbound_id from startViaID does not
// form a cycle (including referencing selfID), does not reference a disabled or freedom outbound,
// and does not exceed maxOutboundChainDepth hops.
func (s *Service) validateOutboundChainDAG(ctx context.Context, selfID, startViaID string) error {
	visited := make(map[string]struct{})
	if selfID != "" {
		visited[selfID] = struct{}{}
	}
	curID := startViaID
	depth := 1
	for curID != "" {
		if depth > maxOutboundChainDepth {
			return apierr.BadRequest(apierr.CodeValidationFailed,
				fmt.Sprintf("链式出站跳数超过上限（最多支持 %d 跳）", maxOutboundChainDepth)).
				WithField("via_outbound_id")
		}
		if _, dup := visited[curID]; dup {
			return apierr.BadRequest(apierr.CodeValidationFailed,
				"检测到链式出站循环依赖（不能成环或自引）").
				WithField("via_outbound_id")
		}
		visited[curID] = struct{}{}

		var tag, proto string
		var enabled int
		var nextVia sql.NullString
		err := s.db.QueryRowContext(ctx, `SELECT tag, protocol, enabled, via_outbound_id FROM outbounds WHERE id = ?`, curID).
			Scan(&tag, &proto, &enabled, &nextVia)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return apierr.BadRequest(apierr.CodeValidationFailed,
					fmt.Sprintf("引用的前置跳出站 %q 不存在", curID)).
					WithField("via_outbound_id")
			}
			return err
		}
		if strings.EqualFold(proto, "freedom") {
			return apierr.BadRequest(apierr.CodeValidationFailed,
				fmt.Sprintf("前置跳出站「%s」为 freedom 直连，不能作为链式前置跳", tag)).
				WithField("via_outbound_id")
		}
		if enabled != 1 {
			return apierr.BadRequest(apierr.CodeValidationFailed,
				fmt.Sprintf("前置跳出站「%s」当前已禁用，请先启用后再关联", tag)).
				WithField("via_outbound_id")
		}
		if nextVia.Valid && strings.TrimSpace(nextVia.String) != "" {
			curID = strings.TrimSpace(nextVia.String)
			depth++
		} else {
			break
		}
	}
	return nil
}

// listDependentOutboundNodes finds all node UUIDs where downstream outbounds depend on outboundID via via_outbound_id.
func (s *Service) listDependentOutboundNodes(ctx context.Context, outboundID string) []string {
	var nodes []string
	queue := []string{outboundID}
	seen := map[string]struct{}{outboundID: {}}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		rows, err := s.db.QueryContext(ctx, `SELECT id FROM outbounds WHERE via_outbound_id = ?`, cur)
		if err != nil {
			continue
		}
		var children []string
		for rows.Next() {
			var cid string
			if rows.Scan(&cid) == nil && cid != "" {
				if _, ok := seen[cid]; !ok {
					seen[cid] = struct{}{}
					children = append(children, cid)
				}
			}
		}
		_ = rows.Close()
		for _, cid := range children {
			nodes = append(nodes, s.loadOutboundNodes(ctx, cid)...)
			queue = append(queue, cid)
		}
	}
	return dedupStrings(nodes)
}

// buildOutboundRuntimeSpec decrypts secrets & reconciles linked relay settings for a saved outbound ID.
func (s *Service) buildOutboundRuntimeSpec(ctx context.Context, ob *Outbound) wsproto.ProxyOutboundSpec {
	merged := make(map[string]any, len(ob.Settings))
	for k, v := range ob.Settings {
		merged[k] = v
	}
	var secEnc string
	_ = s.db.QueryRowContext(ctx, `SELECT secrets_enc FROM outbounds WHERE id = ?`, ob.ID).Scan(&secEnc)
	if secEnc != "" {
		if raw, derr := s.keys.Decrypt(crypto.PurposeDBSecrets, secEnc, outboundSecretsAAD(ob.ID)); derr == nil {
			var secMap map[string]any
			if json.Unmarshal(raw, &secMap) == nil {
				for k, v := range secMap {
					merged[k] = v
				}
			}
		}
	}
	if ob.SourceInboundID != "" {
		s.reconcileLinkedOutboundRuntimeSettings(ctx, ob.ID, ob.SourceInboundID, ob.Protocol, merged)
	}
	normalizeOutboundProbeSettings(merged)
	return wsproto.ProxyOutboundSpec{
		ID:             ob.ID,
		Tag:            ob.Tag,
		Protocol:       ob.Protocol,
		Address:        ob.Address,
		Port:           ob.Port,
		ViaOutboundTag: ob.ViaOutboundTag,
		Settings:       merged,
	}
}

// resolveOutboundChainSpecs walks via_outbound_id starting from startViaID and returns
// upstream hop specs ordered root-first (so hop[0] has no via_outbound, hop[1] detours via hop[0], etc.).
func (s *Service) resolveOutboundChainSpecs(ctx context.Context, startViaID string) ([]wsproto.ProxyOutboundSpec, string, error) {
	if strings.TrimSpace(startViaID) == "" {
		return nil, "", nil
	}
	var rev []wsproto.ProxyOutboundSpec
	seen := make(map[string]struct{})
	curID := strings.TrimSpace(startViaID)
	directViaTag := ""
	for curID != "" {
		if _, dup := seen[curID]; dup || len(rev) >= maxOutboundChainDepth {
			return nil, "", apierr.BadRequest(apierr.CodeValidationFailed, "invalid or cyclic via_outbound chain")
		}
		seen[curID] = struct{}{}
		ob, err := s.GetOutbound(ctx, curID)
		if err != nil {
			return nil, "", err
		}
		if directViaTag == "" {
			directViaTag = ob.Tag
		}
		rev = append(rev, s.buildOutboundRuntimeSpec(ctx, ob))
		curID = strings.TrimSpace(ob.ViaOutboundID)
	}
	// Reverse to root-first order.
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev, directViaTag, nil
}

// BuildOutboundFromInbound constructs an OutboundInput one-click draft from an existing inbound
// (supporting both managed landing inbounds and external unmanaged inbounds).
func (s *Service) BuildOutboundFromInbound(ctx context.Context, inboundID string) (*OutboundInput, error) {
	inb, err := s.GetInbound(ctx, inboundID)
	if err != nil {
		return nil, err
	}
	var host string
	if inb.SourceType == InboundSourceExternal {
		host = inb.PublicHost
	} else {
		srv, err := s.loadServer(ctx, inb.NodeUUID)
		if err != nil {
			return nil, err
		}
		host = srv.IPv4
		if inb.Stack == "ipv6" && srv.IPv6 != "" {
			host = srv.IPv6
		} else if host == "" {
			host = srv.IPv6
		}
		if inb.ShareStrategy == "other" && inb.PublicHost != "" {
			host = inb.PublicHost
		} else if inb.ShareStrategy == "listen" && isConcreteListenAddress(inb.Listen) {
			host = strings.TrimSpace(inb.Listen)
		} else if inb.Settings.TLSDomain != "" {
			host = inb.Settings.TLSDomain
		}
	}
	port := inb.Port
	if inb.PublicPort > 0 {
		port = inb.PublicPort
	}

	settings := map[string]any{
		"transport": inb.Transport,
		"security":  inb.Security,
	}
	if inb.Flow != "" {
		settings["flow"] = inb.Flow
	}
	if inb.Settings.SNI != "" {
		settings["sni"] = inb.Settings.SNI
	}
	if inb.Settings.ALPN != "" {
		settings["alpn"] = inb.Settings.ALPN
	}
	if inb.Security == "reality" {
		settings["reality_public_key"] = inb.Settings.RealityPublicKey
		settings["reality_short_id"] = inb.Settings.RealityShortID
		settings["fingerprint"] = inb.Settings.Fingerprint
	}
	if inb.Protocol == "shadowsocks" {
		settings["method"] = inb.Settings.SSMethod
		settings["ss_method"] = inb.Settings.SSMethod
	}
	if inb.Protocol == "hysteria2" {
		if inb.Settings.ObfsType != "" {
			settings["obfs_type"] = inb.Settings.ObfsType
		}
		if inb.Settings.ObfsPassword != "" {
			settings["obfs_password"] = inb.Settings.ObfsPassword
		}
		if inb.Settings.UpMbps > 0 {
			settings["up_mbps"] = inb.Settings.UpMbps
		}
		if inb.Settings.DownMbps > 0 {
			settings["down_mbps"] = inb.Settings.DownMbps
		}
	}
	if inb.Protocol == "tuic" && inb.Settings.CongestionControl != "" {
		settings["congestion_control"] = inb.Settings.CongestionControl
	}
	switch inb.Transport {
	case "ws":
		settings["ws_path"] = inb.Settings.WSPath
		settings["ws_host"] = inb.Settings.WSHost
	case "grpc":
		settings["grpc_service"] = inb.Settings.GRPCService
	case "httpupgrade", "xhttp":
		settings["http_path"] = inb.Settings.HTTPPath
		settings["http_host"] = inb.Settings.HTTPHost
		if inb.Settings.HTTPMode != "" {
			settings["http_mode"] = inb.Settings.HTTPMode
		}
	}

	secrets := map[string]any{}
	var ssServerKey string
	var secEnc string
	if err := s.db.QueryRowContext(ctx, `SELECT secrets_enc FROM inbounds WHERE id = ?`, inboundID).Scan(&secEnc); err == nil && secEnc != "" {
		if inbSec, derr := s.decryptInboundSecrets(inboundID, secEnc); derr == nil {
			if inb.SourceType == InboundSourceExternal {
				if inbSec.ExternalUUID != "" {
					secrets["uuid"] = inbSec.ExternalUUID
				}
				if inbSec.ExternalPassword != "" {
					secrets["password"] = inbSec.ExternalPassword
				}
				if inbSec.ExternalUsername != "" {
					secrets["username"] = inbSec.ExternalUsername
				}
			} else {
				if inbSec.SSServerKey != "" {
					ssServerKey = inbSec.SSServerKey
					secrets["password"] = inbSec.SSServerKey
					secrets["server_key"] = inbSec.SSServerKey
				}
				if len(inbSec.Accounts) > 0 {
					secrets["username"] = inbSec.Accounts[0].User
					secrets["password"] = inbSec.Accounts[0].Pass
				}
			}
		}
	}
	if inb.SourceType == InboundSourceExternal {
		if inb.Settings.Insecure {
			settings["insecure"] = true
		}
		return &OutboundInput{
			Tag:      inb.Name,
			Protocol: inb.Protocol,
			Address:  host,
			Port:     port,
			Settings: settings,
			Secrets:  secrets,
		}, nil
	}
	// Resolve an active authorized user credential from user_inbound_credentials so
	// both inbound self-check (204 end-to-end probe) and one-click outbound import work for all 9 protocols.
	if creds, cerr := s.compileInboundCredentials(ctx, inboundID, inb.Protocol); cerr == nil && len(creds) > 0 {
		c := creds[0]
		switch inb.Protocol {
		case "vless", "vmess":
			if c.UUID != "" {
				secrets["uuid"] = c.UUID
			}
		case "trojan", "anytls", "hysteria2":
			if c.Password != "" {
				secrets["password"] = c.Password
			}
		case "tuic":
			if c.UUID != "" {
				secrets["uuid"] = c.UUID
			}
			if c.Password != "" {
				secrets["password"] = c.Password
			}
		case "shadowsocks":
			if c.Password != "" {
				if ssServerKey != "" && strings.HasPrefix(strings.ToLower(inb.Settings.SSMethod), "2022-") {
					secrets["password"] = ssServerKey + ":" + c.Password
				} else {
					secrets["password"] = c.Password
				}
			}
		case "http", "socks":
			if _, hasUser := secrets["username"]; !hasUser && c.AuthUser != "" {
				secrets["username"] = c.AuthUser
				secrets["password"] = c.Password
			}
		}
	}

	return &OutboundInput{
		Tag:             inb.Name,
		Protocol:        inb.Protocol,
		Address:         host,
		Port:            port,
		SourceInboundID: inb.ID,
		Settings:        settings,
		Secrets:         secrets,
	}, nil
}

// ProbeOutbound runs parallel multi-node proxy.outbound.probe RPCs supporting BOTH saved outbounds
// and unsaved draft specs ("probe before save", Spec Section 7.2).
func (s *Service) ProbeOutbound(ctx context.Context, req OutboundProbeRequest) ([]OutboundProbeNodeResult, error) {
	var spec wsproto.ProxyOutboundSpec
	var chain []wsproto.ProxyOutboundSpec
	var targetNodes []string

	if req.OutboundID != "" && req.Draft == nil {
		ob, err := s.GetOutbound(ctx, req.OutboundID)
		if err != nil {
			return nil, err
		}
		spec = s.buildOutboundRuntimeSpec(ctx, ob)
		if ob.ViaOutboundID != "" {
			var viaTag string
			chain, viaTag, err = s.resolveOutboundChainSpecs(ctx, ob.ViaOutboundID)
			if err != nil {
				return nil, err
			}
			spec.ViaOutboundTag = viaTag
		}
		targetNodes = ob.NodeUUIDs
	} else if req.Draft != nil {
		d := req.Draft
		merged := make(map[string]any)
		var fallbackProto, fallbackTag, fallbackAddr, fallbackViaID string
		var fallbackPort int
		var fallbackNodes []string
		// When editing an existing saved outbound, merge its stored encrypted secrets as base
		// so "probe before save" works even when the password/UUID input is left blank.
		if req.OutboundID != "" {
			if ob, err := s.GetOutbound(ctx, req.OutboundID); err == nil {
				fallbackProto = ob.Protocol
				fallbackTag = ob.Tag
				fallbackAddr = ob.Address
				fallbackPort = ob.Port
				fallbackViaID = ob.ViaOutboundID
				fallbackNodes = ob.NodeUUIDs
				for k, v := range ob.Settings {
					merged[k] = v
				}
				var secEnc string
				_ = s.db.QueryRowContext(ctx, `SELECT secrets_enc FROM outbounds WHERE id = ?`, ob.ID).Scan(&secEnc)
				if secEnc != "" {
					if raw, derr := s.keys.Decrypt(crypto.PurposeDBSecrets, secEnc, outboundSecretsAAD(ob.ID)); derr == nil {
						var secMap map[string]any
						if json.Unmarshal(raw, &secMap) == nil {
							for k, v := range secMap {
								merged[k] = v
							}
						}
					}
				}
				if ob.SourceInboundID != "" {
					s.reconcileLinkedOutboundRuntimeSettings(ctx, ob.ID, ob.SourceInboundID, ob.Protocol, merged)
				}
			}
		}
		proto := strings.ToLower(strings.TrimSpace(d.Protocol))
		if proto == "" {
			proto = fallbackProto
		}
		if _, ok := allowedOutboundProtocolSet[proto]; !ok {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("unsupported protocol %q", proto)).
				WithField("draft.protocol").WithAllowedValues(allowedOutboundProtocols...)
		}
		for k, v := range d.Settings {
			merged[k] = v
		}
		for k, v := range d.Secrets {
			if str, ok := v.(string); ok && strings.TrimSpace(str) == "" {
				continue
			}
			merged[k] = v
		}
		normalizeOutboundProbeSettings(merged)
		if d.SourceInboundID != "" && req.OutboundID == "" {
			needsUUID := proto == "vless" || proto == "vmess" || proto == "tuic"
			needsPass := proto == "trojan" || proto == "anytls" || proto == "hysteria2" || proto == "tuic"
			missingUUID := needsUUID && outboundStringVal(merged, "uuid") == ""
			missingPass := needsPass && outboundStringVal(merged, "password") == ""
			if missingUUID || missingPass {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed,
					"该入站尚未授权给任何活跃用户，无法建立端到端代理自检连接，请先在「用户管理」中授权至少 1 位用户后再自检").
					WithField("source_inbound_id")
			}
		}
		addr := strings.TrimSpace(d.Address)
		if addr == "" {
			addr = fallbackAddr
		}
		port := d.Port
		if port == 0 {
			port = fallbackPort
		}
		tag := d.Tag
		if tag == "" {
			tag = fallbackTag
		}
		specID := "draft"
		if req.OutboundID != "" {
			specID = req.OutboundID
		}
		viaID := fallbackViaID
		if d.ViaOutboundID != nil {
			viaID = strings.TrimSpace(*d.ViaOutboundID)
		}
		viaTag := ""
		if viaID != "" {
			if err := s.validateOutboundChainDAG(ctx, req.OutboundID, viaID); err != nil {
				return nil, err
			}
			var cerr error
			chain, viaTag, cerr = s.resolveOutboundChainSpecs(ctx, viaID)
			if cerr != nil {
				return nil, cerr
			}
		}
		spec = wsproto.ProxyOutboundSpec{
			ID:             specID,
			Tag:            tag,
			Protocol:       proto,
			Address:        addr,
			Port:           port,
			ViaOutboundTag: viaTag,
			Settings:       merged,
		}
		targetNodes = d.NodeUUIDs
		if len(targetNodes) == 0 {
			targetNodes = fallbackNodes
		}
	} else {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "either outbound_id or draft is required")
	}

	if len(req.NodeUUIDs) > 0 {
		targetNodes = req.NodeUUIDs
	}
	targetNodes = dedupStrings(targetNodes)
	if len(targetNodes) == 0 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "at least one node_uuid is required to run probe").WithField("node_uuids")
	}

	testURL := strings.TrimSpace(req.TestURL)
	if testURL == "" {
		testURL = "https://www.gstatic.com/generate_204"
	}
	timeoutSec := req.TimeoutSec
	if timeoutSec <= 0 || timeoutSec > 30 {
		timeoutSec = 8
	}

	results := make([]OutboundProbeNodeResult, len(targetNodes))
	var wg sync.WaitGroup
	for i, nid := range targetNodes {
		wg.Add(1)
		go func(idx int, nodeUUID string) {
			defer wg.Done()
			nodeName := nodeUUID
			if srv, err := s.loadServer(ctx, nodeUUID); err == nil {
				nodeName = srv.Name
			}
			if s.hub == nil || !s.isNodeOnline(nodeUUID) {
				results[idx] = OutboundProbeNodeResult{
					NodeUUID:      nodeUUID,
					NodeName:      nodeName,
					OK:            false,
					ErrorCategory: wsproto.ProbeErrAgentOffline,
					ErrorDetail:   "target agent is offline",
				}
				return
			}
			rpcCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec+3)*time.Second)
			defer cancel()
			respFrame, err := s.hub.CallRPC(rpcCtx, nodeUUID, wsproto.TypeProxyOutboundProbe, wsproto.ProxyOutboundProbeRequest{
				Outbound:   spec,
				Chain:      chain,
				TestURL:    testURL,
				TimeoutSec: timeoutSec,
			})
			if err != nil {
				cat := wsproto.ProbeErrHTTPTimeout
				if apiErr, ok := err.(*apierr.Error); ok && apiErr.Code == apierr.CodeAgentOffline {
					cat = wsproto.ProbeErrAgentOffline
				}
				results[idx] = OutboundProbeNodeResult{
					NodeUUID:      nodeUUID,
					NodeName:      nodeName,
					OK:            false,
					ErrorCategory: cat,
					ErrorDetail:   err.Error(),
				}
				return
			}
			var pr wsproto.ProxyOutboundProbeResponse
			if err := respFrame.DecodePayload(&pr); err != nil {
				results[idx] = OutboundProbeNodeResult{
					NodeUUID:      nodeUUID,
					NodeName:      nodeName,
					OK:            false,
					ErrorCategory: wsproto.ProbeErrHTTPTimeout,
					ErrorDetail:   err.Error(),
				}
				return
			}
			results[idx] = OutboundProbeNodeResult{
				NodeUUID:      nodeUUID,
				NodeName:      nodeName,
				OK:            pr.OK,
				TCPRTTMs:      pr.TCPRTTMs,
				HTTPRTTMs:     pr.HTTPRTTMs,
				EgressIP:      pr.EgressIP,
				ErrorCategory: pr.ErrorCategory,
				ErrorDetail:   pr.ErrorDetail,
			}
		}(i, nid)
	}
	wg.Wait()
	return results, nil
}

func normalizeOutboundProbeSettings(merged map[string]any) {
	if merged == nil {
		return
	}
	if _, hasMethod := merged["method"]; !hasMethod {
		if sm, ok := merged["ss_method"]; ok && sm != "" {
			merged["method"] = sm
		}
	}
	if _, hasPassword := merged["password"]; !hasPassword {
		if sk, ok := merged["server_key"]; ok && sk != "" {
			merged["password"] = sk
		}
	}
}

func isConcreteListenAddress(listen string) bool {
	l := strings.TrimSpace(listen)
	if l == "" || l == "*" || l == "0.0.0.0" || l == "::" || strings.Contains(l, ",") {
		return false
	}
	return true
}

var inboundManagedOutboundSettingKeys = []string{
	"transport", "security", "flow", "sni", "alpn",
	"reality_public_key", "reality_short_id", "fingerprint",
	"method", "ss_method",
	"obfs_type", "obfs_password", "up_mbps", "down_mbps",
	"congestion_control",
	"ws_path", "ws_host", "grpc_service",
	"http_path", "http_host", "http_mode",
}

func outboundStringVal(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(fmt.Sprintf("%v", v))
}

func (s *Service) loadInboundSSServerKey(ctx context.Context, inboundID string) string {
	var secEnc string
	_ = s.db.QueryRowContext(ctx, `SELECT secrets_enc FROM inbounds WHERE id = ?`, inboundID).Scan(&secEnc)
	if secEnc == "" {
		return ""
	}
	sec, err := s.decryptInboundSecrets(inboundID, secEnc)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(sec.SSServerKey)
}

func isRelayManagedSecrets(m map[string]any) bool {
	if m == nil {
		return false
	}
	v, ok := m["relay_managed"]
	if !ok || v == nil {
		return false
	}
	if b, ok := v.(bool); ok {
		return b
	}
	return false
}

func validSS2022KeyForMethod(key, method string) bool {
	want := ss2022KeyByteLen(method)
	if want == 0 || strings.TrimSpace(key) == "" {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key))
	if err != nil {
		return false
	}
	return len(raw) == want
}

// buildDedicatedRelaySecrets constructs or preserves an outbound's own system-managed
// internal relay credential (NEVER borrowing any regular proxy_users credential).
// Because this credential is injected into the landing inbound as __relay:<outbound_id>,
// relayed traffic is completely decoupled from user lifecycle/quotas and exempt from double-counting.
func buildDedicatedRelaySecrets(
	protocol, ssMethod, ssServerKey, outboundID string,
	curSecrets map[string]any,
	reset bool,
) map[string]any {
	proto := strings.ToLower(strings.TrimSpace(protocol))
	keepExisting := !reset && isRelayManagedSecrets(curSecrets)
	next := map[string]any{
		"relay_managed": true,
	}

	switch proto {
	case "shadowsocks":
		isSS2022 := strings.HasPrefix(strings.ToLower(strings.TrimSpace(ssMethod)), "2022-")
		if isSS2022 {
			if ssServerKey != "" {
				next["server_key"] = ssServerKey
			}
			relayUserKey := ""
			if keepExisting {
				cand := outboundStringVal(curSecrets, "relay_user_key")
				if validSS2022KeyForMethod(cand, ssMethod) {
					relayUserKey = cand
				}
			}
			if relayUserKey == "" {
				_, generated, err := generateRandomCredentialForProtocol("shadowsocks", ssMethod)
				if err == nil {
					relayUserKey = generated
				}
			}
			if relayUserKey != "" {
				next["relay_user_key"] = relayUserKey
				if ssServerKey != "" {
					next["password"] = ssServerKey + ":" + relayUserKey
				} else {
					next["password"] = relayUserKey
				}
			} else if ssServerKey != "" {
				next["password"] = ssServerKey
			}
		} else {
			pass := ""
			if keepExisting {
				pass = outboundStringVal(curSecrets, "password")
			}
			if pass == "" {
				_, generated, err := generateRandomCredentialForProtocol("shadowsocks", ssMethod)
				if err == nil {
					pass = generated
				}
			}
			if pass != "" {
				next["password"] = pass
			}
		}

	case "vless", "vmess":
		uid := ""
		if keepExisting {
			uid = outboundStringVal(curSecrets, "uuid")
		}
		if uid == "" {
			if generated, _, err := generateRandomCredentialForProtocol(proto, ""); err == nil {
				uid = generated
			}
		}
		if uid != "" {
			next["uuid"] = uid
		}

	case "trojan", "anytls", "hysteria2":
		pass := ""
		if keepExisting {
			pass = outboundStringVal(curSecrets, "password")
		}
		if pass == "" {
			if _, generated, err := generateRandomCredentialForProtocol(proto, ""); err == nil {
				pass = generated
			}
		}
		if pass != "" {
			next["password"] = pass
		}

	case "tuic":
		uid := ""
		pass := ""
		if keepExisting {
			uid = outboundStringVal(curSecrets, "uuid")
			pass = outboundStringVal(curSecrets, "password")
		}
		if uid == "" || pass == "" {
			if genUID, genPass, err := generateRandomCredentialForProtocol("tuic", ""); err == nil {
				if uid == "" {
					uid = genUID
				}
				if pass == "" {
					pass = genPass
				}
			}
		}
		if uid != "" {
			next["uuid"] = uid
		}
		if pass != "" {
			next["password"] = pass
		}

	case "http", "socks":
		next["username"] = wsproto.InternalRelayAuthUser(outboundID)
		pass := ""
		if keepExisting {
			pass = outboundStringVal(curSecrets, "password")
		}
		if pass == "" {
			if _, generated, err := generateRandomCredentialForProtocol(proto, ""); err == nil {
				pass = generated
			}
		}
		if pass != "" {
			next["password"] = pass
		}
	}
	return next
}

func relaySecretsToInboundCredential(protocol, ssMethod, outboundID string, secrets map[string]any) (wsproto.ExplicitCredential, bool) {
	authUser := wsproto.InternalRelayAuthUser(outboundID)
	proto := strings.ToLower(strings.TrimSpace(protocol))
	switch proto {
	case "shadowsocks":
		isSS2022 := strings.HasPrefix(strings.ToLower(strings.TrimSpace(ssMethod)), "2022-")
		if isSS2022 {
			rk := outboundStringVal(secrets, "relay_user_key")
			if rk == "" {
				return wsproto.ExplicitCredential{}, false
			}
			return wsproto.ExplicitCredential{
				AuthUser: authUser,
				Password: rk,
			}, true
		}
		pw := outboundStringVal(secrets, "password")
		if pw == "" {
			return wsproto.ExplicitCredential{}, false
		}
		return wsproto.ExplicitCredential{
			AuthUser: authUser,
			Password: pw,
		}, true

	case "vless", "vmess":
		uid := outboundStringVal(secrets, "uuid")
		if uid == "" {
			return wsproto.ExplicitCredential{}, false
		}
		return wsproto.ExplicitCredential{
			AuthUser: authUser,
			UUID:     uid,
		}, true

	case "tuic":
		uid := outboundStringVal(secrets, "uuid")
		pw := outboundStringVal(secrets, "password")
		if uid == "" || pw == "" {
			return wsproto.ExplicitCredential{}, false
		}
		return wsproto.ExplicitCredential{
			AuthUser: authUser,
			UUID:     uid,
			Password: pw,
		}, true

	case "trojan", "anytls", "hysteria2", "http", "socks":
		pw := outboundStringVal(secrets, "password")
		if pw == "" {
			return wsproto.ExplicitCredential{}, false
		}
		return wsproto.ExplicitCredential{
			AuthUser: authUser,
			Password: pw,
		}, true
	}
	return wsproto.ExplicitCredential{}, false
}

// hydrateLinkedOutboundSecrets generates a dedicated internal relay credential for a newly
// created linked outbound so it never borrows any regular user's credential.
func (s *Service) hydrateLinkedOutboundSecrets(ctx context.Context, outboundID, sourceInboundID string, in *OutboundInput) {
	srcInb, err := s.GetInbound(ctx, sourceInboundID)
	if err != nil || srcInb == nil || !strings.EqualFold(srcInb.Protocol, in.Protocol) {
		return
	}
	ssServerKey := s.loadInboundSSServerKey(ctx, sourceInboundID)
	in.Secrets = buildDedicatedRelaySecrets(in.Protocol, srcInb.Settings.SSMethod, ssServerKey, outboundID, in.Secrets, false)
}

// ensureLinkedOutboundRelaySecretsInDB loads, upgrades (if pre-Method-1 legacy), persists,
// and returns the dedicated internal relay secrets + landing-inbound ExplicitCredential for outboundID.
func (s *Service) ensureLinkedOutboundRelaySecretsInDB(ctx context.Context, outboundID, sourceInboundID string) (map[string]any, wsproto.ExplicitCredential, bool) {
	outboundID = strings.TrimSpace(outboundID)
	sourceInboundID = strings.TrimSpace(sourceInboundID)
	if outboundID == "" || sourceInboundID == "" {
		return nil, wsproto.ExplicitCredential{}, false
	}
	var obProto, secEnc string
	if err := s.db.QueryRowContext(ctx, `SELECT protocol, secrets_enc FROM outbounds WHERE id = ?`, outboundID).
		Scan(&obProto, &secEnc); err != nil {
		return nil, wsproto.ExplicitCredential{}, false
	}
	if strings.EqualFold(obProto, "freedom") {
		return nil, wsproto.ExplicitCredential{}, false
	}
	srcInb, err := s.GetInbound(ctx, sourceInboundID)
	if err != nil || srcInb == nil || !strings.EqualFold(srcInb.Protocol, obProto) {
		return nil, wsproto.ExplicitCredential{}, false
	}
	curSec := make(map[string]any)
	if secEnc != "" {
		if raw, derr := s.keys.Decrypt(crypto.PurposeDBSecrets, secEnc, outboundSecretsAAD(outboundID)); derr == nil {
			_ = json.Unmarshal(raw, &curSec)
		}
	}
	ssServerKey := s.loadInboundSSServerKey(ctx, sourceInboundID)
	nextSec := buildDedicatedRelaySecrets(obProto, srcInb.Settings.SSMethod, ssServerKey, outboundID, curSec, false)

	curCanon, _ := json.Marshal(curSec)
	nextCanon, _ := json.Marshal(nextSec)
	if string(curCanon) != string(nextCanon) {
		if enc, eerr := s.keys.Encrypt(crypto.PurposeDBSecrets, nextCanon, outboundSecretsAAD(outboundID)); eerr == nil {
			_, _ = s.db.ExecContext(ctx, `UPDATE outbounds SET secrets_enc = ? WHERE id = ?`, enc, outboundID)
		}
	}
	cred, ok := relaySecretsToInboundCredential(obProto, srcInb.Settings.SSMethod, outboundID, nextSec)
	return nextSec, cred, ok
}

// compileLinkedRelayCredentialsForInbound returns system-managed __relay:<outbound_id> credentials
// for all enabled outbounds referencing inboundID via source_inbound_id.
func (s *Service) compileLinkedRelayCredentialsForInbound(ctx context.Context, inboundID string) []wsproto.ExplicitCredential {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, source_virtual_inbound_id FROM outbounds
		WHERE source_inbound_id = ? AND enabled = 1
		ORDER BY created_at ASC, id ASC
	`, inboundID)
	if err != nil {
		return nil
	}
	type linkedObRow struct {
		id  string
		vid sql.NullInt64
	}
	var obRows []linkedObRow
	for rows.Next() {
		var r linkedObRow
		if rows.Scan(&r.id, &r.vid) == nil && r.id != "" {
			obRows = append(obRows, r)
		}
	}
	_ = rows.Close()
	if len(obRows) == 0 {
		return nil
	}
	creds := make([]wsproto.ExplicitCredential, 0, len(obRows))
	for _, r := range obRows {
		if _, cred, ok := s.ensureLinkedOutboundRelaySecretsInDB(ctx, r.id, inboundID); ok {
			if r.vid.Valid {
				cred.VirtualInboundID = strconv.FormatInt(r.vid.Int64, 10)
			}
			creds = append(creds, cred)
		}
	}
	return creds
}

// reconcileLinkedOutboundRuntimeSettings ensures a linked outbound's compiled runtime settings
// carry its dedicated internal relay credential (auto-upgrading legacy records in place).
func (s *Service) reconcileLinkedOutboundRuntimeSettings(ctx context.Context, outboundID, sourceInboundID, outboundProto string, merged map[string]any) {
	if strings.TrimSpace(sourceInboundID) == "" || merged == nil || strings.EqualFold(outboundProto, "freedom") {
		return
	}
	nextSec, _, ok := s.ensureLinkedOutboundRelaySecretsInDB(ctx, outboundID, sourceInboundID)
	if !ok {
		return
	}
	for _, k := range []string{"uuid", "password", "server_key", "username"} {
		if v, exists := nextSec[k]; exists {
			merged[k] = v
		} else {
			delete(merged, k)
		}
	}
}

// listLinkedOutboundNodesForInbound returns deduplicated node UUIDs bound to outbounds importing inboundID.
func (s *Service) listLinkedOutboundNodesForInbound(ctx context.Context, inboundID string) []string {
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT onode.node_uuid
		FROM outbounds o
		JOIN outbound_nodes onode ON onode.outbound_id = o.id
		WHERE o.source_inbound_id = ?
	`, inboundID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var nodes []string
	for rows.Next() {
		var nid string
		if rows.Scan(&nid) == nil && nid != "" {
			nodes = append(nodes, nid)
		}
	}
	return dedupStrings(nodes)
}

// syncLinkedOutboundsForInbound synchronizes all outbounds linked via source_inbound_id = inboundID
// with the source inbound's latest node IP/public host, port, protocol, transport/security/method settings,
// and active credentials (including SS-2022 single-user <-> multi-user EIH password updates).
// Returns the deduplicated list of node UUIDs whose snapshots need to be pushed.
func (s *Service) syncLinkedOutboundsForInbound(ctx context.Context, inboundID string) []string {
	inboundID = strings.TrimSpace(inboundID)
	if inboundID == "" {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, protocol, address, port, settings_json, secrets_enc
		FROM outbounds
		WHERE source_inbound_id = ?
	`, inboundID)
	if err != nil {
		return nil
	}
	type linkedRow struct {
		id           string
		protocol     string
		address      string
		port         int
		settingsJSON string
		secretsEnc   string
	}
	var linked []linkedRow
	for rows.Next() {
		var r linkedRow
		if rows.Scan(&r.id, &r.protocol, &r.address, &r.port, &r.settingsJSON, &r.secretsEnc) == nil {
			linked = append(linked, r)
		}
	}
	_ = rows.Close()
	if len(linked) == 0 {
		return nil
	}

	draft, err := s.BuildOutboundFromInbound(ctx, inboundID)
	if err != nil || draft == nil {
		return nil
	}
	ssMethod := outboundStringVal(draft.Settings, "method")
	if ssMethod == "" {
		ssMethod = outboundStringVal(draft.Settings, "ss_method")
	}
	ssServerKey := outboundStringVal(draft.Secrets, "server_key")
	nowStr := db.FormatUTC(s.now())

	var affectedNodes []string
	for _, ob := range linked {
		curSettings := make(map[string]any)
		_ = json.Unmarshal([]byte(ob.settingsJSON), &curSettings)

		nextSettings := make(map[string]any, len(curSettings)+len(draft.Settings))
		for k, v := range curSettings {
			nextSettings[k] = v
		}
		for _, k := range inboundManagedOutboundSettingKeys {
			delete(nextSettings, k)
		}
		for k, v := range draft.Settings {
			nextSettings[k] = v
		}

		curSecrets := make(map[string]any)
		if ob.secretsEnc != "" {
			if raw, derr := s.keys.Decrypt(crypto.PurposeDBSecrets, ob.secretsEnc, outboundSecretsAAD(ob.id)); derr == nil {
				_ = json.Unmarshal(raw, &curSecrets)
			}
		}
		protocolChanged := !strings.EqualFold(ob.protocol, draft.Protocol)
		nextSecrets := buildDedicatedRelaySecrets(draft.Protocol, ssMethod, ssServerKey, ob.id, curSecrets, protocolChanged)

		curSettingsCanon, _ := json.Marshal(curSettings)
		nextSettingsCanon, _ := json.Marshal(nextSettings)
		curSecretsCanon, _ := json.Marshal(curSecrets)
		nextSecretsCanon, _ := json.Marshal(nextSecrets)

		changed := protocolChanged ||
			ob.address != draft.Address ||
			ob.port != draft.Port ||
			string(curSettingsCanon) != string(nextSettingsCanon) ||
			string(curSecretsCanon) != string(nextSecretsCanon)
		if !changed {
			continue
		}

		nextSecretsEnc := ""
		if len(nextSecrets) > 0 {
			enc, eerr := s.keys.Encrypt(crypto.PurposeDBSecrets, nextSecretsCanon, outboundSecretsAAD(ob.id))
			if eerr != nil {
				continue
			}
			nextSecretsEnc = enc
		}
		if _, uerr := s.db.ExecContext(ctx, `
			UPDATE outbounds
			SET protocol = ?, address = ?, port = ?, settings_json = ?, secrets_enc = ?, updated_at = ?
			WHERE id = ?
		`, draft.Protocol, draft.Address, draft.Port, string(nextSettingsCanon), nextSecretsEnc, nowStr, ob.id); uerr != nil {
			continue
		}
		affectedNodes = append(affectedNodes, s.loadOutboundNodes(ctx, ob.id)...)
	}
	return dedupStrings(affectedNodes)
}
