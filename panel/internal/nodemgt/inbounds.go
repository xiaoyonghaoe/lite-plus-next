package nodemgt

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// VirtualInbound represents a logical virtual inbound under a physical inbound.
// Supports arbitrary Chinese names and in-place rename without disconnect.
type VirtualInbound struct {
	ID        int64  `json:"id"`
	InboundID string `json:"inbound_id"`
	Name      string `json:"name"`
	CreatedAt string `json:"created_at"`
}

// Inbound represents a proxy inbound with its virtual inbounds and redacted secrets status.
type Inbound struct {
	ID                 string           `json:"id"`
	NodeUUID           string           `json:"node_uuid"`
	Name               string           `json:"name"`
	Enabled            bool             `json:"enabled"`
	SortIndex          int              `json:"sort_index"`
	Protocol           string           `json:"protocol"`
	Core               string           `json:"core"`
	Listen             string           `json:"listen"`
	Stack              string           `json:"stack"`
	Port               int              `json:"port"`
	Transport          string           `json:"transport"`
	Security           string           `json:"security"`
	CertID             string           `json:"cert_id,omitempty"`
	Flow               string           `json:"flow,omitempty"`
	ShareStrategy      string           `json:"share_strategy"`
	PublicHost         string           `json:"public_host,omitempty"`
	PublicPort         int              `json:"public_port,omitempty"`
	FirewallAllow      bool             `json:"firewall_allow"`
	FirewallAllowNodes []string         `json:"firewall_allow_nodes"`
	MaxConnsPerIP      int              `json:"max_conns_per_ip"`
	Settings           InboundSettings  `json:"settings"`
	VirtualInbounds    []VirtualInbound `json:"virtual_inbounds"`
	AccountsCount      int              `json:"accounts_count,omitempty"`
	HasSSServerKey     bool             `json:"has_ss_server_key,omitempty"`
	RealityPublicKey   string           `json:"reality_public_key,omitempty"`
	SyncStatus         string           `json:"sync_status,omitempty"`
	SyncDetail         string           `json:"sync_detail,omitempty"`
	SyncedAt           string           `json:"synced_at,omitempty"`
	CreatedAt          string           `json:"created_at"`
	UpdatedAt          string           `json:"updated_at"`
}

// InboundInput is used for creating and updating physical inbounds.
type InboundInput struct {
	NodeUUID           string          `json:"node_uuid"`
	Name               string          `json:"name"`
	Enabled            *bool           `json:"enabled,omitempty"`
	SortIndex          *int            `json:"sort_index,omitempty"`
	Protocol           string          `json:"protocol"`
	Core               string          `json:"core,omitempty"`
	Listen             string          `json:"listen,omitempty"`
	Stack              string          `json:"stack,omitempty"`
	Port               int             `json:"port"`
	Transport          string          `json:"transport,omitempty"`
	Security           string          `json:"security,omitempty"`
	CertID             string          `json:"cert_id,omitempty"`
	Flow               *string         `json:"flow,omitempty"`
	ShareStrategy      string          `json:"share_strategy,omitempty"`
	PublicHost         string          `json:"public_host,omitempty"`
	PublicPort         int             `json:"public_port,omitempty"`
	FirewallAllow      *bool           `json:"firewall_allow,omitempty"` // tri-state: nil=keep, true=enable/sync, false=unlink
	FirewallAllowNodes []string        `json:"firewall_allow_nodes,omitempty"`
	MaxConnsPerIP      *int            `json:"max_conns_per_ip,omitempty"`
	Settings           InboundSettings `json:"settings"`
	SSServerKey        string          `json:"ss_server_key,omitempty"` // optional custom SS-2022 server key (base64 16B/32B)
	Accounts           []StaticAccount `json:"accounts,omitempty"`      // optional static accounts for http/socks (nil preserves existing on edit)
	DryRun             bool            `json:"dry_run,omitempty"`
}

func inboundSecretsAAD(inboundID string) []byte {
	return []byte("inbounds:secrets:" + inboundID)
}

func (s *Service) encryptInboundSecrets(inboundID string, sec InboundSecrets) (string, error) {
	raw, err := json.Marshal(sec)
	if err != nil {
		return "", err
	}
	return s.keys.Encrypt(crypto.PurposeDBSecrets, raw, inboundSecretsAAD(inboundID))
}

func (s *Service) decryptInboundSecrets(inboundID, enc string) (InboundSecrets, error) {
	var sec InboundSecrets
	if enc == "" {
		return sec, nil
	}
	raw, err := s.keys.Decrypt(crypto.PurposeDBSecrets, enc, inboundSecretsAAD(inboundID))
	if err != nil {
		return sec, err
	}
	if err := json.Unmarshal(raw, &sec); err != nil {
		return sec, err
	}
	return sec, nil
}

// ListInbounds lists physical inbounds (optionally filtered by node_uuid or protocol) ordered by sort_index.
func (s *Service) ListInbounds(ctx context.Context, nodeUUID, protocol string) ([]Inbound, error) {
	var where []string
	var args []any
	if strings.TrimSpace(nodeUUID) != "" {
		where = append(where, "node_uuid = ?")
		args = append(args, strings.TrimSpace(nodeUUID))
	}
	if strings.TrimSpace(protocol) != "" {
		where = append(where, "protocol = ?")
		args = append(args, strings.ToLower(strings.TrimSpace(protocol)))
	}
	q := `
		SELECT id, node_uuid, name, enabled, sort_index, protocol, core, listen, stack, port,
		       transport, security, cert_id, flow, share_strategy, public_host, public_port,
		       firewall_allow, firewall_allow_nodes_json, max_conns_per_ip, settings_json, secrets_enc, created_at, updated_at
		FROM inbounds`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY sort_index ASC, created_at ASC"

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list inbounds: %w", err)
	}
	defer rows.Close()

	out := make([]Inbound, 0)
	for rows.Next() {
		inb, err := s.scanInboundRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, inb)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		vlist, err := s.ListVirtualInbounds(ctx, out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].VirtualInbounds = vlist
		s.attachInboundSyncState(&out[i])
	}
	return out, nil
}

// GetInbound fetches a single inbound with its virtual inbounds.
func (s *Service) GetInbound(ctx context.Context, id string) (*Inbound, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, node_uuid, name, enabled, sort_index, protocol, core, listen, stack, port,
		       transport, security, cert_id, flow, share_strategy, public_host, public_port,
		       firewall_allow, firewall_allow_nodes_json, max_conns_per_ip, settings_json, secrets_enc, created_at, updated_at
		FROM inbounds WHERE id = ?
	`, id)
	inb, err := s.scanInboundRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, apierr.NotFound(apierr.CodeNotFound, "inbound not found")
		}
		return nil, err
	}
	vlist, err := s.ListVirtualInbounds(ctx, inb.ID)
	if err != nil {
		return nil, err
	}
	inb.VirtualInbounds = vlist
	s.attachInboundSyncState(&inb)
	return &inb, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func (s *Service) scanInboundRow(sc rowScanner) (Inbound, error) {
	var inb Inbound
	var enabledInt, fwAllowInt int
	var certID sql.NullString
	var fwNodesJSON, settingsJSON, secretsEnc string
	err := sc.Scan(
		&inb.ID, &inb.NodeUUID, &inb.Name, &enabledInt, &inb.SortIndex, &inb.Protocol, &inb.Core,
		&inb.Listen, &inb.Stack, &inb.Port, &inb.Transport, &inb.Security, &certID, &inb.Flow,
		&inb.ShareStrategy, &inb.PublicHost, &inb.PublicPort,
		&fwAllowInt, &fwNodesJSON, &inb.MaxConnsPerIP, &settingsJSON, &secretsEnc, &inb.CreatedAt, &inb.UpdatedAt,
	)
	if err != nil {
		return Inbound{}, err
	}
	inb.Enabled = enabledInt == 1
	inb.FirewallAllow = fwAllowInt == 1
	if certID.Valid {
		inb.CertID = certID.String
	}
	_ = json.Unmarshal([]byte(fwNodesJSON), &inb.FirewallAllowNodes)
	if inb.FirewallAllowNodes == nil {
		inb.FirewallAllowNodes = []string{}
	}
	_ = json.Unmarshal([]byte(settingsJSON), &inb.Settings)
	inb.RealityPublicKey = inb.Settings.RealityPublicKey
	if secretsEnc != "" {
		if sec, derr := s.decryptInboundSecrets(inb.ID, secretsEnc); derr == nil {
			inb.AccountsCount = len(sec.Accounts)
			inb.HasSSServerKey = sec.SSServerKey != ""
		}
	}
	inb.VirtualInbounds = []VirtualInbound{}
	return inb, nil
}

// CreateInbound validates, persists, links firewall & conn-limit protection, and pushes config.
func (s *Service) CreateInbound(ctx context.Context, in InboundInput) (*Inbound, *DryRunResult, error) {
	srv, err := s.loadServer(ctx, in.NodeUUID)
	if err != nil {
		return nil, nil, err
	}

	in.FirewallAllowNodes = dedupStrings(in.FirewallAllowNodes)
	warnings, err := s.validateAndNormalizeInbound(ctx, &in, nil, srv)
	if err != nil {
		return nil, nil, err
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	fwAllow := false
	if in.FirewallAllow != nil {
		fwAllow = *in.FirewallAllow
	}
	// Pre-check firewall capability when enabling linkage on an active inbound.
	if fwAllow && enabled {
		if err := checkServerFirewallCapability(srv); err != nil {
			return nil, nil, err
		}
	}

	maxConns := 200
	if in.MaxConnsPerIP != nil {
		maxConns = *in.MaxConnsPerIP
	} else if len(in.FirewallAllowNodes) > 0 {
		maxConns = 0
	}

	if in.DryRun {
		return nil, &DryRunResult{
			DryRun:        true,
			Action:        "inbound.create",
			Summary:       fmt.Sprintf("Create %s (%s) inbound %q on node %s port %d", in.Protocol, in.Core, in.Name, srv.Name, in.Port),
			AffectedNodes: []string{in.NodeUUID},
			Changes: map[string]any{
				"protocol":             in.Protocol,
				"core":                 in.Core,
				"port":                 in.Port,
				"stack":                in.Stack,
				"listen":               in.Listen,
				"security":             in.Security,
				"flow":                 derefStr(in.Flow),
				"firewall_allow":       fwAllow,
				"firewall_allow_nodes": in.FirewallAllowNodes,
				"max_conns_per_ip":     maxConns,
			},
			Warnings: warnings,
		}, nil
	}

	id, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, nil, err
	}

	// Generate protocol-level secrets (REALITY X25519 + shortId, SS-2022 server key, HTTP/SOCKS static accounts).
	sec, err := s.ensureInboundSecrets(in.Protocol, in.Security, &in.Settings, in.SSServerKey, in.Accounts, InboundSecrets{}, "", false)
	if err != nil {
		return nil, nil, err
	}
	secretsEnc, err := s.encryptInboundSecrets(id, sec)
	if err != nil {
		return nil, nil, err
	}

	sortIndex := 0
	if in.SortIndex != nil {
		sortIndex = *in.SortIndex
	} else {
		var maxSort sql.NullInt64
		_ = s.db.QueryRowContext(ctx, `SELECT MAX(sort_index) FROM inbounds`).Scan(&maxSort)
		if maxSort.Valid {
			sortIndex = int(maxSort.Int64) + 1
		} else {
			sortIndex = 1
		}
	}

	fwNodesJSON, _ := json.Marshal(in.FirewallAllowNodes)
	settingsJSON, _ := json.Marshal(in.Settings)
	var certSQL sql.NullString
	if in.CertID != "" {
		certSQL = sql.NullString{String: in.CertID, Valid: true}
	}
	nowStr := db.FormatUTC(s.now())

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO inbounds(
			id, node_uuid, name, enabled, sort_index, protocol, core, listen, stack, port,
			transport, security, cert_id, flow, share_strategy, public_host, public_port,
			firewall_allow, firewall_allow_nodes_json, max_conns_per_ip, settings_json, secrets_enc,
			created_at, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, id, in.NodeUUID, in.Name, boolToInt(enabled), sortIndex, in.Protocol, in.Core, in.Listen, in.Stack, in.Port,
		in.Transport, in.Security, certSQL, derefStr(in.Flow), in.ShareStrategy, in.PublicHost, in.PublicPort,
		boolToInt(fwAllow), string(fwNodesJSON), maxConns, string(settingsJSON), secretsEnc,
		nowStr, nowStr)
	if err != nil {
		return nil, nil, fmt.Errorf("insert inbound: %w", err)
	}

	created, err := s.GetInbound(ctx, id)
	if err != nil {
		return nil, nil, err
	}

	// Sync firewall & dynamic protection conn-limit linkages.
	if fwAllow {
		if err := s.syncInboundFirewall(ctx, created, srv); err != nil {
			return nil, nil, err
		}
	}
	_ = s.syncInboundConnLimit(ctx, created, "")
	_ = s.PushNodeSnapshot(ctx, created.NodeUUID)
	s.attachInboundSyncState(created)
	return created, nil, nil
}

// UpdateInbound updates an existing inbound, applying tri-state firewall linkage and conn-limit sync.
func (s *Service) UpdateInbound(ctx context.Context, id string, in InboundInput) (*Inbound, *DryRunResult, error) {
	existing, err := s.GetInbound(ctx, id)
	if err != nil {
		return nil, nil, err
	}

	if strings.TrimSpace(in.NodeUUID) == "" {
		in.NodeUUID = existing.NodeUUID
	}
	srv, err := s.loadServer(ctx, in.NodeUUID)
	if err != nil {
		return nil, nil, err
	}

	// Preserve unspecified fields from existing inbound.
	if in.Name == "" {
		in.Name = existing.Name
	}
	if in.Protocol == "" {
		in.Protocol = existing.Protocol
	}
	if in.Core == "" {
		in.Core = existing.Core
	}
	if in.Port == 0 {
		in.Port = existing.Port
	}
	if in.Stack == "" {
		in.Stack = existing.Stack
	}
	if in.Listen == "" {
		in.Listen = existing.Listen
	}
	if in.Transport == "" {
		in.Transport = existing.Transport
	}
	if in.Security == "" {
		in.Security = existing.Security
	}
	if in.ShareStrategy == "" {
		in.ShareStrategy = existing.ShareStrategy
	}
	if in.CertID == "" && in.Security == existing.Security {
		in.CertID = existing.CertID
	}
	if in.Flow == nil && in.Protocol == existing.Protocol && in.Transport == existing.Transport && in.Security == existing.Security {
		f := existing.Flow
		in.Flow = &f
	}
	// Preserve existing Settings when caller submits a partial update with empty Settings.
	if isZeroInboundSettings(in.Settings) {
		in.Settings = existing.Settings
	} else {
		if in.Settings.SSNetwork == "" {
			in.Settings.SSNetwork = existing.Settings.SSNetwork
		}
		if in.Settings.SSMethod == "" {
			in.Settings.SSMethod = existing.Settings.SSMethod
		}
		if in.Settings.RealityPublicKey == "" {
			in.Settings.RealityPublicKey = existing.Settings.RealityPublicKey
		}
		if in.Settings.RealityShortID == "" {
			in.Settings.RealityShortID = existing.Settings.RealityShortID
		}
	}
	if in.FirewallAllowNodes == nil {
		in.FirewallAllowNodes = existing.FirewallAllowNodes
	} else {
		in.FirewallAllowNodes = dedupStrings(in.FirewallAllowNodes)
	}

	// Tri-state firewall_allow: nil preserves existing, true enables/syncs, false unlinks.
	nextFWAllow := existing.FirewallAllow
	if in.FirewallAllow != nil {
		nextFWAllow = *in.FirewallAllow
	}

	nextEnabled := existing.Enabled
	if in.Enabled != nil {
		nextEnabled = *in.Enabled
	}

	nextMaxConns := existing.MaxConnsPerIP
	if in.MaxConnsPerIP != nil {
		nextMaxConns = *in.MaxConnsPerIP
	} else if len(in.FirewallAllowNodes) > 0 && len(existing.FirewallAllowNodes) == 0 {
		nextMaxConns = 0
		zero := 0
		in.MaxConnsPerIP = &zero
	}

	warnings, err := s.validateAndNormalizeInbound(ctx, &in, existing, srv)
	if err != nil {
		return nil, nil, err
	}
	if in.MaxConnsPerIP != nil {
		nextMaxConns = *in.MaxConnsPerIP
	}

	// Capability check only when enabling firewall linkage on an active inbound.
	if nextFWAllow && nextEnabled {
		if err := checkServerFirewallCapability(srv); err != nil {
			return nil, nil, err
		}
	}

	if in.DryRun {
		affected := dedupStrings(append([]string{existing.NodeUUID, in.NodeUUID}, s.listLinkedOutboundNodesForInbound(ctx, id)...))
		return nil, &DryRunResult{
			DryRun:        true,
			Action:        "inbound.update",
			Summary:       fmt.Sprintf("Update inbound %q on %s", in.Name, srv.Name),
			AffectedNodes: affected,
			Changes: map[string]any{
				"enabled":              nextEnabled,
				"port":                 in.Port,
				"stack":                in.Stack,
				"protocol":             in.Protocol,
				"core":                 in.Core,
				"firewall_allow":       nextFWAllow,
				"firewall_allow_nodes": in.FirewallAllowNodes,
				"max_conns_per_ip":     nextMaxConns,
			},
			Warnings: warnings,
		}, nil
	}

	var existingSecEnc string
	_ = s.db.QueryRowContext(ctx, `SELECT secrets_enc FROM inbounds WHERE id = ?`, id).Scan(&existingSecEnc)
	existingSec, _ := s.decryptInboundSecrets(id, existingSecEnc)
	sec, err := s.ensureInboundSecrets(in.Protocol, in.Security, &in.Settings, in.SSServerKey, in.Accounts, existingSec, existing.Settings.SSMethod, true)
	if err != nil {
		return nil, nil, err
	}
	secretsEnc, err := s.encryptInboundSecrets(id, sec)
	if err != nil {
		return nil, nil, err
	}

	sortIndex := existing.SortIndex
	if in.SortIndex != nil {
		sortIndex = *in.SortIndex
	}

	fwNodesJSON, _ := json.Marshal(in.FirewallAllowNodes)
	settingsJSON, _ := json.Marshal(in.Settings)
	var certSQL sql.NullString
	if in.CertID != "" {
		certSQL = sql.NullString{String: in.CertID, Valid: true}
	}
	nowStr := db.FormatUTC(s.now())

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("begin update inbound tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, `
		UPDATE inbounds
		SET node_uuid = ?, name = ?, enabled = ?, sort_index = ?, protocol = ?, core = ?,
		    listen = ?, stack = ?, port = ?, transport = ?, security = ?, cert_id = ?, flow = ?,
		    share_strategy = ?, public_host = ?, public_port = ?,
		    firewall_allow = ?, firewall_allow_nodes_json = ?, max_conns_per_ip = ?,
		    settings_json = ?, secrets_enc = ?, updated_at = ?
		WHERE id = ?
	`, in.NodeUUID, in.Name, boolToInt(nextEnabled), sortIndex, in.Protocol, in.Core,
		in.Listen, in.Stack, in.Port, in.Transport, in.Security, certSQL, derefStr(in.Flow),
		in.ShareStrategy, in.PublicHost, in.PublicPort,
		boolToInt(nextFWAllow), string(fwNodesJSON), nextMaxConns,
		string(settingsJSON), secretsEnc, nowStr, id)
	if err != nil {
		return nil, nil, fmt.Errorf("update inbound: %w", err)
	}

	// Regenerate all user_inbound_credentials in the same DB transaction when SS-2022 key length changes (16B <-> 32B or legacy <-> SS-2022).
	if in.Protocol == "shadowsocks" && ss2022KeyByteLen(existing.Settings.SSMethod) != ss2022KeyByteLen(in.Settings.SSMethod) {
		if err := s.regenerateInboundUserCredentialsTx(ctx, tx, id, in.Protocol, in.Settings.SSMethod, nowStr); err != nil {
			return nil, nil, fmt.Errorf("regenerate shadowsocks user credentials: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("commit update inbound tx: %w", err)
	}

	updated, err := s.GetInbound(ctx, id)
	if err != nil {
		return nil, nil, err
	}

	// Recompute firewall only if linkage turned on/off, node moved, or trigger parameters changed.
	// Note: changing only Name does NOT trigger firewall recompute (Spec Section 2.2.A.2).
	nodeMoved := existing.NodeUUID != updated.NodeUUID
	if nodeMoved && existing.FirewallAllow {
		_ = s.unlinkInboundFirewall(ctx, existing.NodeUUID, existing.ID)
	}
	if in.FirewallAllow != nil && !*in.FirewallAllow {
		if existing.FirewallAllow {
			if err := s.unlinkInboundFirewall(ctx, updated.NodeUUID, updated.ID); err != nil {
				return nil, nil, err
			}
		}
	} else if nextFWAllow {
		needsRecompute := !existing.FirewallAllow || nodeMoved || firewallTriggerChanged(existing, updated)
		if needsRecompute {
			if err := s.syncInboundFirewall(ctx, updated, srv); err != nil {
				return nil, nil, err
			}
		}
	}

	oldNodeForConn := ""
	if nodeMoved {
		oldNodeForConn = existing.NodeUUID
	}
	_ = s.syncInboundConnLimit(ctx, updated, oldNodeForConn)

	// Automatically sync any outbounds imported from this inbound (address/port/protocol/settings/credentials)
	// before pushing snapshots so relay nodes never dial stale IPs, ports, or rotated SS-2022 keys.
	linkedOutboundNodes := s.syncLinkedOutboundsForInbound(ctx, updated.ID)

	// Push landing node FIRST so it listens on the updated port/key before relay nodes dial it.
	pushedNodes := map[string]struct{}{updated.NodeUUID: {}}
	_ = s.PushNodeSnapshot(ctx, updated.NodeUUID)
	if nodeMoved {
		pushedNodes[existing.NodeUUID] = struct{}{}
		_ = s.PushNodeSnapshot(ctx, existing.NodeUUID)
	}
	for _, nid := range linkedOutboundNodes {
		if _, already := pushedNodes[nid]; already {
			continue
		}
		pushedNodes[nid] = struct{}{}
		_ = s.PushNodeSnapshot(ctx, nid)
	}
	s.attachInboundSyncState(updated)
	s.notifyUsersForInbound(ctx, updated.ID)
	return updated, nil, nil
}

// DeleteInbound unlinks firewall rules FIRST (preventing orphaned holes), clears conn-limit policy,
// deletes the inbound (cascading virtual_inbounds, user_grants, user_inbound_credentials), and pushes snapshot.
func (s *Service) DeleteInbound(ctx context.Context, id string, dryRun bool) (*DryRunResult, error) {
	existing, err := s.GetInbound(ctx, id)
	if err != nil {
		return nil, err
	}

	userIDs := s.findGrantedUserIDsForInbound(ctx, id)
	if dryRun {
		return &DryRunResult{
			DryRun:        true,
			Action:        "inbound.delete",
			Summary:       fmt.Sprintf("Delete inbound %q (unlinking firewall & cascading %d virtual inbounds)", existing.Name, len(existing.VirtualInbounds)),
			AffectedNodes: []string{existing.NodeUUID},
			AffectedUsers: len(userIDs),
		}, nil
	}

	// Spec 2.2.A.5: Must unlink firewall rules before deleting inbound.
	if existing.FirewallAllow {
		if err := s.unlinkInboundFirewall(ctx, existing.NodeUUID, existing.ID); err != nil {
			return nil, err
		}
	}
	// Remove single-IP conn-limit protection rule without turning off node protection.
	_ = s.removeInboundConnLimit(ctx, existing.NodeUUID, existing.ID)

	if _, err := s.db.ExecContext(ctx, `DELETE FROM inbounds WHERE id = ?`, id); err != nil {
		return nil, fmt.Errorf("delete inbound: %w", err)
	}
	_ = s.PushNodeSnapshot(ctx, existing.NodeUUID)
	s.notifySubDirty(ctx, userIDs, false)
	return nil, nil
}

// ReorderInbounds atomically updates sort_index for the supplied ordered inbound IDs.
func (s *Service) ReorderInbounds(ctx context.Context, orderedIDs []string) error {
	if len(orderedIDs) == 0 {
		return apierr.BadRequest(apierr.CodeValidationFailed, "ids list cannot be empty").WithField("ids")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Only sort_index changes; do not bump updated_at because node runtime config is unaffected.
	for idx, id := range orderedIDs {
		if _, err := tx.ExecContext(ctx, `
			UPDATE inbounds SET sort_index = ? WHERE id = ?
		`, idx+1, strings.TrimSpace(id)); err != nil {
			return fmt.Errorf("reorder inbound %s: %w", id, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}

	// Mark all users referencing any reordered inbound dirty so CF KV subscription order refreshes.
	var userIDs []string
	if rows, rerr := s.db.QueryContext(ctx, `SELECT DISTINCT user_id FROM user_grants`); rerr == nil {
		for rows.Next() {
			var uid string
			if rows.Scan(&uid) == nil && uid != "" {
				userIDs = append(userIDs, uid)
			}
		}
		_ = rows.Close()
	}
	if len(userIDs) > 0 {
		s.notifySubDirty(ctx, userIDs, false)
	}
	return nil
}

// ProbeReality dispatches proxy.reality.probe RPC to nodeUUID for REALITY target verification.
func (s *Service) ProbeReality(ctx context.Context, nodeUUID, target, serverName string, timeoutSec int) (wsproto.ProxyRealityProbeResponse, error) {
	if _, err := s.loadServer(ctx, nodeUUID); err != nil {
		return wsproto.ProxyRealityProbeResponse{}, err
	}
	target = strings.TrimSpace(target)
	if target == "" {
		return wsproto.ProxyRealityProbeResponse{}, apierr.BadRequest(apierr.CodeValidationFailed, "target is required").WithField("target")
	}
	if !strings.Contains(target, ":") {
		target += ":443"
	}
	if timeoutSec <= 0 || timeoutSec > 30 {
		timeoutSec = 8
	}
	if s.hub == nil {
		return wsproto.ProxyRealityProbeResponse{}, apierr.New(503, apierr.CodeAgentOffline, "ws hub not configured")
	}
	rpcCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec+2)*time.Second)
	defer cancel()

	respFrame, err := s.hub.CallRPC(rpcCtx, nodeUUID, wsproto.TypeProxyRealityProbe, wsproto.ProxyRealityProbeRequest{
		Target:     target,
		ServerName: strings.TrimSpace(serverName),
		TimeoutSec: timeoutSec,
	})
	if err != nil {
		return wsproto.ProxyRealityProbeResponse{}, err
	}
	var out wsproto.ProxyRealityProbeResponse
	if err := respFrame.DecodePayload(&out); err != nil {
		return wsproto.ProxyRealityProbeResponse{}, fmt.Errorf("decode reality probe response: %w", err)
	}
	return out, nil
}

// ============================================================================
// Virtual Inbounds CRUD (Spec Section 2.3 & 7.7)
// ============================================================================

func validateVirtualInboundName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, "virtual inbound name cannot be empty").WithField("name")
	}
	if strings.ContainsAny(name, "#,") {
		return "", apierr.BadRequest(apierr.CodeValidationFailed,
			"virtual inbound name cannot contain '#' or ','").
			WithField("name").
			WithSuggestion("remove '#' and ',' characters; arbitrary Chinese or Unicode names are fully supported")
	}
	return name, nil
}

// ListVirtualInbounds returns all virtual inbounds for a physical inbound.
func (s *Service) ListVirtualInbounds(ctx context.Context, inboundID string) ([]VirtualInbound, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, inbound_id, name, created_at
		FROM virtual_inbounds
		WHERE inbound_id = ?
		ORDER BY id ASC
	`, inboundID)
	if err != nil {
		return nil, fmt.Errorf("list virtual inbounds: %w", err)
	}
	defer rows.Close()

	out := make([]VirtualInbound, 0)
	for rows.Next() {
		var v VirtualInbound
		if err := rows.Scan(&v.ID, &v.InboundID, &v.Name, &v.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// CreateVirtualInbound adds a new virtual inbound (supporting arbitrary Chinese names).
func (s *Service) CreateVirtualInbound(ctx context.Context, inboundID, rawName string) (*VirtualInbound, error) {
	inb, err := s.GetInbound(ctx, inboundID)
	if err != nil {
		return nil, err
	}
	name, err := validateVirtualInboundName(rawName)
	if err != nil {
		return nil, err
	}

	var dupCount int
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(1) FROM virtual_inbounds WHERE inbound_id = ? AND name = ?
	`, inboundID, name).Scan(&dupCount); err != nil {
		return nil, err
	}
	if dupCount > 0 {
		return nil, apierr.Conflict(apierr.CodeConflict,
			fmt.Sprintf("virtual inbound name %q already exists on this inbound", name)).WithField("name")
	}

	nowStr := db.FormatUTC(s.now())
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO virtual_inbounds(inbound_id, name, created_at) VALUES(?, ?, ?)
	`, inboundID, name, nowStr)
	if err != nil {
		return nil, fmt.Errorf("insert virtual inbound: %w", err)
	}
	vid, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	_ = s.PushNodeSnapshot(ctx, inb.NodeUUID)
	return &VirtualInbound{
		ID:        vid,
		InboundID: inboundID,
		Name:      name,
		CreatedAt: nowStr,
	}, nil
}

// RenameVirtualInbound renames a virtual inbound IN PLACE without changing its ID or auth key (<user_id>@v<vid>),
// preserving all existing connections, grants, credentials, routes, and historical stats.
func (s *Service) RenameVirtualInbound(ctx context.Context, inboundID string, vid int64, rawName string) (*VirtualInbound, error) {
	name, err := validateVirtualInboundName(rawName)
	if err != nil {
		return nil, err
	}

	var cur VirtualInbound
	err = s.db.QueryRowContext(ctx, `
		SELECT id, inbound_id, name, created_at FROM virtual_inbounds WHERE id = ? AND inbound_id = ?
	`, vid, inboundID).Scan(&cur.ID, &cur.InboundID, &cur.Name, &cur.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, apierr.NotFound(apierr.CodeNotFound, "virtual inbound not found")
		}
		return nil, err
	}

	if cur.Name != name {
		var dup int
		_ = s.db.QueryRowContext(ctx, `
			SELECT COUNT(1) FROM virtual_inbounds WHERE inbound_id = ? AND name = ? AND id != ?
		`, inboundID, name, vid).Scan(&dup)
		if dup > 0 {
			return nil, apierr.Conflict(apierr.CodeConflict,
				fmt.Sprintf("virtual inbound name %q already exists on this inbound", name)).WithField("name")
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE virtual_inbounds SET name = ? WHERE id = ?`, name, vid); err != nil {
			return nil, fmt.Errorf("rename virtual inbound: %w", err)
		}
		cur.Name = name
		// Note: auth key <user_id>@v<vid> is unchanged so active proxy sessions do NOT disconnect!
		// Notify subscription sync so display name "<inbound> - <virtual_name>" updates.
		s.notifyUsersForInbound(ctx, inboundID)
	}
	return &cur, nil
}

// DeleteVirtualInbound deletes a virtual inbound, cascading its grants, credentials, and route_sources.
func (s *Service) DeleteVirtualInbound(ctx context.Context, inboundID string, vid int64) error {
	inb, err := s.GetInbound(ctx, inboundID)
	if err != nil {
		return err
	}
	userIDs := s.findGrantedUserIDsForInbound(ctx, inboundID)
	res, err := s.db.ExecContext(ctx, `DELETE FROM virtual_inbounds WHERE id = ? AND inbound_id = ?`, vid, inboundID)
	if err != nil {
		return fmt.Errorf("delete virtual inbound: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return apierr.NotFound(apierr.CodeNotFound, "virtual inbound not found")
	}
	_ = s.PushNodeSnapshot(ctx, inb.NodeUUID)
	s.notifySubDirty(ctx, userIDs, false)
	return nil
}

func (s *Service) regenerateInboundUserCredentialsTx(ctx context.Context, tx *sql.Tx, inboundID, protocol, ssMethod, nowStr string) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT id, user_id, virtual_inbound_id
		FROM user_inbound_credentials
		WHERE inbound_id = ?
	`, inboundID)
	if err != nil {
		return err
	}
	type credRow struct {
		id     int64
		userID string
		vidPtr *int64
	}
	var creds []credRow
	for rows.Next() {
		var r credRow
		var vid sql.NullInt64
		if err := rows.Scan(&r.id, &r.userID, &vid); err != nil {
			_ = rows.Close()
			return err
		}
		if vid.Valid {
			v := vid.Int64
			r.vidPtr = &v
		}
		creds = append(creds, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	for _, c := range creds {
		uidVal, newSecret, err := generateRandomCredentialForProtocol(protocol, ssMethod)
		if err != nil {
			return err
		}
		enc, err := s.keys.Encrypt(crypto.PurposeUserCreds, []byte(newSecret), userCredAAD(c.userID, inboundID, c.vidPtr))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE user_inbound_credentials
			SET uuid = ?, secret_enc = ?, rotated_at = ?
			WHERE id = ?
		`, uidVal, enc, nowStr, c.id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) ensureInboundSecrets(protocol, security string, st *InboundSettings, ssServerKeyInput string, accounts []StaticAccount, existing InboundSecrets, prevSSMethod string, isUpdate bool) (InboundSecrets, error) {
	sec := existing

	// REALITY X25519 keypair + shortId auto-gen
	if security == "reality" {
		if sec.RealityPrivateKey == "" || st.RealityPublicKey == "" {
			priv, pub, err := crypto.GenerateX25519Keypair()
			if err != nil {
				return sec, err
			}
			sec.RealityPrivateKey = priv
			st.RealityPublicKey = pub
		}
		if st.RealityShortID == "" {
			sid, err := crypto.RandomRealityShortID(4)
			if err != nil {
				return sec, err
			}
			st.RealityShortID = sid
		}
	}

	// Shadowsocks-2022 server key: custom validated key, or auto-gen & cipher 128<->256 regeneration
	if protocol == "shadowsocks" && strings.HasPrefix(st.SSMethod, "2022-blake3-") {
		if strings.TrimSpace(ssServerKeyInput) != "" {
			validated, err := validateSSServerKey(st.SSMethod, ssServerKeyInput)
			if err != nil {
				return sec, err
			}
			sec.SSServerKey = validated
		} else if sec.SSServerKey == "" || ss2022KeyByteLen(prevSSMethod) != ss2022KeyByteLen(st.SSMethod) {
			k, err := crypto.RandomSS2022Key(st.SSMethod)
			if err != nil {
				return sec, err
			}
			sec.SSServerKey = k
		}
	}

	// HTTP / SOCKS static accounts:
	// - On Update, if accounts == nil (omitted), PRESERVE existing stored accounts unchanged.
	// - If accounts != nil, replace with validated cleaned accounts.
	// - On Create with no accounts supplied, auto-generate 1 default account (8-char user / 12-char pass).
	if protocol == "http" || protocol == "socks" {
		if accounts != nil {
			cleaned := make([]StaticAccount, 0, len(accounts))
			for _, a := range accounts {
				u := strings.TrimSpace(a.User)
				p := strings.TrimSpace(a.Pass)
				if u == "" {
					var err error
					u, err = crypto.RandomBase62(8)
					if err != nil {
						return sec, err
					}
				}
				if p == "" {
					var err error
					p, err = crypto.RandomBase62(12)
					if err != nil {
						return sec, err
					}
				}
				cleaned = append(cleaned, StaticAccount{User: u, Pass: p})
			}
			sec.Accounts = cleaned
		} else if !isUpdate && len(sec.Accounts) == 0 {
			u, err := crypto.RandomBase62(8)
			if err != nil {
				return sec, err
			}
			p, err := crypto.RandomBase62(12)
			if err != nil {
				return sec, err
			}
			sec.Accounts = []StaticAccount{{User: u, Pass: p}}
		}
	}

	return sec, nil
}

func (s *Service) findGrantedUserIDsForInbound(ctx context.Context, inboundID string) []string {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT user_id FROM user_grants WHERE inbound_id = ?`, inboundID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var uid string
		if rows.Scan(&uid) == nil {
			ids = append(ids, uid)
		}
	}
	return ids
}

func (s *Service) notifyUsersForInbound(ctx context.Context, inboundID string) {
	ids := s.findGrantedUserIDsForInbound(ctx, inboundID)
	s.notifySubDirty(ctx, ids, false)
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func isZeroInboundSettings(st InboundSettings) bool {
	return st.TCPHeader == "" && st.TCPHost == "" && st.HTTPPath == "" && st.HTTPHost == "" &&
		st.HTTPMode == "" && st.WSPath == "" && st.WSHost == "" && st.GRPCService == "" && !st.GRPCMulti &&
		st.TLSDomain == "" && st.SNI == "" && st.ALPN == "" && st.Fingerprint == "" &&
		st.RealityDest == "" && st.RealityPublicKey == "" && st.RealityShortID == "" && st.SpiderX == "" &&
		st.Fallback == "" && st.Masquerade == "" && st.Decryption == "" &&
		st.SSMethod == "" && st.SSNetwork == "" && !st.UDPFragment &&
		st.AnyTLSKeepalive == "" && st.PaddingScheme == "" &&
		st.UpMbps == 0 && st.DownMbps == 0 && st.ObfsType == "" && st.ObfsPassword == "" &&
		st.CongestionControl == "" && !st.ZeroRTTHandshake && st.Heartbeat == "" &&
		!st.AllowTransparent && !st.UDP &&
		st.Sniffing == nil && len(st.DestOverride) == 0 && st.RouteOnly == nil
}
