package notify

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

// Node silence scopes.
const (
	NodeSilenceScopeAll     = "all"
	NodeSilenceScopeLatency = "latency"
)

// Supported per-node silence durations.
const (
	NodeSilenceDur1h      = "1h"
	NodeSilenceDur6h      = "6h"
	NodeSilenceDur24h     = "24h"
	NodeSilenceDur3d      = "3d"
	NodeSilenceDur7d      = "7d"
	NodeSilenceDurForever = "forever"
)

// NodeSilence describes a persisted per-node notification silence rule.
type NodeSilence struct {
	NodeUUID  string  `json:"node_uuid"`
	NodeName  string  `json:"node_name"`
	Scope     string  `json:"scope"` // "all" | "latency"
	UntilAt   *string `json:"until_at,omitempty"`
	Reason    string  `json:"reason,omitempty"`
	CreatedBy string  `json:"created_by"` // "admin" | "telegram"
	UpdatedAt string  `json:"updated_at"`
}

// UpsertNodeSilenceRequest creates or updates a per-node silence rule.
type UpsertNodeSilenceRequest struct {
	NodeUUID string `json:"node_uuid"`
	Scope    string `json:"scope"`    // "all" | "latency"
	Duration string `json:"duration"` // "1h" | "6h" | "24h" | "3d" | "7d" | "forever"
	Reason   string `json:"reason,omitempty"`
}

func isValidNodeSilenceScope(scope string) bool {
	return scope == NodeSilenceScopeAll || scope == NodeSilenceScopeLatency
}

func computeNodeSilenceUntil(dur string, now time.Time) (*time.Time, bool) {
	switch strings.TrimSpace(dur) {
	case NodeSilenceDur1h:
		t := now.Add(1 * time.Hour)
		return &t, true
	case NodeSilenceDur6h:
		t := now.Add(6 * time.Hour)
		return &t, true
	case NodeSilenceDur24h:
		t := now.Add(24 * time.Hour)
		return &t, true
	case NodeSilenceDur3d:
		t := now.Add(72 * time.Hour)
		return &t, true
	case NodeSilenceDur7d:
		t := now.Add(7 * 24 * time.Hour)
		return &t, true
	case NodeSilenceDurForever, "0":
		return nil, true
	default:
		return nil, false
	}
}

func isLatencyEvent(ev Event) bool {
	if ev.Type != EventReturnRoute || ev.Meta == nil {
		return false
	}
	sub, _ := ev.Meta["subtype"].(string)
	return sub == "ewma_latency"
}

// SetNodeSilence upserts a timed or permanent silence rule for a single server node.
func (s *Service) SetNodeSilence(ctx context.Context, req UpsertNodeSilenceRequest, createdBy string) (*NodeSilence, error) {
	nodeUUID := strings.TrimSpace(req.NodeUUID)
	if nodeUUID == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "node_uuid is required").WithField("node_uuid")
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = NodeSilenceScopeAll
	}
	if !isValidNodeSilenceScope(scope) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid silence scope").
			WithField("scope").
			WithAllowedValues(NodeSilenceScopeAll, NodeSilenceScopeLatency)
	}
	now := s.now().UTC()
	until, ok := computeNodeSilenceUntil(req.Duration, now)
	if !ok {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid silence duration").
			WithField("duration").
			WithAllowedValues(NodeSilenceDur1h, NodeSilenceDur6h, NodeSilenceDur24h, NodeSilenceDur3d, NodeSilenceDur7d, NodeSilenceDurForever)
	}

	var nodeName string
	if err := s.db.QueryRowContext(ctx, `SELECT name FROM servers WHERE uuid = ?`, nodeUUID).Scan(&nodeName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, apierr.NotFound(apierr.CodeNotFound, "server node not found")
		}
		return nil, fmt.Errorf("lookup server for silence: %w", err)
	}

	if strings.TrimSpace(createdBy) == "" {
		createdBy = "admin"
	}
	var untilSQL sql.NullString
	var untilPtr *string
	if until != nil {
		formatted := db.FormatUTC(*until)
		untilSQL = sql.NullString{String: formatted, Valid: true}
		untilPtr = &formatted
	}
	nowStr := db.FormatUTC(now)
	reason := strings.TrimSpace(req.Reason)

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO notify_node_silences (node_uuid, scope, until_at, reason, created_by, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_uuid, scope) DO UPDATE SET
			until_at = excluded.until_at,
			reason = excluded.reason,
			created_by = excluded.created_by,
			updated_at = excluded.updated_at
	`, nodeUUID, scope, untilSQL, reason, createdBy, nowStr)
	if err != nil {
		return nil, fmt.Errorf("upsert notify_node_silences: %w", err)
	}

	return &NodeSilence{
		NodeUUID:  nodeUUID,
		NodeName:  nodeName,
		Scope:     scope,
		UntilAt:   untilPtr,
		Reason:    reason,
		CreatedBy: createdBy,
		UpdatedAt: nowStr,
	}, nil
}

// DeleteNodeSilence removes a per-node silence rule.
func (s *Service) DeleteNodeSilence(ctx context.Context, nodeUUID, scope string) error {
	nodeUUID = strings.TrimSpace(nodeUUID)
	scope = strings.TrimSpace(scope)
	if nodeUUID == "" || !isValidNodeSilenceScope(scope) {
		return apierr.BadRequest(apierr.CodeValidationFailed, "valid node_uuid and scope (all|latency) are required")
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM notify_node_silences WHERE node_uuid = ? AND scope = ?`, nodeUUID, scope)
	if err != nil {
		return fmt.Errorf("delete notify_node_silences: %w", err)
	}
	return nil
}

// ListNodeSilences returns all currently active (non-expired) per-node silences and purges expired rows.
func (s *Service) ListNodeSilences(ctx context.Context) ([]NodeSilence, error) {
	nowStr := db.FormatUTC(s.now().UTC())
	_, _ = s.db.ExecContext(ctx, `DELETE FROM notify_node_silences WHERE until_at IS NOT NULL AND until_at <= ?`, nowStr)

	rows, err := s.db.QueryContext(ctx, `
		SELECT ns.node_uuid, COALESCE(s.name, ns.node_uuid), ns.scope, ns.until_at, ns.reason, ns.created_by, ns.updated_at
		FROM notify_node_silences ns
		LEFT JOIN servers s ON s.uuid = ns.node_uuid
		WHERE ns.until_at IS NULL OR ns.until_at > ?
		ORDER BY ns.updated_at DESC
	`, nowStr)
	if err != nil {
		return nil, fmt.Errorf("list notify_node_silences: %w", err)
	}
	defer rows.Close()

	out := make([]NodeSilence, 0)
	for rows.Next() {
		var item NodeSilence
		var until sql.NullString
		if err := rows.Scan(&item.NodeUUID, &item.NodeName, &item.Scope, &until, &item.Reason, &item.CreatedBy, &item.UpdatedAt); err != nil {
			return nil, err
		}
		if until.Valid && until.String != "" {
			v := until.String
			item.UntilAt = &v
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// IsNodeSilenced checks whether ev is suppressed by a per-node silence rule.
// Login security events are NEVER silenced. Per-node silences intentionally suppress
// both warning alerts and noisy recovery alerts for that node within their scope.
func (s *Service) IsNodeSilenced(ctx context.Context, ev Event, now time.Time) bool {
	if s.db == nil || ev.Type == EventLogin || strings.TrimSpace(ev.NodeUUID) == "" {
		return false
	}
	nowStr := db.FormatUTC(now.UTC())
	rows, err := s.db.QueryContext(ctx, `
		SELECT scope
		FROM notify_node_silences
		WHERE node_uuid = ? AND (until_at IS NULL OR until_at > ?)
	`, strings.TrimSpace(ev.NodeUUID), nowStr)
	if err != nil {
		return false
	}
	defer rows.Close()

	isLat := isLatencyEvent(ev)
	for rows.Next() {
		var scope string
		if scanErr := rows.Scan(&scope); scanErr != nil {
			continue
		}
		if scope == NodeSilenceScopeAll {
			return true
		}
		if scope == NodeSilenceScopeLatency && isLat {
			return true
		}
	}
	return false
}
