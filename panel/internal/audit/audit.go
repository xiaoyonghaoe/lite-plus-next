package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
)

// Actor types locked by spec.
const (
	ActorAdmin  = "admin"
	ActorAI     = "ai"
	ActorSystem = "system"
	ActorCFEdge = "cf_edge"
)

// Audit outcome statuses.
const (
	StatusOK     = "ok"
	StatusDenied = "denied"
	StatusError  = "error"
)

// Entry represents a structured audit log event.
type Entry struct {
	ID           int64           `json:"id"`
	ActorType    string          `json:"actor_type"`
	ActorID      string          `json:"actor_id"`
	TokenID      string          `json:"token_id,omitempty"`
	ClientName   string          `json:"client_name,omitempty"`
	Action       string          `json:"action"`
	ResourceType string          `json:"resource_type,omitempty"`
	ResourceID   string          `json:"resource_id,omitempty"`
	IP           string          `json:"ip,omitempty"`
	Status       string          `json:"status"`
	Detail       json.RawMessage `json:"detail"`
	CreatedAt    string          `json:"created_at"`
}

// QueryFilter filters audit log listings.
type QueryFilter struct {
	ActorType string
	Action    string
	Status    string
	Limit     int
	Offset    int
}

// Service writes and queries structured audit logs in SQLite.
type Service struct {
	db *sql.DB
}

func NewService(sqlDB *sql.DB) *Service {
	return &Service{db: sqlDB}
}

// Record inserts an immutable UTC audit log row.
func (s *Service) Record(ctx context.Context, e Entry) error {
	if e.ActorType == "" {
		e.ActorType = ActorSystem
	}
	if e.Status == "" {
		e.Status = StatusOK
	}
	detailStr := "{}"
	if len(e.Detail) > 0 && json.Valid(e.Detail) {
		detailStr = string(e.Detail)
	}
	createdAt := e.CreatedAt
	if createdAt == "" {
		createdAt = db.FormatUTC(db.NowUTC())
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_logs(
			actor_type, actor_id, token_id, client_name,
			action, resource_type, resource_id, ip, status, detail_json, created_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, e.ActorType, e.ActorID, e.TokenID, e.ClientName,
		e.Action, e.ResourceType, e.ResourceID, e.IP, e.Status, detailStr, createdAt)
	if err != nil {
		return fmt.Errorf("insert audit log: %w", err)
	}
	return nil
}

// RecordMap is a convenience helper that marshals detailMap into Detail JSON.
func (s *Service) RecordMap(ctx context.Context, e Entry, detailMap map[string]any) error {
	if detailMap != nil {
		if b, err := json.Marshal(detailMap); err == nil {
			e.Detail = b
		}
	}
	return s.Record(ctx, e)
}

// List returns paginated audit log entries ordered newest-first alongside total count.
func (s *Service) List(ctx context.Context, f QueryFilter) ([]Entry, int, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	if f.Offset < 0 {
		f.Offset = 0
	}

	var where []string
	var args []any
	if f.ActorType != "" {
		where = append(where, "actor_type = ?")
		args = append(args, f.ActorType)
	}
	if f.Action != "" {
		where = append(where, "action LIKE ?")
		args = append(args, "%"+f.Action+"%")
	}
	if f.Status != "" {
		where = append(where, "status = ?")
		args = append(args, f.Status)
	}

	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}

	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(1) FROM audit_logs"+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count audit logs: %w", err)
	}

	queryArgs := append(append([]any(nil), args...), f.Limit, f.Offset)
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, actor_type, actor_id, token_id, client_name,
		       action, resource_type, resource_id, ip, status, detail_json, created_at
		FROM audit_logs`+whereSQL+`
		ORDER BY id DESC
		LIMIT ? OFFSET ?
	`, queryArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("query audit logs: %w", err)
	}
	defer rows.Close()

	entries := make([]Entry, 0, f.Limit)
	for rows.Next() {
		var e Entry
		var detailStr string
		if err := rows.Scan(
			&e.ID, &e.ActorType, &e.ActorID, &e.TokenID, &e.ClientName,
			&e.Action, &e.ResourceType, &e.ResourceID, &e.IP, &e.Status, &detailStr, &e.CreatedAt,
		); err != nil {
			return nil, 0, fmt.Errorf("scan audit log: %w", err)
		}
		if detailStr == "" {
			detailStr = "{}"
		}
		e.Detail = json.RawMessage(detailStr)
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate audit logs: %w", err)
	}
	return entries, total, nil
}
