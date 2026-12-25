package nodemgt

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

var beijingLoc = time.FixedZone("Asia/Shanghai", 8*3600)

// GrantRef references a physical inbound (VirtualInboundID == nil) or virtual inbound.
type GrantRef struct {
	InboundID          string `json:"inbound_id"`
	VirtualInboundID   *int64 `json:"virtual_inbound_id,omitempty"`
	InboundName        string `json:"inbound_name,omitempty"`
	VirtualInboundName string `json:"virtual_inbound_name,omitempty"`
}

// UserCredentialSummary represents a credential row without leaking plaintext unless explicitly requested.
type UserCredentialSummary struct {
	ID               int64  `json:"id"`
	UserID           string `json:"user_id"`
	InboundID        string `json:"inbound_id"`
	VirtualInboundID *int64 `json:"virtual_inbound_id,omitempty"`
	UUID             string `json:"uuid,omitempty"`
	Enabled          bool   `json:"enabled"`
	RotatedAt        string `json:"rotated_at"`
	CreatedAt        string `json:"created_at"`
}

// UserSubscriptionSummary represents a user's subscription link entry.
type UserSubscriptionSummary struct {
	ID              string `json:"id"`
	UserID          string `json:"user_id"`
	Token           string `json:"token,omitempty"`
	SubscriptionURL string `json:"subscription_url,omitempty"`
	Enabled         bool   `json:"enabled"`
	CreatedAt       string `json:"created_at"`
	RotatedAt       string `json:"rotated_at"`
}

// UserExtraLink represents an external single node URI or remote subscription attached to a user.
type UserExtraLink struct {
	ID         string  `json:"id"`
	UserID     string  `json:"user_id"`
	Kind       string  `json:"kind"` // link | subscription
	URL        string  `json:"url"`
	Remark     string  `json:"remark,omitempty"`
	NamePrefix string  `json:"name_prefix,omitempty"`
	Enabled    bool    `json:"enabled"`
	ExpiresAt  *string `json:"expires_at,omitempty"`
	LastError  string  `json:"last_error,omitempty"`
	CreatedAt  string  `json:"created_at"`
	UpdatedAt  string  `json:"updated_at"`
}

// OnlineIPRecord represents an active public IP seen within the 45-second freshness window.
type OnlineIPRecord struct {
	UserID     string `json:"user_id"`
	NodeUUID   string `json:"node_uuid"`
	IP         string `json:"ip"`
	LastSeenAt string `json:"last_seen_at"`
}

// ProxyUser represents a direct-quota proxy user (NO plans table).
type ProxyUser struct {
	ID                   string                    `json:"id"`
	Username             string                    `json:"username"`
	Status               string                    `json:"status"` // active | disabled | expired
	QuotaBytes           int64                     `json:"quota_bytes"`
	UsedBytes            int64                     `json:"used_bytes"`
	TrafficResetDay      int                       `json:"traffic_reset_day"`
	TrafficResetCycleKey string                    `json:"traffic_reset_cycle_key,omitempty"`
	ExpiresAt            *string                   `json:"expires_at,omitempty"`
	RateLimitBPS         int64                     `json:"rate_limit_bps"`
	DeviceLimit          int                       `json:"device_limit"`
	IPsClearedAt         *string                   `json:"ips_cleared_at,omitempty"`
	Remark               string                    `json:"remark,omitempty"`
	Grants               []GrantRef                `json:"grants"`
	Subscriptions        []UserSubscriptionSummary `json:"subscriptions"`
	ExtraLinks           []UserExtraLink           `json:"extra_links"`
	OnlineIPs            []OnlineIPRecord          `json:"online_ips"`
	CreatedAt            string                    `json:"created_at"`
	UpdatedAt            string                    `json:"updated_at"`
}

// UserExtraLinkInput creates or updates an external link/subscription on a user.
type UserExtraLinkInput struct {
	Kind       string  `json:"kind"` // link | subscription
	URL        string  `json:"url"`
	Remark     string  `json:"remark,omitempty"`
	NamePrefix string  `json:"name_prefix,omitempty"`
	Enabled    *bool   `json:"enabled,omitempty"`
	ExpiresAt  *string `json:"expires_at,omitempty"`
}

// ProxyUserInput creates or updates a proxy user.
type ProxyUserInput struct {
	Username          string               `json:"username"`
	Status            string               `json:"status,omitempty"`
	QuotaBytes        *int64               `json:"quota_bytes,omitempty"`
	UsedBytes         *int64               `json:"used_bytes,omitempty"`
	TrafficResetDay   *int                 `json:"traffic_reset_day,omitempty"`
	ExpiresAt         *string              `json:"expires_at,omitempty"`
	RateLimitBPS      *int64               `json:"rate_limit_bps,omitempty"`
	DeviceLimit       *int                 `json:"device_limit,omitempty"`
	Remark            *string              `json:"remark,omitempty"`
	Grants            *[]GrantRef          `json:"grants,omitempty"`
	ExtraLinks        *[]UserExtraLinkInput `json:"extra_links,omitempty"`
	CustomSubTokenHex string               `json:"custom_sub_token_hex,omitempty"` // optional preserved 32-hex token
	DryRun            bool                 `json:"dry_run,omitempty"`
}

// RenewUserInput extends expires_at idempotently without resetting used_bytes.
type RenewUserInput struct {
	OperationID string `json:"operation_id,omitempty"`
	ExtendDays  int    `json:"extend_days"`
}

func userCredAAD(userID, inboundID string, vid *int64) []byte {
	v := "phys"
	if vid != nil {
		v = fmt.Sprintf("v%d", *vid)
	}
	return []byte("user_inbound_credentials:" + userID + ":" + inboundID + ":" + v)
}

func userSubAAD(subID string) []byte {
	return []byte("user_subscriptions:token:" + subID)
}

// BeijingResetCycleKey computes the canonical monthly reset cycle key in Beijing time (UTC+8, 00:00:00)
// with end-of-month clamping (e.g. resetDay=31 in February clamps to Feb 28 or Feb 29 in leap years).
func BeijingResetCycleKey(nowUTC time.Time, resetDay int) string {
	if resetDay < 1 || resetDay > 31 {
		return ""
	}
	bj := nowUTC.In(beijingLoc)
	y, m, d := bj.Date()

	clampedThisMonth := clampDayInMonth(y, m, resetDay)
	if d >= clampedThisMonth {
		return fmt.Sprintf("%04d-%02d-%02d", y, int(m), clampedThisMonth)
	}
	// Before this month's reset date -> still in previous month's cycle.
	prev := time.Date(y, m, 1, 0, 0, 0, 0, beijingLoc).AddDate(0, -1, 0)
	py, pm, _ := prev.Date()
	clampedPrev := clampDayInMonth(py, pm, resetDay)
	return fmt.Sprintf("%04d-%02d-%02d", py, int(pm), clampedPrev)
}

func clampDayInMonth(year int, month time.Month, day int) int {
	lastDay := time.Date(year, month+1, 0, 0, 0, 0, 0, beijingLoc).Day()
	if day > lastDay {
		return lastDay
	}
	return day
}

// ListUsers returns all proxy users with their grants, subscriptions, and extra links.
func (s *Service) ListUsers(ctx context.Context) ([]ProxyUser, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, username, status, quota_bytes, used_bytes, traffic_reset_day, traffic_reset_cycle_key,
		       expires_at, rate_limit_bps, device_limit, ips_cleared_at, remark, created_at, updated_at
		FROM proxy_users
		ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ProxyUser, 0)
	for rows.Next() {
		u, err := scanUserRow(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	// Explicitly close rows before hydrating relations to avoid nested queries under MaxOpenConns(1).
	_ = rows.Close()

	// Batch-load active online IPs (45s freshness window) in one query.
	onlineByUser := make(map[string][]OnlineIPRecord)
	cutoff := db.FormatUTC(s.now().Add(-45 * time.Second))
	if ipRows, ipErr := s.db.QueryContext(ctx, `
		SELECT user_id, node_uuid, ip, last_seen_at
		FROM user_online_ips
		WHERE last_seen_at >= ?
		ORDER BY last_seen_at DESC
	`, cutoff); ipErr == nil {
		for ipRows.Next() {
			var rec OnlineIPRecord
			if ipRows.Scan(&rec.UserID, &rec.NodeUUID, &rec.IP, &rec.LastSeenAt) == nil {
				onlineByUser[rec.UserID] = append(onlineByUser[rec.UserID], rec)
			}
		}
		_ = ipRows.Close()
	}

	for i := range out {
		s.hydrateUserRelations(ctx, &out[i], false)
		if ips, ok := onlineByUser[out[i].ID]; ok {
			out[i].OnlineIPs = ips
		}
	}
	return out, nil
}

// GetUser loads a single proxy user with grants, subscriptions, and extra links.
func (s *Service) GetUser(ctx context.Context, id string) (*ProxyUser, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, username, status, quota_bytes, used_bytes, traffic_reset_day, traffic_reset_cycle_key,
		       expires_at, rate_limit_bps, device_limit, ips_cleared_at, remark, created_at, updated_at
		FROM proxy_users WHERE id = ?
	`, id)
	u, err := scanUserRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, apierr.NotFound(apierr.CodeNotFound, "proxy user not found")
		}
		return nil, err
	}
	s.hydrateUserRelations(ctx, &u, true)
	return &u, nil
}

func scanUserRow(sc rowScanner) (ProxyUser, error) {
	var u ProxyUser
	var expAt, ipsCleared sql.NullString
	err := sc.Scan(
		&u.ID, &u.Username, &u.Status, &u.QuotaBytes, &u.UsedBytes,
		&u.TrafficResetDay, &u.TrafficResetCycleKey, &expAt,
		&u.RateLimitBPS, &u.DeviceLimit, &ipsCleared, &u.Remark,
		&u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return ProxyUser{}, err
	}
	if expAt.Valid && expAt.String != "" {
		v := expAt.String
		u.ExpiresAt = &v
	}
	if ipsCleared.Valid && ipsCleared.String != "" {
		v := ipsCleared.String
		u.IPsClearedAt = &v
	}
	u.Grants = []GrantRef{}
	u.Subscriptions = []UserSubscriptionSummary{}
	u.ExtraLinks = []UserExtraLink{}
	u.OnlineIPs = []OnlineIPRecord{}
	return u, nil
}

func (s *Service) hydrateUserRelations(ctx context.Context, u *ProxyUser, includeOnlineIPs bool) {
	// Grants
	if rows, err := s.db.QueryContext(ctx, `
		SELECT g.inbound_id, g.virtual_inbound_id, i.name, COALESCE(v.name, '')
		FROM user_grants g
		JOIN inbounds i ON i.id = g.inbound_id
		LEFT JOIN virtual_inbounds v ON v.id = g.virtual_inbound_id
		WHERE g.user_id = ?
		ORDER BY i.sort_index ASC, g.id ASC
	`, u.ID); err == nil {
		for rows.Next() {
			var gr GrantRef
			var vid sql.NullInt64
			if rows.Scan(&gr.InboundID, &vid, &gr.InboundName, &gr.VirtualInboundName) == nil {
				if vid.Valid {
					v := vid.Int64
					gr.VirtualInboundID = &v
				}
				u.Grants = append(u.Grants, gr)
			}
		}
		_ = rows.Close()
	}

	// Subscriptions
	if rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, token_enc, enabled, created_at, rotated_at
		FROM user_subscriptions WHERE user_id = ? ORDER BY created_at ASC
	`, u.ID); err == nil {
		for rows.Next() {
			var sub UserSubscriptionSummary
			var enc string
			var en int
			if rows.Scan(&sub.ID, &sub.UserID, &enc, &en, &sub.CreatedAt, &sub.RotatedAt) == nil {
				sub.Enabled = en == 1
				if raw, derr := s.keys.Decrypt(crypto.PurposeUserCreds, enc, userSubAAD(sub.ID)); derr == nil {
					sub.Token = string(raw)
				}
				u.Subscriptions = append(u.Subscriptions, sub)
			}
		}
		_ = rows.Close()
	}

	// Extra Links
	if rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, kind, url, remark, name_prefix, enabled, expires_at, last_error, created_at, updated_at
		FROM user_extra_links WHERE user_id = ? ORDER BY created_at ASC
	`, u.ID); err == nil {
		for rows.Next() {
			var el UserExtraLink
			var en int
			var exp sql.NullString
			if rows.Scan(&el.ID, &el.UserID, &el.Kind, &el.URL, &el.Remark, &el.NamePrefix,
				&en, &exp, &el.LastError, &el.CreatedAt, &el.UpdatedAt) == nil {
				el.Enabled = en == 1
				if exp.Valid && exp.String != "" {
					v := exp.String
					el.ExpiresAt = &v
				}
				u.ExtraLinks = append(u.ExtraLinks, el)
			}
		}
		_ = rows.Close()
	}

	if includeOnlineIPs {
		if ips, err := s.ListOnlineIPs(ctx, u.ID); err == nil {
			u.OnlineIPs = ips
		}
	}
}

// CreateUser executes single-transaction user creation:
// saves user + direct quota limits -> inserts user_grants -> generates separate random credentials
// in user_inbound_credentials (zero derivation!) -> creates default 32-hex subscription -> saves extra links -> pushes nodes.
func (s *Service) CreateUser(ctx context.Context, in ProxyUserInput) (*ProxyUser, *DryRunResult, error) {
	username := strings.TrimSpace(in.Username)
	if username == "" {
		return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "username cannot be empty").WithField("username")
	}
	status := strings.ToLower(strings.TrimSpace(in.Status))
	if status == "" {
		status = "active"
	}
	if status != "active" && status != "disabled" && status != "expired" {
		return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid user status").
			WithField("status").WithAllowedValues("active", "disabled", "expired")
	}
	var quotaBytes, usedBytes, rateLimitBPS int64
	var resetDay, deviceLimit int
	if in.QuotaBytes != nil {
		if *in.QuotaBytes < 0 {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "quota_bytes must be >= 0").WithField("quota_bytes")
		}
		quotaBytes = *in.QuotaBytes
	}
	if in.UsedBytes != nil && *in.UsedBytes > 0 {
		usedBytes = *in.UsedBytes
	}
	if in.TrafficResetDay != nil {
		if *in.TrafficResetDay < 0 || *in.TrafficResetDay > 31 {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "traffic_reset_day must be 0..31").WithField("traffic_reset_day")
		}
		resetDay = *in.TrafficResetDay
	}
	if in.RateLimitBPS != nil && *in.RateLimitBPS > 0 {
		rateLimitBPS = *in.RateLimitBPS
	}
	if in.DeviceLimit != nil {
		if *in.DeviceLimit < 0 {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "device_limit must be >= 0").WithField("device_limit")
		}
		deviceLimit = *in.DeviceLimit
	}
	var expSQL sql.NullString
	if in.ExpiresAt != nil && strings.TrimSpace(*in.ExpiresAt) != "" {
		t, err := db.ParseUTC(strings.TrimSpace(*in.ExpiresAt))
		if err != nil {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "expires_at must be valid RFC3339 UTC timestamp").WithField("expires_at")
		}
		expSQL = sql.NullString{String: db.FormatUTC(t), Valid: true}
	}

	grants := []GrantRef{}
	if in.Grants != nil {
		grants = *in.Grants
	}

	if in.DryRun {
		return nil, &DryRunResult{
			DryRun:  true,
			Action:  "user.create",
			Summary: fmt.Sprintf("Create user %q with %d grants and quota %d bytes", username, len(grants), quotaBytes),
		}, nil
	}

	userID, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, nil, err
	}
	now := s.now()
	nowStr := db.FormatUTC(now)
	cycleKey := BeijingResetCycleKey(now, resetDay)
	remark := ""
	if in.Remark != nil {
		remark = strings.TrimSpace(*in.Remark)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO proxy_users(
			id, username, status, quota_bytes, used_bytes, traffic_reset_day, traffic_reset_cycle_key,
			expires_at, rate_limit_bps, device_limit, remark, created_at, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, userID, username, status, quotaBytes, usedBytes, resetDay, cycleKey,
		expSQL, rateLimitBPS, deviceLimit, remark, nowStr, nowStr); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, nil, apierr.Conflict(apierr.CodeConflict, fmt.Sprintf("username %q already exists", username)).WithField("username")
		}
		return nil, nil, fmt.Errorf("insert proxy user: %w", err)
	}

	// Replace grants + ensure separate random credentials in user_inbound_credentials.
	affectedNodes, err := s.replaceUserGrantsTx(ctx, tx, userID, grants, nowStr)
	if err != nil {
		return nil, nil, err
	}

	// Create default 32-hex subscription token.
	subToken := strings.ToLower(strings.TrimSpace(in.CustomSubTokenHex))
	if subToken == "" {
		subToken, err = crypto.RandomHex(16) // 32 lowercase hex chars
		if err != nil {
			return nil, nil, err
		}
	}
	if err := s.createSubscriptionTx(ctx, tx, userID, subToken, nowStr); err != nil {
		return nil, nil, err
	}

	// Save optional extra links.
	if in.ExtraLinks != nil {
		if err := s.replaceExtraLinksTx(ctx, tx, userID, *in.ExtraLinks, nowStr); err != nil {
			return nil, nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}

	var affectedInboundIDs []string
	for _, g := range grants {
		affectedInboundIDs = append(affectedInboundIDs, g.InboundID)
	}
	var linkedOutboundNodes []string
	for _, iid := range dedupStrings(affectedInboundIDs) {
		linkedOutboundNodes = append(linkedOutboundNodes, s.syncLinkedOutboundsForInbound(ctx, iid)...)
	}

	for _, nid := range dedupStrings(append(affectedNodes, linkedOutboundNodes...)) {
		_ = s.PushNodeSnapshot(ctx, nid)
	}
	s.notifySubDirty(ctx, []string{userID}, false)
	u, err := s.GetUser(ctx, userID)
	return u, nil, err
}

// UpdateUser updates user profile, direct quotas, grants (preserving credentials on revoke!), and extra links.
func (s *Service) UpdateUser(ctx context.Context, userID string, in ProxyUserInput) (*ProxyUser, *DryRunResult, error) {
	existing, err := s.GetUser(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	prevNodes := s.findUserGrantedNodes(ctx, userID)

	username := existing.Username
	if strings.TrimSpace(in.Username) != "" {
		username = strings.TrimSpace(in.Username)
	}
	status := existing.Status
	if strings.TrimSpace(in.Status) != "" {
		status = strings.ToLower(strings.TrimSpace(in.Status))
		if status != "active" && status != "disabled" && status != "expired" {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid status").
				WithField("status").WithAllowedValues("active", "disabled", "expired")
		}
	}
	quotaBytes := existing.QuotaBytes
	if in.QuotaBytes != nil {
		if *in.QuotaBytes < 0 {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "quota_bytes must be >= 0").WithField("quota_bytes")
		}
		quotaBytes = *in.QuotaBytes
	}
	usedBytes := existing.UsedBytes
	if in.UsedBytes != nil && *in.UsedBytes >= 0 {
		usedBytes = *in.UsedBytes
	}
	resetDay := existing.TrafficResetDay
	cycleKey := existing.TrafficResetCycleKey
	if in.TrafficResetDay != nil {
		if *in.TrafficResetDay < 0 || *in.TrafficResetDay > 31 {
			return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "traffic_reset_day must be 0..31").WithField("traffic_reset_day")
		}
		if *in.TrafficResetDay != existing.TrafficResetDay {
			resetDay = *in.TrafficResetDay
			// Immediately anchor current cycle key when reset day changes to avoid accidental clearing.
			cycleKey = BeijingResetCycleKey(s.now(), resetDay)
		}
	}
	rateLimit := existing.RateLimitBPS
	if in.RateLimitBPS != nil && *in.RateLimitBPS >= 0 {
		rateLimit = *in.RateLimitBPS
	}
	deviceLimit := existing.DeviceLimit
	if in.DeviceLimit != nil && *in.DeviceLimit >= 0 {
		deviceLimit = *in.DeviceLimit
	}
	remark := existing.Remark
	if in.Remark != nil {
		remark = strings.TrimSpace(*in.Remark)
	}
	var expSQL sql.NullString
	if existing.ExpiresAt != nil {
		expSQL = sql.NullString{String: *existing.ExpiresAt, Valid: true}
	}
	if in.ExpiresAt != nil {
		raw := strings.TrimSpace(*in.ExpiresAt)
		if raw == "" {
			expSQL = sql.NullString{Valid: false}
		} else {
			t, perr := db.ParseUTC(raw)
			if perr != nil {
				return nil, nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid expires_at timestamp").WithField("expires_at")
			}
			expSQL = sql.NullString{String: db.FormatUTC(t), Valid: true}
		}
	}

	if in.DryRun {
		return nil, &DryRunResult{
			DryRun:        true,
			Action:        "user.update",
			Summary:       fmt.Sprintf("Update user %q (status=%s, quota=%d)", username, status, quotaBytes),
			AffectedNodes: prevNodes,
		}, nil
	}

	nowStr := db.FormatUTC(s.now())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		UPDATE proxy_users
		SET username = ?, status = ?, quota_bytes = ?, used_bytes = ?, traffic_reset_day = ?,
		    traffic_reset_cycle_key = ?, expires_at = ?, rate_limit_bps = ?, device_limit = ?,
		    remark = ?, updated_at = ?
		WHERE id = ?
	`, username, status, quotaBytes, usedBytes, resetDay, cycleKey, expSQL, rateLimit, deviceLimit, remark, nowStr, userID); err != nil {
		return nil, nil, err
	}

	nextNodes := prevNodes
	if in.Grants != nil {
		// Three-table separation: deleting grants NEVER deletes user_inbound_credentials!
		nextNodes, err = s.replaceUserGrantsTx(ctx, tx, userID, *in.Grants, nowStr)
		if err != nil {
			return nil, nil, err
		}
	}
	if in.ExtraLinks != nil {
		if err := s.replaceExtraLinksTx(ctx, tx, userID, *in.ExtraLinks, nowStr); err != nil {
			return nil, nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}

	var affectedInboundIDs []string
	for _, g := range existing.Grants {
		affectedInboundIDs = append(affectedInboundIDs, g.InboundID)
	}
	if in.Grants != nil {
		for _, g := range *in.Grants {
			affectedInboundIDs = append(affectedInboundIDs, g.InboundID)
		}
	}
	var linkedOutboundNodes []string
	for _, iid := range dedupStrings(affectedInboundIDs) {
		linkedOutboundNodes = append(linkedOutboundNodes, s.syncLinkedOutboundsForInbound(ctx, iid)...)
	}

	allNodes := dedupStrings(append(prevNodes, nextNodes...))
	// If transitioned to disabled, immediately kick active sessions via proxy.user.revoke!
	if status == "disabled" && existing.Status != "disabled" {
		s.broadcastUserRevoke(ctx, allNodes, userID, "user_disabled")
	}
	for _, nid := range dedupStrings(append(allNodes, linkedOutboundNodes...)) {
		_ = s.PushNodeSnapshot(ctx, nid)
	}
	s.notifySubDirty(ctx, []string{userID}, false)
	u, err := s.GetUser(ctx, userID)
	return u, nil, err
}

// DeleteUser cascades grants, credentials, ledgers, subscriptions, online IPs, extra links,
// pushes revoke + snapshot to all affected nodes, and removes CF KV subscription keys.
func (s *Service) DeleteUser(ctx context.Context, userID string) error {
	existing, err := s.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	nodes := s.findUserGrantedNodes(ctx, userID)
	var oldTokens []string
	for _, sub := range existing.Subscriptions {
		if sub.Token != "" {
			oldTokens = append(oldTokens, sub.Token)
		}
	}

	if _, err := s.db.ExecContext(ctx, `DELETE FROM proxy_users WHERE id = ?`, userID); err != nil {
		return err
	}
	var deletedGrantInbounds []string
	for _, g := range existing.Grants {
		deletedGrantInbounds = append(deletedGrantInbounds, g.InboundID)
	}
	var linkedOutboundNodes []string
	for _, iid := range dedupStrings(deletedGrantInbounds) {
		linkedOutboundNodes = append(linkedOutboundNodes, s.syncLinkedOutboundsForInbound(ctx, iid)...)
	}
	s.broadcastUserRevoke(ctx, nodes, userID, "user_deleted")
	for _, nid := range dedupStrings(append(nodes, linkedOutboundNodes...)) {
		_ = s.PushNodeSnapshot(ctx, nid)
	}
	for _, tok := range oldTokens {
		s.notifySubDeleted(ctx, tok)
	}
	return nil
}

// replaceUserGrantsTx replaces rows in user_grants ONLY, and ensures an independent random credential
// exists in user_inbound_credentials for every newly granted (inbound_id, virtual_inbound_id).
// Revoked grants keep their existing user_inbound_credentials intact so re-granting preserves the exact password!
func (s *Service) replaceUserGrantsTx(ctx context.Context, tx *sql.Tx, userID string, grants []GrantRef, nowStr string) ([]string, error) {
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_grants WHERE user_id = ?`, userID); err != nil {
		return nil, err
	}
	var nodes []string
	for _, g := range grants {
		var sourceType, protocol, settingsJSON string
		var nodeUUID sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT source_type, node_uuid, protocol, settings_json FROM inbounds WHERE id = ?`, g.InboundID).
			Scan(&sourceType, &nodeUUID, &protocol, &settingsJSON)
		if err != nil {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("granted inbound %q not found", g.InboundID)).WithField("grants")
		}
		if sourceType == InboundSourceExternal {
			if g.VirtualInboundID != nil {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "external inbounds do not support virtual inbounds").WithField("grants")
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT OR IGNORE INTO user_grants(user_id, inbound_id, virtual_inbound_id, created_at)
				VALUES(?, ?, NULL, ?)
			`, userID, g.InboundID, nowStr); err != nil {
				return nil, err
			}
			continue
		}
		if g.VirtualInboundID != nil {
			var cnt int
			_ = tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM virtual_inbounds WHERE id = ? AND inbound_id = ?`,
				*g.VirtualInboundID, g.InboundID).Scan(&cnt)
			if cnt == 0 {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "granted virtual_inbound_id does not belong to inbound").WithField("grants")
			}
		}
		if nodeUUID.Valid && nodeUUID.String != "" {
			nodes = append(nodes, nodeUUID.String)
		}

		var vidSQL sql.NullInt64
		if g.VirtualInboundID != nil {
			vidSQL = sql.NullInt64{Int64: *g.VirtualInboundID, Valid: true}
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO user_grants(user_id, inbound_id, virtual_inbound_id, created_at)
			VALUES(?, ?, ?, ?)
		`, userID, g.InboundID, vidSQL, nowStr); err != nil {
			return nil, err
		}

		// Ensure credential exists in user_inbound_credentials; NEVER overwrite if already present!
		var credCount int
		if g.VirtualInboundID == nil {
			_ = tx.QueryRowContext(ctx, `
				SELECT COUNT(1) FROM user_inbound_credentials WHERE user_id = ? AND inbound_id = ? AND virtual_inbound_id IS NULL
			`, userID, g.InboundID).Scan(&credCount)
		} else {
			_ = tx.QueryRowContext(ctx, `
				SELECT COUNT(1) FROM user_inbound_credentials WHERE user_id = ? AND inbound_id = ? AND virtual_inbound_id = ?
			`, userID, g.InboundID, *g.VirtualInboundID).Scan(&credCount)
		}
		if credCount == 0 {
			var st InboundSettings
			_ = json.Unmarshal([]byte(settingsJSON), &st)
			uidVal, secretVal, err := generateRandomCredentialForProtocol(protocol, credParamForInbound(protocol, st))
			if err != nil {
				return nil, err
			}
			enc, err := s.keys.Encrypt(crypto.PurposeUserCreds, []byte(secretVal), userCredAAD(userID, g.InboundID, g.VirtualInboundID))
			if err != nil {
				return nil, err
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO user_inbound_credentials(user_id, inbound_id, virtual_inbound_id, uuid, secret_enc, enabled, rotated_at, created_at)
				VALUES(?, ?, ?, ?, ?, 1, ?, ?)
			`, userID, g.InboundID, vidSQL, uidVal, enc, nowStr, nowStr); err != nil {
				return nil, err
			}
		}
	}
	return dedupStrings(nodes), nil
}

func credParamForInbound(protocol string, st InboundSettings) string {
	if protocol == "mtproto" {
		return st.MTProtoDomain
	}
	return st.SSMethod
}

// generateRandomCredentialForProtocol uses ONLY pure CSPRNG generators from shared/crypto.
// ZERO legacy HMAC / UUIDv5 / SS-2022 formula derivation!
func generateRandomCredentialForProtocol(protocol, param string) (uuidVal string, secret string, err error) {
	switch protocol {
	case "vless", "vmess":
		u, err := crypto.NewUUIDv4()
		return u, u, err
	case "tuic":
		u, err := crypto.NewUUIDv4()
		if err != nil {
			return "", "", err
		}
		p, err := crypto.RandomBase62(22)
		return u, p, err
	case "shadowsocks":
		if strings.HasPrefix(param, "2022-blake3-") {
			k, err := crypto.RandomSS2022Key(param)
			return "", k, err
		}
		p, err := crypto.RandomBase62(22)
		return "", p, err
	case "mtproto":
		sec, err := GenerateMTProtoFakeTLSSecret(param)
		return "", sec, err
	default: // trojan, hysteria2, anytls, http, socks
		p, err := crypto.RandomBase62(22)
		return "", p, err
	}
}

func (s *Service) createSubscriptionTx(ctx context.Context, tx *sql.Tx, userID, rawToken, nowStr string) error {
	subID, err := crypto.NewUUIDv4()
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(rawToken))
	tokenHash := hex.EncodeToString(sum[:])
	tokenEnc, err := s.keys.Encrypt(crypto.PurposeUserCreds, []byte(rawToken), userSubAAD(subID))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO user_subscriptions(id, user_id, token_sha256, token_enc, enabled, created_at, rotated_at)
		VALUES(?, ?, ?, ?, 1, ?, ?)
	`, subID, userID, tokenHash, tokenEnc, nowStr, nowStr)
	return err
}

func (s *Service) replaceExtraLinksTx(ctx context.Context, tx *sql.Tx, userID string, links []UserExtraLinkInput, nowStr string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_extra_links WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, l := range links {
		kind := strings.ToLower(strings.TrimSpace(l.Kind))
		if kind != "link" && kind != "subscription" {
			return apierr.BadRequest(apierr.CodeValidationFailed, "extra link kind must be 'link' or 'subscription'").
				WithField("extra_links.kind").WithAllowedValues("link", "subscription")
		}
		u := strings.TrimSpace(l.URL)
		if u == "" {
			return apierr.BadRequest(apierr.CodeValidationFailed, "extra link url is required").WithField("extra_links.url")
		}
		en := true
		if l.Enabled != nil {
			en = *l.Enabled
		}
		var expSQL sql.NullString
		if l.ExpiresAt != nil && strings.TrimSpace(*l.ExpiresAt) != "" {
			t, err := db.ParseUTC(strings.TrimSpace(*l.ExpiresAt))
			if err != nil {
				return apierr.BadRequest(apierr.CodeValidationFailed, "invalid extra_link expires_at")
			}
			expSQL = sql.NullString{String: db.FormatUTC(t), Valid: true}
		}
		lid, err := crypto.NewUUIDv4()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO user_extra_links(id, user_id, kind, url, remark, name_prefix, enabled, expires_at, created_at, updated_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, lid, userID, kind, u, strings.TrimSpace(l.Remark), strings.TrimSpace(l.NamePrefix),
			boolToInt(en), expSQL, nowStr, nowStr); err != nil {
			return err
		}
	}
	return nil
}

// ListUserCredentials returns all credentials for a user.
func (s *Service) ListUserCredentials(ctx context.Context, userID string) ([]UserCredentialSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, inbound_id, virtual_inbound_id, uuid, enabled, rotated_at, created_at
		FROM user_inbound_credentials WHERE user_id = ? ORDER BY id ASC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]UserCredentialSummary, 0)
	for rows.Next() {
		var c UserCredentialSummary
		var vid sql.NullInt64
		var en int
		if err := rows.Scan(&c.ID, &c.UserID, &c.InboundID, &vid, &c.UUID, &en, &c.RotatedAt, &c.CreatedAt); err != nil {
			return nil, err
		}
		if vid.Valid {
			v := vid.Int64
			c.VirtualInboundID = &v
		}
		c.Enabled = en == 1
		out = append(out, c)
	}
	return out, rows.Err()
}

// RotateUserCredentials rotates random credentials for either a single (inbound_id, virtual_inbound_id)
// or all credentials belonging to userID if inboundID == "".
func (s *Service) RotateUserCredentials(ctx context.Context, userID, inboundID string, virtualInboundID *int64) (int, error) {
	if _, err := s.GetUser(ctx, userID); err != nil {
		return 0, err
	}
	q := `
		SELECT c.id, c.inbound_id, c.virtual_inbound_id, COALESCE(i.node_uuid, ''), i.protocol, i.settings_json
		FROM user_inbound_credentials c
		JOIN inbounds i ON i.id = c.inbound_id
		WHERE c.user_id = ? AND i.source_type = 'managed'`
	args := []any{userID}
	if strings.TrimSpace(inboundID) != "" {
		q += " AND c.inbound_id = ?"
		args = append(args, strings.TrimSpace(inboundID))
		if virtualInboundID == nil {
			q += " AND c.virtual_inbound_id IS NULL"
		} else {
			q += " AND c.virtual_inbound_id = ?"
			args = append(args, *virtualInboundID)
		}
	}

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	type credRow struct {
		id           int64
		inboundID    string
		vid          *int64
		nodeUUID     string
		protocol     string
		settingsJSON string
	}
	var targets []credRow
	for rows.Next() {
		var cr credRow
		var vid sql.NullInt64
		if rows.Scan(&cr.id, &cr.inboundID, &vid, &cr.nodeUUID, &cr.protocol, &cr.settingsJSON) == nil {
			if vid.Valid {
				v := vid.Int64
				cr.vid = &v
			}
			targets = append(targets, cr)
		}
	}
	_ = rows.Close()

	nowStr := db.FormatUTC(s.now())
	var nodes []string
	var rotatedInboundIDs []string
	for _, cr := range targets {
		var st InboundSettings
		_ = json.Unmarshal([]byte(cr.settingsJSON), &st)
		uidVal, secretVal, err := generateRandomCredentialForProtocol(cr.protocol, credParamForInbound(cr.protocol, st))
		if err != nil {
			return 0, err
		}
		enc, err := s.keys.Encrypt(crypto.PurposeUserCreds, []byte(secretVal), userCredAAD(userID, cr.inboundID, cr.vid))
		if err != nil {
			return 0, err
		}
		if _, err := s.db.ExecContext(ctx, `
			UPDATE user_inbound_credentials
			SET uuid = ?, secret_enc = ?, enabled = 1, rotated_at = ?
			WHERE id = ?
		`, uidVal, enc, nowStr, cr.id); err != nil {
			return 0, err
		}
		nodes = append(nodes, cr.nodeUUID)
		rotatedInboundIDs = append(rotatedInboundIDs, cr.inboundID)
	}

	var linkedOutboundNodes []string
	for _, iid := range dedupStrings(rotatedInboundIDs) {
		linkedOutboundNodes = append(linkedOutboundNodes, s.syncLinkedOutboundsForInbound(ctx, iid)...)
	}
	for _, nid := range dedupStrings(append(nodes, linkedOutboundNodes...)) {
		_ = s.PushNodeSnapshot(ctx, nid)
	}
	s.notifySubDirty(ctx, []string{userID}, false)
	return len(targets), nil
}

// RevokeUserCredential soft-disables a credential row (enabled = 0) and pushes node snapshot.
func (s *Service) RevokeUserCredential(ctx context.Context, userID string, credID int64) error {
	var inboundID string
	var nodeUUID sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT c.inbound_id, i.node_uuid FROM user_inbound_credentials c
		JOIN inbounds i ON i.id = c.inbound_id
		WHERE c.id = ? AND c.user_id = ?
	`, credID, userID).Scan(&inboundID, &nodeUUID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return apierr.NotFound(apierr.CodeNotFound, "credential not found")
		}
		return err
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE user_inbound_credentials SET enabled = 0 WHERE id = ?`, credID); err != nil {
		return err
	}
	linkedOutboundNodes := s.syncLinkedOutboundsForInbound(ctx, inboundID)
	var pushNodes []string
	if nodeUUID.Valid && nodeUUID.String != "" {
		pushNodes = append(pushNodes, nodeUUID.String)
	}
	pushNodes = dedupStrings(append(pushNodes, linkedOutboundNodes...))
	for _, nid := range pushNodes {
		_ = s.PushNodeSnapshot(ctx, nid)
	}
	s.notifySubDirty(ctx, []string{userID}, false)
	return nil
}

// RotateUserSubscription rotates the user's 32-hex subscription token (Panel-only; never exposed on CF edge!),
// deleting old CF KV sub:<old_token> and triggering sync for sub:<new_token>.
func (s *Service) RotateUserSubscription(ctx context.Context, userID string) (*UserSubscriptionSummary, error) {
	u, err := s.GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	var oldToken string
	if len(u.Subscriptions) > 0 {
		oldToken = u.Subscriptions[0].Token
	}

	newToken, err := crypto.RandomHex(16)
	if err != nil {
		return nil, err
	}
	nowStr := db.FormatUTC(s.now())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if len(u.Subscriptions) > 0 {
		subID := u.Subscriptions[0].ID
		sum := sha256.Sum256([]byte(newToken))
		hash := hex.EncodeToString(sum[:])
		enc, err := s.keys.Encrypt(crypto.PurposeUserCreds, []byte(newToken), userSubAAD(subID))
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE user_subscriptions SET token_sha256 = ?, token_enc = ?, enabled = 1, rotated_at = ? WHERE id = ?
		`, hash, enc, nowStr, subID); err != nil {
			return nil, err
		}
	} else {
		if err := s.createSubscriptionTx(ctx, tx, userID, newToken, nowStr); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	if oldToken != "" {
		s.notifySubDeleted(ctx, oldToken)
	}
	s.notifySubDirty(ctx, []string{userID}, false)

	refreshed, err := s.GetUser(ctx, userID)
	if err != nil || len(refreshed.Subscriptions) == 0 {
		return nil, err
	}
	sub := refreshed.Subscriptions[0]
	subPath := "s"
	subBase := ""
	if s.cfSvc != nil {
		if ecfg, eerr := s.cfSvc.GetEdgeConfig(ctx); eerr == nil && ecfg != nil {
			subBase = strings.TrimRight(strings.TrimSpace(ecfg.SubBaseURL), "/")
			if sp := strings.Trim(strings.TrimSpace(ecfg.SubPath), "/"); sp != "" {
				subPath = sp
			}
		}
	}
	if sub.Token != "" {
		if subBase != "" {
			sub.SubscriptionURL = fmt.Sprintf("%s/%s/%s", subBase, subPath, sub.Token)
		} else {
			sub.SubscriptionURL = fmt.Sprintf("/%s/%s", subPath, sub.Token)
		}
	}
	return &sub, nil
}

// RenewUser extends expires_at (from max(now, expires_at)), promotes expired -> active (keeps disabled unchanged),
// and strictly DOES NOT reset used_bytes (Spec Section 2.7.B). Idempotent via operation_id.
func (s *Service) RenewUser(ctx context.Context, userID string, in RenewUserInput) (*ProxyUser, error) {
	if in.ExtendDays <= 0 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "extend_days must be positive").WithField("extend_days")
	}

	if opID := strings.TrimSpace(in.OperationID); opID != "" {
		scope := "user.renew:" + userID
		rawReq, _ := json.Marshal(in)
		_, body, hit, err := s.handleIdempotency(ctx, scope, "renew:"+userID+":"+opID, rawReq)
		if err != nil {
			return nil, err
		}
		if hit {
			var cached ProxyUser
			if json.Unmarshal(body, &cached) == nil {
				return &cached, nil
			}
		}
	}

	u, err := s.GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}

	now := s.now()
	base := now
	if u.ExpiresAt != nil && *u.ExpiresAt != "" {
		if curExp, perr := db.ParseUTC(*u.ExpiresAt); perr == nil && curExp.After(now) {
			base = curExp
		}
	}
	newExp := base.AddDate(0, 0, in.ExtendDays)
	newStatus := u.Status
	if newStatus == "expired" {
		newStatus = "active"
	}
	// Note: disabled stays disabled; used_bytes is NEVER reset by renew!
	_, err = s.db.ExecContext(ctx, `
		UPDATE proxy_users SET expires_at = ?, status = ?, updated_at = ? WHERE id = ?
	`, db.FormatUTC(newExp), newStatus, db.FormatUTC(now), userID)
	if err != nil {
		return nil, err
	}

	updated, err := s.GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if opID := strings.TrimSpace(in.OperationID); opID != "" {
		rawReq, _ := json.Marshal(in)
		s.saveIdempotency(ctx, "user.renew:"+userID, "renew:"+userID+":"+opID, rawReq, 200, updated)
	}

	s.pushUserSyncQuota(ctx, updated, "")
	if u.Status == "expired" || (u.ExpiresAt != nil && *u.ExpiresAt != "" && func() bool { t, e := db.ParseUTC(*u.ExpiresAt); return e == nil && !t.After(now) }()) {
		var grantInbs []string
		for _, g := range updated.Grants {
			grantInbs = append(grantInbs, g.InboundID)
		}
		var linkedNodes []string
		for _, iid := range dedupStrings(grantInbs) {
			linkedNodes = append(linkedNodes, s.syncLinkedOutboundsForInbound(ctx, iid)...)
		}
		for _, nid := range dedupStrings(append(s.findUserGrantedNodes(ctx, userID), linkedNodes...)) {
			_ = s.PushNodeSnapshot(ctx, nid)
		}
	}
	s.notifySubDirty(ctx, []string{userID}, false)
	return updated, nil
}

// TopupUser adds extraBytes to quota_bytes and immediately pushes proxy.user.sync_quota.
func (s *Service) TopupUser(ctx context.Context, userID string, extraBytes int64) (*ProxyUser, error) {
	if extraBytes <= 0 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "extra_bytes must be positive").WithField("extra_bytes")
	}
	if _, err := s.GetUser(ctx, userID); err != nil {
		return nil, err
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE proxy_users SET quota_bytes = quota_bytes + ?, updated_at = ? WHERE id = ?
	`, extraBytes, db.FormatUTC(s.now()), userID)
	if err != nil {
		return nil, err
	}
	updated, err := s.GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	s.pushUserSyncQuota(ctx, updated, "")
	s.notifySubDirty(ctx, []string{userID}, false)
	return updated, nil
}

// ResetUserUsage resets used_bytes to 0, records usage_reset_at cutoff, and immediately pushes proxy.user.sync_quota.
func (s *Service) ResetUserUsage(ctx context.Context, userID string) (*ProxyUser, error) {
	if _, err := s.GetUser(ctx, userID); err != nil {
		return nil, err
	}
	nowStr := db.FormatUTC(s.now())
	_, err := s.db.ExecContext(ctx, `
		UPDATE proxy_users SET used_bytes = 0, usage_reset_at = ?, updated_at = ? WHERE id = ?
	`, nowStr, nowStr, userID)
	if err != nil {
		return nil, err
	}
	updated, err := s.GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	s.pushUserSyncQuota(ctx, updated, "")
	s.notifySubDirty(ctx, []string{userID}, false)
	return updated, nil
}

// CheckMonthlyResets checks all users with traffic_reset_day > 0 against BeijingResetCycleKey(now, reset_day).
// Any user whose cycle key advanced has used_bytes reset to 0 and receives proxy.user.sync_quota across all nodes.
func (s *Service) CheckMonthlyResets(ctx context.Context) (int, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, traffic_reset_day, traffic_reset_cycle_key
		FROM proxy_users
		WHERE traffic_reset_day > 0
	`)
	if err != nil {
		return 0, err
	}
	type item struct {
		id       string
		resetDay int
		cycleKey string
	}
	var list []item
	for rows.Next() {
		var it item
		if rows.Scan(&it.id, &it.resetDay, &it.cycleKey) == nil {
			list = append(list, it)
		}
	}
	_ = rows.Close()

	now := s.now()
	resetCount := 0
	for _, it := range list {
		expectedKey := BeijingResetCycleKey(now, it.resetDay)
		if expectedKey == "" || expectedKey == it.cycleKey {
			continue
		}
		if it.cycleKey == "" {
			// Anchor initial cycle key without wiping existing usage.
			_, _ = s.db.ExecContext(ctx, `UPDATE proxy_users SET traffic_reset_cycle_key = ? WHERE id = ?`, expectedKey, it.id)
			continue
		}
		nowStr := db.FormatUTC(now)
		if _, err := s.db.ExecContext(ctx, `
			UPDATE proxy_users SET used_bytes = 0, usage_reset_at = ?, traffic_reset_cycle_key = ?, updated_at = ? WHERE id = ?
		`, nowStr, expectedKey, nowStr, it.id); err != nil {
			continue
		}
		if u, err := s.GetUser(ctx, it.id); err == nil {
			s.pushUserSyncQuota(ctx, u, "")
			s.notifySubDirty(ctx, []string{it.id}, false)
		}
		resetCount++
	}
	return resetCount, nil
}

// checkInlineMonthlyReset checks a single user inline during metrics.usage ingestion.
func (s *Service) checkInlineMonthlyReset(ctx context.Context, userID string) {
	var resetDay int
	var cycleKey string
	if err := s.db.QueryRowContext(ctx, `
		SELECT traffic_reset_day, traffic_reset_cycle_key FROM proxy_users WHERE id = ?
	`, userID).Scan(&resetDay, &cycleKey); err != nil || resetDay <= 0 {
		return
	}
	now := s.now()
	expected := BeijingResetCycleKey(now, resetDay)
	if expected == "" || expected == cycleKey {
		return
	}
	if cycleKey == "" {
		_, _ = s.db.ExecContext(ctx, `UPDATE proxy_users SET traffic_reset_cycle_key = ? WHERE id = ?`, expected, userID)
		return
	}
	nowStr := db.FormatUTC(now)
	_, _ = s.db.ExecContext(ctx, `
		UPDATE proxy_users SET used_bytes = 0, usage_reset_at = ?, traffic_reset_cycle_key = ?, updated_at = ? WHERE id = ?
	`, nowStr, expected, nowStr, userID)
	if u, err := s.GetUser(ctx, userID); err == nil {
		s.pushUserSyncQuota(ctx, u, "")
	}
}

// ListOnlineIPs returns active public IPs for userID within the 45-second freshness window.
func (s *Service) ListOnlineIPs(ctx context.Context, userID string) ([]OnlineIPRecord, error) {
	cutoff := db.FormatUTC(s.now().Add(-45 * time.Second))
	rows, err := s.db.QueryContext(ctx, `
		SELECT user_id, node_uuid, ip, last_seen_at
		FROM user_online_ips
		WHERE user_id = ? AND last_seen_at >= ?
		ORDER BY last_seen_at DESC
	`, userID, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]OnlineIPRecord, 0)
	for rows.Next() {
		var rec OnlineIPRecord
		if err := rows.Scan(&rec.UserID, &rec.NodeUUID, &rec.IP, &rec.LastSeenAt); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// KickUser broadcasts a disconnect-only proxy.user.revoke (DisconnectOnly=true) to all granted online nodes
// to immediately drop active sessions WITHOUT blacklisting the active user in Agent denied.json.
func (s *Service) KickUser(ctx context.Context, userID string) (int, error) {
	if _, err := s.GetUser(ctx, userID); err != nil {
		return 0, err
	}
	nodes := s.findUserGrantedNodes(ctx, userID)
	s.broadcastUserRevokeWithMode(ctx, nodes, userID, "admin_force_kick", true)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM user_online_ips WHERE user_id = ?`, userID)
	return len(nodes), nil
}

// ClearOnlineIPs clears recorded online IPs, updates ips_cleared_at, and broadcasts proxy.user.clear_ips.
func (s *Service) ClearOnlineIPs(ctx context.Context, userID string) error {
	if _, err := s.GetUser(ctx, userID); err != nil {
		return err
	}
	nowStr := db.FormatUTC(s.now())
	_, err := s.db.ExecContext(ctx, `UPDATE proxy_users SET ips_cleared_at = ?, updated_at = ? WHERE id = ?`, nowStr, nowStr, userID)
	if err != nil {
		return err
	}
	_, _ = s.db.ExecContext(ctx, `DELETE FROM user_online_ips WHERE user_id = ?`, userID)

	nodes := s.findUserGrantedNodes(ctx, userID)
	if s.hub != nil {
		for _, nid := range nodes {
			if !s.isNodeOnline(nid) {
				continue
			}
			reqID, _ := crypto.NewUUIDv4()
			if frame, err := wsproto.NewFrame(wsproto.TypeProxyUserClearIPs, reqID, 0, wsproto.ProxyUserClearIPsPayload{UserID: userID}); err == nil {
				_ = s.hub.SendFrame(nid, frame)
			}
		}
	}
	return nil
}

func (s *Service) findUserGrantedNodes(ctx context.Context, userID string) []string {
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT i.node_uuid
		FROM user_grants g
		JOIN inbounds i ON i.id = g.inbound_id
		WHERE g.user_id = ? AND i.node_uuid IS NOT NULL AND i.node_uuid != ''
	`, userID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var nodes []string
	for rows.Next() {
		var nid string
		if rows.Scan(&nid) == nil {
			nodes = append(nodes, nid)
		}
	}
	return nodes
}

func (s *Service) broadcastUserRevoke(ctx context.Context, nodes []string, userID, reason string) {
	s.broadcastUserRevokeWithMode(ctx, nodes, userID, reason, false)
}

func (s *Service) broadcastUserRevokeWithMode(ctx context.Context, nodes []string, userID, reason string, disconnectOnly bool) {
	if s.hub == nil {
		return
	}
	for _, nid := range dedupStrings(nodes) {
		if !s.isNodeOnline(nid) {
			continue
		}
		reqID, _ := crypto.NewUUIDv4()
		if frame, err := wsproto.NewFrame(wsproto.TypeProxyUserRevoke, reqID, 0, wsproto.ProxyUserRevokePayload{
			UserID:         userID,
			Reason:         reason,
			DisconnectOnly: disconnectOnly,
		}); err == nil {
			_ = s.hub.SendFrame(nid, frame)
		}
	}
}

// pushUserSyncQuota pushes proxy.user.sync_quota to all granted nodes (optionally excluding sourceNodeUUID).
func (s *Service) pushUserSyncQuota(ctx context.Context, u *ProxyUser, excludeNodeUUID string) {
	if s.hub == nil || u == nil {
		return
	}
	var expUnix int64
	if u.ExpiresAt != nil && *u.ExpiresAt != "" {
		if t, err := db.ParseUTC(*u.ExpiresAt); err == nil {
			expUnix = t.Unix()
		}
	}
	payload := wsproto.ProxyUserSyncQuotaPayload{
		UserID:       u.ID,
		QuotaBytes:   u.QuotaBytes,
		UsedBytes:    u.UsedBytes,
		RateLimitBPS: u.RateLimitBPS,
		DeviceLimit:  u.DeviceLimit,
		ExpiresAt:    expUnix,
		Exhausted:    u.QuotaBytes > 0 && u.UsedBytes >= u.QuotaBytes,
	}
	for _, nid := range s.findUserGrantedNodes(ctx, u.ID) {
		if nid == excludeNodeUUID || !s.isNodeOnline(nid) {
			continue
		}
		reqID, _ := crypto.NewUUIDv4()
		if frame, err := wsproto.NewFrame(wsproto.TypeProxyUserSyncQuota, reqID, 0, payload); err == nil {
			_ = s.hub.SendFrame(nid, frame)
		}
	}
}

// isPublicOnlineIP filters out loopback and unspecified addresses before storing in user_online_ips.
func isPublicOnlineIP(raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return !addr.IsLoopback() && !addr.IsUnspecified()
}
