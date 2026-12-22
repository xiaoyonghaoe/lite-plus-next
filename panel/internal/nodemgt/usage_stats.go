package nodemgt

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const settingKeyStatsEnabled = "stats_enabled"

// NodeUsageRow summarizes traffic per (inbound, virtual_inbound) for the Node Usage tab.
type NodeUsageRow struct {
	NodeUUID           string `json:"node_uuid"`
	NodeName           string `json:"node_name"`
	InboundID          string `json:"inbound_id"`
	InboundName        string `json:"inbound_name"`
	VirtualInboundID   *int64 `json:"virtual_inbound_id,omitempty"`
	VirtualInboundName string `json:"virtual_inbound_name,omitempty"`
	DisplayLabel       string `json:"display_label"` // "<inbound_name>" or "<inbound_name> [<virtual_name>]"
	UploadBytes        int64  `json:"upload_bytes"`
	DownloadBytes      int64  `json:"download_bytes"`
	TotalBytes         int64  `json:"total_bytes"`
}

// NodeUsageStatsResponse is returned by GET /api/v1/stats/nodes.
type NodeUsageStatsResponse struct {
	Range         string         `json:"range"` // 1d | 3d | 7d
	TotalUpload   int64          `json:"total_upload"`
	TotalDownload int64          `json:"total_download"`
	TotalBytes    int64          `json:"total_bytes"`
	ActiveNodes   int            `json:"active_nodes"`
	Items         []NodeUsageRow `json:"items"`
}

// TimeBucketPoint represents one stacked upload/download bar in the domain analytics chart.
type TimeBucketPoint struct {
	BucketStart   string `json:"bucket_start"`
	UploadBytes   int64  `json:"upload_bytes"`
	DownloadBytes int64  `json:"download_bytes"`
}

// DomainHeatmapRow represents one root domain row in the Top-20 domain heatmap matrix.
type DomainHeatmapRow struct {
	RootDomain    string           `json:"root_domain"`
	UploadBytes   int64            `json:"upload_bytes"`
	DownloadBytes int64            `json:"download_bytes"`
	TotalBytes    int64            `json:"total_bytes"`
	Buckets       map[string]int64 `json:"buckets"` // bucket_start -> total bytes
}

// DomainStatsResponse is returned by GET /api/v1/stats/domains.
type DomainStatsResponse struct {
	Window      string             `json:"window"`      // 30m | 24h | 7d | custom
	Granularity string             `json:"granularity"` // 5m | 30m | 1d
	Series      []TimeBucketPoint  `json:"series"`
	TopDomains  []DomainHeatmapRow `json:"top_domains"`
}

// GetStatsEnabled reads the global traffic/domain stats switch from system_settings (default true).
func (s *Service) GetStatsEnabled(ctx context.Context) bool {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, settingKeyStatsEnabled).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return true
	}
	return v != "false" && v != "0"
}

// SetStatsEnabled updates the global traffic/domain stats switch and pushes snapshots to online nodes.
func (s *Service) SetStatsEnabled(ctx context.Context, enabled bool) error {
	val := "true"
	if !enabled {
		val = "false"
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO system_settings(key, value, updated_at) VALUES(?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
	`, settingKeyStatsEnabled, val, db.FormatUTC(s.now()))
	if err != nil {
		return err
	}
	if s.hub != nil {
		for _, nid := range s.hub.OnlineNodes() {
			_ = s.PushNodeSnapshot(ctx, nid)
		}
	}
	return nil
}

// HandleMetricsUsage processes incoming Agent `metrics.usage` frames (Spec Section 2.7.C):
// 1. Deduplicates each user's delta via QuotaLedger SHA256("usage:"+node+":"+batchID+":"+userID).
// 2. Runs inline monthly reset check before incrementing proxy_users.used_bytes.
// 3. Triggers cross-node proxy.user.sync_quota when exhausted OR crossing any 10% quota bucket.
// 4. Upserts 45s user_online_ips (filtering loopback/unspecified).
// 5. Records 3-tier rolling stats buckets (5m 30m -> 30m 24h -> 1d 7d, Top-20 root domains).
// 6. Replies with metrics.usage.ack(batch_id).
func (s *Service) HandleMetricsUsage(ctx context.Context, nodeUUID string, frame wsproto.Frame) (*wsproto.Frame, error) {
	var payload wsproto.UsageMetricsPayload
	if err := frame.DecodePayload(&payload); err != nil {
		return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid metrics.usage payload")
	}
	if strings.TrimSpace(payload.BatchID) == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "metrics.usage missing batch_id")
	}

	now := s.now()
	nowStr := db.FormatUTC(now)
	ts := now
	if payload.WindowTo > 0 {
		ts = time.Unix(payload.WindowTo, 0).UTC()
	}

	// Aggregate deltas by user_id for QuotaLedger deduplication & cross-node sync.
	type userDelta struct {
		up   int64
		down int64
	}
	perUser := make(map[string]*userDelta)
	for _, rec := range payload.Records {
		if rec.UserID == "" || wsproto.IsInternalRelayUser(rec.UserID) || (rec.UploadBytes <= 0 && rec.DownloadBytes <= 0) {
			continue
		}
		d, ok := perUser[rec.UserID]
		if !ok {
			d = &userDelta{}
			perUser[rec.UserID] = d
		}
		if rec.UploadBytes > 0 {
			d.up += rec.UploadBytes
		}
		if rec.DownloadBytes > 0 {
			d.down += rec.DownloadBytes
		}
	}

	var dirtyUserIDs []string
	dedupSkippedUsers := make(map[string]bool)

	for userID, delta := range perUser {
		dedupKey := wsproto.UsageDedupKey(nodeUUID, payload.BatchID, userID)

		// Inline monthly reset check before charging this batch.
		s.checkInlineMonthlyReset(ctx, userID)

		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return nil, err
		}

		// Verify user exists and grab current quota/used before adding delta.
		var curQuota, curUsed int64
		err = tx.QueryRowContext(ctx, `SELECT quota_bytes, used_bytes FROM proxy_users WHERE id = ?`, userID).
			Scan(&curQuota, &curUsed)
		if errors.Is(err, sql.ErrNoRows) {
			_ = tx.Rollback()
			continue
		}
		if err != nil {
			_ = tx.Rollback()
			return nil, err
		}

		res, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO quota_ledgers(dedup_key, user_id, node_uuid, batch_id, upload_bytes, download_bytes, created_at)
			VALUES(?, ?, ?, ?, ?, ?, ?)
		`, dedupKey, userID, nodeUUID, payload.BatchID, delta.up, delta.down, nowStr)
		if err != nil {
			_ = tx.Rollback()
			return nil, err
		}
		inserted, _ := res.RowsAffected()
		if inserted == 0 {
			// Duplicate batch_id for (node, user) — skip cleanly!
			dedupSkippedUsers[userID] = true
			_ = tx.Rollback()
			continue
		}

		totalDelta := delta.up + delta.down
		newUsed := curUsed + totalDelta
		if _, err := tx.ExecContext(ctx, `
			UPDATE proxy_users SET used_bytes = ?, updated_at = ? WHERE id = ?
		`, newUsed, nowStr, userID); err != nil {
			_ = tx.Rollback()
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}

		dirtyUserIDs = append(dirtyUserIDs, userID)

		// Cross-node 10% bucket or exhaustion sync (Spec 2.7.C).
		if curQuota > 0 {
			oldBucket := (curUsed * 10) / curQuota
			newBucket := (newUsed * 10) / curQuota
			exhaustedNow := newUsed >= curQuota && curUsed < curQuota
			if exhaustedNow || newBucket > oldBucket {
				if u, uerr := s.GetUser(ctx, userID); uerr == nil {
					s.pushUserSyncQuota(ctx, u, nodeUUID)
				}
			}
		}
	}

	// Upsert active public online IPs (45s window; skip loopback/unspecified & respect ips_cleared_at).
	for _, oip := range payload.OnlineIPs {
		if oip.UserID == "" || wsproto.IsInternalRelayUser(oip.UserID) || !isPublicOnlineIP(oip.IP) {
			continue
		}
		seenAt := now
		if oip.SeenAt > 0 {
			seenAt = time.Unix(oip.SeenAt, 0).UTC()
		}
		var clearedAt sql.NullString
		_ = s.db.QueryRowContext(ctx, `SELECT ips_cleared_at FROM proxy_users WHERE id = ?`, oip.UserID).Scan(&clearedAt)
		if clearedAt.Valid && clearedAt.String != "" {
			if ct, perr := db.ParseUTC(clearedAt.String); perr == nil && !seenAt.After(ct) {
				continue
			}
		}
		_, _ = s.db.ExecContext(ctx, `
			INSERT INTO user_online_ips(user_id, node_uuid, ip, last_seen_at)
			VALUES(?, ?, ?, ?)
			ON CONFLICT(user_id, node_uuid, ip) DO UPDATE SET last_seen_at = excluded.last_seen_at
		`, oip.UserID, nodeUUID, strings.TrimSpace(oip.IP), db.FormatUTC(seenAt))
	}
	// Prune stale online IPs older than 45s.
	_, _ = s.db.ExecContext(ctx, `DELETE FROM user_online_ips WHERE last_seen_at < ?`, db.FormatUTC(now.Add(-45*time.Second)))

	// Record 3-tier rolling traffic & domain stats buckets when global stats switch is enabled.
	if s.GetStatsEnabled(ctx) {
		s.recordRollingStatsBuckets(ctx, nodeUUID, ts, payload.Records, payload.TopDomains, dedupSkippedUsers)
		s.pruneAndTrimStatsBuckets(ctx, now)
	}

	if len(dirtyUserIDs) > 0 {
		s.notifySubDirty(ctx, dirtyUserIDs, true)
	}

	reply, err := wsproto.NewReply(wsproto.TypeMetricsUsageAck, frame.RequestID, 0, wsproto.UsageAckPayload{
		BatchID: payload.BatchID,
		OK:      true,
	})
	if err != nil {
		return nil, err
	}
	return &reply, nil
}

// bucketStartUTC aligns t to the start of a 5m, 30m, or local Beijing 1d bucket.
func bucketStartUTC(t time.Time, granularity string) string {
	switch granularity {
	case "5m":
		return db.FormatUTC(t.UTC().Truncate(5 * time.Minute))
	case "30m":
		return db.FormatUTC(t.UTC().Truncate(30 * time.Minute))
	case "1d":
		bj := t.In(beijingLoc)
		dayStart := time.Date(bj.Year(), bj.Month(), bj.Day(), 0, 0, 0, 0, beijingLoc)
		return db.FormatUTC(dayStart.UTC())
	default:
		return db.FormatUTC(t.UTC().Truncate(5 * time.Minute))
	}
}

func (s *Service) recordRollingStatsBuckets(
	ctx context.Context,
	nodeUUID string,
	ts time.Time,
	records []wsproto.UsageDeltaRecord,
	topDomains []wsproto.DomainUsageEntry,
	dedupSkipped map[string]bool,
) {
	granularities := []string{"5m", "30m", "1d"}

	for _, gran := range granularities {
		bStart := bucketStartUTC(ts, gran)

		for _, rec := range records {
			if rec.UserID == "" || wsproto.IsInternalRelayUser(rec.UserID) || dedupSkipped[rec.UserID] || (rec.UploadBytes <= 0 && rec.DownloadBytes <= 0) {
				continue
			}
			var vidSQL sql.NullInt64
			if rec.VirtualInboundID != "" {
				if v, err := strconv.ParseInt(rec.VirtualInboundID, 10, 64); err == nil {
					vidSQL = sql.NullInt64{Int64: v, Valid: true}
				}
			}
			s.upsertTrafficBucket(ctx, gran, bStart, nodeUUID, rec.InboundID, vidSQL, rec.UserID, rec.UploadBytes, rec.DownloadBytes)
		}

		for _, dom := range topDomains {
			if dom.UserID == "" || wsproto.IsInternalRelayUser(dom.UserID) || dedupSkipped[dom.UserID] || strings.TrimSpace(dom.RootDomain) == "" {
				continue
			}
			if dom.UploadBytes <= 0 && dom.DownloadBytes <= 0 {
				continue
			}
			var vidSQL sql.NullInt64
			if dom.VirtualInboundID != "" {
				if v, err := strconv.ParseInt(dom.VirtualInboundID, 10, 64); err == nil {
					vidSQL = sql.NullInt64{Int64: v, Valid: true}
				}
			}
			s.upsertDomainBucket(ctx, gran, bStart, nodeUUID, dom.InboundID, vidSQL, dom.UserID,
				strings.ToLower(strings.TrimSpace(dom.RootDomain)), dom.UploadBytes, dom.DownloadBytes)
		}
	}
}

func (s *Service) upsertTrafficBucket(ctx context.Context, gran, bStart, nodeUUID, inboundID string, vid sql.NullInt64, userID string, up, down int64) {
	var existingID int64
	var err error
	if vid.Valid {
		err = s.db.QueryRowContext(ctx, `
			SELECT id FROM traffic_stats_buckets
			WHERE granularity = ? AND bucket_start = ? AND node_uuid = ? AND inbound_id = ? AND virtual_inbound_id = ? AND user_id = ?
			LIMIT 1
		`, gran, bStart, nodeUUID, inboundID, vid.Int64, userID).Scan(&existingID)
	} else {
		err = s.db.QueryRowContext(ctx, `
			SELECT id FROM traffic_stats_buckets
			WHERE granularity = ? AND bucket_start = ? AND node_uuid = ? AND inbound_id = ? AND virtual_inbound_id IS NULL AND user_id = ?
			LIMIT 1
		`, gran, bStart, nodeUUID, inboundID, userID).Scan(&existingID)
	}
	if err == nil && existingID > 0 {
		_, _ = s.db.ExecContext(ctx, `
			UPDATE traffic_stats_buckets SET upload_bytes = upload_bytes + ?, download_bytes = download_bytes + ? WHERE id = ?
		`, up, down, existingID)
		return
	}
	_, _ = s.db.ExecContext(ctx, `
		INSERT INTO traffic_stats_buckets(granularity, bucket_start, node_uuid, inbound_id, virtual_inbound_id, user_id, upload_bytes, download_bytes)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)
	`, gran, bStart, nodeUUID, inboundID, vid, userID, up, down)
}

func (s *Service) upsertDomainBucket(ctx context.Context, gran, bStart, nodeUUID, inboundID string, vid sql.NullInt64, userID, rootDomain string, up, down int64) {
	var existingID int64
	var err error
	if vid.Valid {
		err = s.db.QueryRowContext(ctx, `
			SELECT id FROM domain_stats_buckets
			WHERE granularity = ? AND bucket_start = ? AND node_uuid = ? AND inbound_id = ? AND virtual_inbound_id = ? AND user_id = ? AND root_domain = ?
			LIMIT 1
		`, gran, bStart, nodeUUID, inboundID, vid.Int64, userID, rootDomain).Scan(&existingID)
	} else {
		err = s.db.QueryRowContext(ctx, `
			SELECT id FROM domain_stats_buckets
			WHERE granularity = ? AND bucket_start = ? AND node_uuid = ? AND inbound_id = ? AND virtual_inbound_id IS NULL AND user_id = ? AND root_domain = ?
			LIMIT 1
		`, gran, bStart, nodeUUID, inboundID, userID, rootDomain).Scan(&existingID)
	}
	if err == nil && existingID > 0 {
		_, _ = s.db.ExecContext(ctx, `
			UPDATE domain_stats_buckets SET upload_bytes = upload_bytes + ?, download_bytes = download_bytes + ? WHERE id = ?
		`, up, down, existingID)
		return
	}
	_, _ = s.db.ExecContext(ctx, `
		INSERT INTO domain_stats_buckets(granularity, bucket_start, node_uuid, inbound_id, virtual_inbound_id, user_id, root_domain, upload_bytes, download_bytes)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, gran, bStart, nodeUUID, inboundID, vid, userID, rootDomain, up, down)
}

// PruneAndTrimStatsBuckets runs periodic 3-tier rolling bucket retention pruning and stale online IP cleanup.
func (s *Service) PruneAndTrimStatsBuckets(ctx context.Context) {
	now := s.now()
	_, _ = s.db.ExecContext(ctx, `DELETE FROM user_online_ips WHERE last_seen_at < ?`, db.FormatUTC(now.Add(-45*time.Second)))
	s.pruneAndTrimStatsBuckets(ctx, now)
}

// pruneAndTrimStatsBuckets enforces 3-tier retention (5m: 30m, 30m: 24h, 1d: 7d)
// and keeps at most Top-20 root domains per closed bucket.
func (s *Service) pruneAndTrimStatsBuckets(ctx context.Context, now time.Time) {
	cut5m := db.FormatUTC(now.Add(-30 * time.Minute))
	cut30m := db.FormatUTC(now.Add(-24 * time.Hour))
	cut1d := db.FormatUTC(now.Add(-7 * 24 * time.Hour))

	_, _ = s.db.ExecContext(ctx, `DELETE FROM traffic_stats_buckets WHERE granularity = '5m' AND bucket_start < ?`, cut5m)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM traffic_stats_buckets WHERE granularity = '30m' AND bucket_start < ?`, cut30m)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM traffic_stats_buckets WHERE granularity = '1d' AND bucket_start < ?`, cut1d)

	_, _ = s.db.ExecContext(ctx, `DELETE FROM domain_stats_buckets WHERE granularity = '5m' AND bucket_start < ?`, cut5m)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM domain_stats_buckets WHERE granularity = '30m' AND bucket_start < ?`, cut30m)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM domain_stats_buckets WHERE granularity = '1d' AND bucket_start < ?`, cut1d)

	// Enforce Top-20 domains per (granularity, bucket_start, node_uuid) on closed buckets.
	for _, gran := range []string{"5m", "30m", "1d"} {
		curStart := bucketStartUTC(now, gran)
		rows, err := s.db.QueryContext(ctx, `
			SELECT DISTINCT bucket_start, node_uuid
			FROM domain_stats_buckets
			WHERE granularity = ? AND bucket_start < ?
		`, gran, curStart)
		if err != nil {
			continue
		}
		type key struct{ bStart, node string }
		var closed []key
		for rows.Next() {
			var k key
			if rows.Scan(&k.bStart, &k.node) == nil {
				closed = append(closed, k)
			}
		}
		_ = rows.Close()

		for _, k := range closed {
			_, _ = s.db.ExecContext(ctx, `
				DELETE FROM domain_stats_buckets
				WHERE granularity = ? AND bucket_start = ? AND node_uuid = ?
				  AND root_domain NOT IN (
					SELECT root_domain FROM domain_stats_buckets
					WHERE granularity = ? AND bucket_start = ? AND node_uuid = ?
					GROUP BY root_domain
					ORDER BY SUM(upload_bytes + download_bytes) DESC
					LIMIT 20
				  )
			`, gran, k.bStart, k.node, gran, k.bStart, k.node)
		}
	}
}

// QueryNodeUsageStats implements GET /api/v1/stats/nodes (range: 1d | 3d | 7d, optional user_id).
func (s *Service) QueryNodeUsageStats(ctx context.Context, rng, userID string) (NodeUsageStatsResponse, error) {
	days := 7
	switch strings.ToLower(strings.TrimSpace(rng)) {
	case "1d":
		days = 1
		rng = "1d"
	case "3d":
		days = 3
		rng = "3d"
	default:
		days = 7
		rng = "7d"
	}

	gran := "1d"
	if days == 1 {
		gran = "30m"
	}
	cutoff := db.FormatUTC(s.now().Add(-time.Duration(days) * 24 * time.Hour))

	q := `
		SELECT t.node_uuid, COALESCE(sv.name, t.node_uuid), t.inbound_id, COALESCE(i.name, t.inbound_id),
		       t.virtual_inbound_id, COALESCE(v.name, ''),
		       SUM(t.upload_bytes), SUM(t.download_bytes)
		FROM traffic_stats_buckets t
		LEFT JOIN servers sv ON sv.uuid = t.node_uuid
		LEFT JOIN inbounds i ON i.id = t.inbound_id
		LEFT JOIN virtual_inbounds v ON v.id = t.virtual_inbound_id
		WHERE t.granularity = ? AND t.bucket_start >= ?`
	args := []any{gran, cutoff}
	if strings.TrimSpace(userID) != "" {
		q += " AND t.user_id = ?"
		args = append(args, strings.TrimSpace(userID))
	}
	q += " GROUP BY t.node_uuid, t.inbound_id, t.virtual_inbound_id ORDER BY SUM(t.upload_bytes + t.download_bytes) DESC"

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return NodeUsageStatsResponse{}, err
	}
	defer rows.Close()

	res := NodeUsageStatsResponse{
		Range: rng,
		Items: make([]NodeUsageRow, 0),
	}
	nodeSet := make(map[string]struct{})
	for rows.Next() {
		var r NodeUsageRow
		var vid sql.NullInt64
		if err := rows.Scan(&r.NodeUUID, &r.NodeName, &r.InboundID, &r.InboundName, &vid, &r.VirtualInboundName, &r.UploadBytes, &r.DownloadBytes); err != nil {
			return NodeUsageStatsResponse{}, err
		}
		if vid.Valid {
			v := vid.Int64
			r.VirtualInboundID = &v
		}
		r.TotalBytes = r.UploadBytes + r.DownloadBytes
		if r.VirtualInboundName != "" {
			r.DisplayLabel = fmt.Sprintf("%s [%s]", r.InboundName, r.VirtualInboundName)
		} else {
			r.DisplayLabel = r.InboundName
		}
		res.Items = append(res.Items, r)
		res.TotalUpload += r.UploadBytes
		res.TotalDownload += r.DownloadBytes
		res.TotalBytes += r.TotalBytes
		if r.TotalBytes > 0 {
			nodeSet[r.NodeUUID] = struct{}{}
		}
	}
	res.ActiveNodes = len(nodeSet)
	return res, rows.Err()
}

// QueryDomainStats implements GET /api/v1/stats/domains (30m -> 5m, 24h -> 30m, 7d -> 1d, custom).
func (s *Service) QueryDomainStats(ctx context.Context, window, nodeUUID, userID, domainSearch, fromStr, toStr string) (DomainStatsResponse, error) {
	now := s.now()
	var fromTime, toTime time.Time
	gran := "30m"
	win := strings.ToLower(strings.TrimSpace(window))
	switch win {
	case "30m":
		gran = "5m"
		fromTime = now.Add(-30 * time.Minute)
		toTime = now
	case "7d":
		gran = "1d"
		fromTime = now.Add(-7 * 24 * time.Hour)
		toTime = now
	case "custom":
		ft, err1 := db.ParseUTC(fromStr)
		tt, err2 := db.ParseUTC(toStr)
		if err1 != nil || err2 != nil || !tt.After(ft) {
			return DomainStatsResponse{}, apierr.BadRequest(apierr.CodeValidationFailed, "custom window requires valid from and to UTC timestamps")
		}
		fromTime, toTime = ft, tt
		span := toTime.Sub(fromTime)
		switch {
		case span <= time.Hour:
			gran = "5m"
		case span <= 48*time.Hour:
			gran = "30m"
		default:
			gran = "1d"
		}
	default:
		win = "24h"
		gran = "30m"
		fromTime = now.Add(-24 * time.Hour)
		toTime = now
	}

	// Floor fromTime to exact bucket start so active boundary buckets are never clipped.
	switch gran {
	case "5m":
		fromTime = fromTime.UTC().Truncate(5 * time.Minute)
	case "30m":
		fromTime = fromTime.UTC().Truncate(30 * time.Minute)
	case "1d":
		cst := fromTime.In(beijingLoc)
		fromTime = time.Date(cst.Year(), cst.Month(), cst.Day(), 0, 0, 0, 0, beijingLoc).UTC()
	}

	where := []string{"granularity = ?", "bucket_start >= ?", "bucket_start <= ?"}
	args := []any{gran, db.FormatUTC(fromTime), db.FormatUTC(toTime)}
	if strings.TrimSpace(nodeUUID) != "" {
		where = append(where, "node_uuid = ?")
		args = append(args, strings.TrimSpace(nodeUUID))
	}
	if strings.TrimSpace(userID) != "" {
		where = append(where, "user_id = ?")
		args = append(args, strings.TrimSpace(userID))
	}
	if strings.TrimSpace(domainSearch) != "" {
		where = append(where, "root_domain LIKE ?")
		args = append(args, "%"+strings.ToLower(strings.TrimSpace(domainSearch))+"%")
	}
	whereSQL := " WHERE " + strings.Join(where, " AND ")

	// 1. Stacked time-bucket totals
	seriesRows, err := s.db.QueryContext(ctx, `
		SELECT bucket_start, SUM(upload_bytes), SUM(download_bytes)
		FROM domain_stats_buckets`+whereSQL+`
		GROUP BY bucket_start
		ORDER BY bucket_start ASC
	`, args...)
	if err != nil {
		return DomainStatsResponse{}, err
	}
	series := make([]TimeBucketPoint, 0)
	for seriesRows.Next() {
		var pt TimeBucketPoint
		if err := seriesRows.Scan(&pt.BucketStart, &pt.UploadBytes, &pt.DownloadBytes); err != nil {
			_ = seriesRows.Close()
			return DomainStatsResponse{}, err
		}
		series = append(series, pt)
	}
	_ = seriesRows.Close()

	// 2. Top-20 root domains heatmap matrix
	domRows, err := s.db.QueryContext(ctx, `
		SELECT root_domain, bucket_start, SUM(upload_bytes), SUM(download_bytes)
		FROM domain_stats_buckets`+whereSQL+`
		GROUP BY root_domain, bucket_start
	`, args...)
	if err != nil {
		return DomainStatsResponse{}, err
	}
	defer domRows.Close()

	byDomain := make(map[string]*DomainHeatmapRow)
	for domRows.Next() {
		var rd, bStart string
		var up, down int64
		if err := domRows.Scan(&rd, &bStart, &up, &down); err != nil {
			return DomainStatsResponse{}, err
		}
		row, ok := byDomain[rd]
		if !ok {
			row = &DomainHeatmapRow{
				RootDomain: rd,
				Buckets:    make(map[string]int64),
			}
			byDomain[rd] = row
		}
		row.UploadBytes += up
		row.DownloadBytes += down
		row.TotalBytes += up + down
		row.Buckets[bStart] += up + down
	}

	topList := make([]DomainHeatmapRow, 0, len(byDomain))
	for _, r := range byDomain {
		topList = append(topList, *r)
	}
	sort.Slice(topList, func(i, j int) bool {
		if topList[i].TotalBytes != topList[j].TotalBytes {
			return topList[i].TotalBytes > topList[j].TotalBytes
		}
		return topList[i].RootDomain < topList[j].RootDomain
	})
	if len(topList) > 20 {
		topList = topList[:20]
	}

	return DomainStatsResponse{
		Window:      win,
		Granularity: gran,
		Series:      series,
		TopDomains:  topList,
	}, nil
}
