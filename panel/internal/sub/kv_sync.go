package sub

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
)

// KVSubPayload is the pre-rendered multi-target JSON stored in Cloudflare PUBLIC_KV under `sub:<token>`.
// CF Pages Functions read this single key and serve any client via ?target= or 8-level UA detection,
// or render the read-only landing_html without ever contacting the Panel origin!
type KVSubPayload struct {
	Username       string            `json:"username"`
	Status         string            `json:"status"`
	ProfileTitle   string            `json:"profile_title"`
	Userinfo       string            `json:"userinfo"`
	UploadBytes    int64             `json:"upload_bytes"`
	DownloadBytes  int64             `json:"download_bytes"`
	UsedBytes      int64             `json:"used_bytes"`
	QuotaBytes     int64             `json:"quota_bytes"`
	ExpiresAt      *string           `json:"expires_at"`
	UpdateInterval int               `json:"update_interval_hours"`
	NodeCount      int                `json:"node_count"`
	NodesPreview   []KVSubNodePreview `json:"nodes_preview"`
	ContentHash    string             `json:"content_hash"`
	UpdatedAt      string             `json:"updated_at"`
	LandingHTML    string             `json:"landing_html"`
	Targets        map[string]string  `json:"targets"`
}

type kvDirtyState struct {
	usageOnly  bool
	markedAt   time.Time
	debounceAt time.Time
}

type kvPushRecord struct {
	contentHash string
	usedBytes   int64
	pushedAt    time.Time
}

// BuildKVPayload pre-renders all 8 targets + read-only landing HTML + metadata + content hash.
func (s *Service) BuildKVPayload(u *UserSubContext) KVSubPayload {
	targets := make(map[string]string, len(AllTargets))
	h := sha256.New()
	for _, t := range AllTargets {
		ct := CompileTarget(t, u.Nodes, u.Username)
		targets[t] = ct.Body
		_, _ = h.Write([]byte(t))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(ct.Body))
		_, _ = h.Write([]byte{0})
	}
	_, _ = h.Write([]byte(u.Status))
	_, _ = h.Write([]byte(fmt.Sprintf("|%d|", u.QuotaBytes)))
	if u.ExpiresAt != nil {
		_, _ = h.Write([]byte(db.FormatUTC(*u.ExpiresAt)))
	}
	nodesPreview := BuildNodesPreview(u.Nodes)
	if rawPrev, err := json.Marshal(nodesPreview); err == nil {
		_, _ = h.Write(rawPrev)
	}
	contentHash := hex.EncodeToString(h.Sum(nil))

	var expPtr *string
	expText := ""
	if u.ExpiresAt != nil {
		iso := db.FormatUTC(*u.ExpiresAt)
		expPtr = &iso
		expText = u.ExpiresAt.UTC().Format("2006-01-02")
	}
	landing := RenderLandingHTML(LandingPageData{
		Username:      u.Username,
		Status:        u.Status,
		UniversalURL:  u.UniversalURL(""),
		UploadBytes:   u.UploadBytes,
		DownloadBytes: u.DownloadBytes,
		UsedBytes:     u.UsedBytes,
		QuotaBytes:    u.QuotaBytes,
		ExpiresAt:     u.ExpiresAt,
		ExpiresAtText: expText,
		NodeCount:     len(u.Nodes),
		Nodes:         nodesPreview,
	})

	return KVSubPayload{
		Username:       u.Username,
		Status:         u.Status,
		ProfileTitle:   "base64:" + base64.StdEncoding.EncodeToString([]byte(u.Username)),
		Userinfo:       u.BuildUserinfoHeader(),
		UploadBytes:    u.UploadBytes,
		DownloadBytes:  u.DownloadBytes,
		UsedBytes:      u.UsedBytes,
		QuotaBytes:     u.QuotaBytes,
		ExpiresAt:      expPtr,
		UpdateInterval: 24,
		NodeCount:      len(u.Nodes),
		NodesPreview:   nodesPreview,
		ContentHash:    contentHash,
		UpdatedAt:      db.FormatUTC(s.now()),
		LandingHTML:    landing,
		Targets:        targets,
	}
}

// MarkDirty enqueues users for smart debounced CF KV synchronization (Spec Section 2.8.C):
// - Config/content change (usageOnly=false): 2s debounce immediate push.
// - Usage-only change (usageOnly=true): throttled to >= 10 MiB delta OR >= 60m staleness.
func (s *Service) MarkDirty(ctx context.Context, userIDs []string, usageOnly bool) {
	now := s.now()
	s.kvMu.Lock()
	for _, uid := range userIDs {
		if uid == "" {
			continue
		}
		cur, exists := s.kvPending[uid]
		if !exists {
			s.kvPending[uid] = &kvDirtyState{
				usageOnly:  usageOnly,
				markedAt:   now,
				debounceAt: now.Add(s.kvDebounceDelay),
			}
			continue
		}
		if !usageOnly {
			cur.usageOnly = false
			cur.debounceAt = now.Add(s.kvDebounceDelay)
		}
	}
	s.kvMu.Unlock()
	_ = ctx
}

// SyncUserToKV renders and pushes `sub:<token>` to Cloudflare PUBLIC_KV if needed (or forced).
// Returns (pushed bool, err error).
func (s *Service) SyncUserToKV(ctx context.Context, userID string, force bool) (bool, error) {
	if s.cfSvc == nil || !s.cfSvc.PublicKVConfigured(ctx) || !s.cfSvc.IsSubEnabled(ctx) {
		return false, nil
	}
	u, err := s.LoadUserSubContext(ctx, userID, "", "")
	if err != nil {
		return false, err
	}
	if u == nil || u.RawToken == "" {
		return false, nil
	}
	kvKey := "sub:" + u.RawToken

	// If user is disabled or expired, remove from CF KV so edge returns 404.
	now := s.now()
	expired := u.ExpiresAt != nil && !u.ExpiresAt.After(now)
	if u.Status != "active" || expired {
		if err := s.cfSvc.DeletePublicKV(ctx, kvKey); err != nil {
			return false, err
		}
		s.kvMu.Lock()
		delete(s.kvLastPush, userID)
		delete(s.kvPending, userID)
		s.kvMu.Unlock()
		return true, nil
	}

	payload := s.BuildKVPayload(u)

	s.kvMu.Lock()
	last := s.kvLastPush[userID]
	s.kvMu.Unlock()

	if !force && last != nil {
		contentChanged := last.contentHash != payload.ContentHash
		if !contentChanged {
			delta := u.UsedBytes - last.usedBytes
			if delta < 0 {
				delta = -delta
			}
			stale := now.Sub(last.pushedAt) >= s.kvUsageMaxStale
			if delta < s.kvUsageThreshold && !stale {
				// Push back next check so 1s ticker never busy-loops recompiling for 60m.
				s.kvMu.Lock()
				if cur, ok := s.kvPending[userID]; ok && cur.usageOnly {
					nextCheck := last.pushedAt.Add(s.kvUsageMaxStale)
					if minWait := now.Add(s.kvSweepInterval); nextCheck.After(minWait) {
						nextCheck = minWait
					}
					cur.debounceAt = nextCheck
				}
				s.kvMu.Unlock()
				return false, nil
			}
		}
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return false, err
	}
	if err := s.cfSvc.PutPublicKV(ctx, kvKey, raw); err != nil {
		return false, err
	}

	s.kvMu.Lock()
	s.kvLastPush[userID] = &kvPushRecord{
		contentHash: payload.ContentHash,
		usedBytes:   u.UsedBytes,
		pushedAt:    now,
	}
	delete(s.kvPending, userID)
	s.kvMu.Unlock()
	return true, nil
}

// DeleteSubscriptionFromKV deletes `sub:<rawToken>` from Cloudflare PUBLIC_KV (e.g. on token rotation or user delete).
func (s *Service) DeleteSubscriptionFromKV(ctx context.Context, rawToken string) error {
	if s.cfSvc == nil || rawToken == "" || !s.cfSvc.PublicKVConfigured(ctx) {
		return nil
	}
	return s.cfSvc.DeletePublicKV(ctx, "sub:"+rawToken)
}

// SweepPendingKVSync flushes all pending dirty users whose 2s debounce window has elapsed
// (respecting the 10MB/60m throttle for usage-only updates). Returns count of pushed keys.
func (s *Service) SweepPendingKVSync(ctx context.Context) (int, error) {
	now := s.now()
	s.kvMu.Lock()
	ready := make([]string, 0, len(s.kvPending))
	for uid, st := range s.kvPending {
		if !now.Before(st.debounceAt) {
			ready = append(ready, uid)
		}
	}
	s.kvMu.Unlock()

	pushedCount := 0
	for _, uid := range ready {
		pushed, err := s.SyncUserToKV(ctx, uid, false)
		if err != nil {
			continue
		}
		if pushed {
			pushedCount++
		}
	}
	return pushedCount, nil
}

// SyncAllUsersToKV pushes all active users to Cloudflare PUBLIC_KV immediately.
func (s *Service) SyncAllUsersToKV(ctx context.Context) (int, error) {
	if s.cfSvc != nil && !s.cfSvc.IsSubEnabled(ctx) {
		return 0, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM proxy_users`)
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	_ = rows.Close()

	pushed := 0
	for _, id := range ids {
		ok, err := s.SyncUserToKV(ctx, id, true)
		if err != nil {
			return pushed, err
		}
		if ok {
			pushed++
		}
	}
	return pushed, nil
}

// StartKVSyncLoop starts the 2s debounce checker + 2m full safety sweep in a background goroutine.
func (s *Service) StartKVSyncLoop(ctx context.Context) {
	go func() {
		fastTick := time.NewTicker(1 * time.Second)
		sweepTick := time.NewTicker(s.kvSweepInterval)
		defer fastTick.Stop()
		defer sweepTick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-fastTick.C:
				_, _ = s.SweepPendingKVSync(ctx)
			case <-sweepTick.C:
				// 2-minute sweep also checks any usage-throttled users that crossed 60m staleness.
				_, _ = s.SweepPendingKVSync(ctx)
			}
		}
	}()
}
