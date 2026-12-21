package ops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

const (
	KVKeyProbeLive    = "probe:live"
	KVKeyProbeHistory = "probe:history"
	KVKeyProbeMeta    = "probe:meta"
	KVKeySSHCmdQueue  = "ssh:cmd_queue"
	KVKeySSHStatusPfx = "ssh:status:"

	cfPublicKVTokenAAD = "cf_edge_config:public_kv_token"
	cfSSHKVTokenAAD    = "cf_edge_config:ssh_kv_token"
	sshCmdMaxWindow    = 2 * time.Minute
	sshQueuePollEvery  = 12 * time.Second
)

// KVClient abstracts Cloudflare Workers KV REST operations for testability and decoupling.
type KVClient interface {
	Get(ctx context.Context, accountID, namespaceID, apiToken, key string) ([]byte, bool, error)
	Put(ctx context.Context, accountID, namespaceID, apiToken, key string, value []byte) error
	Delete(ctx context.Context, accountID, namespaceID, apiToken, key string) error
}

// CloudflareKVClient implements KVClient against the official Cloudflare v4 KV REST API.
type CloudflareKVClient struct {
	httpClient *http.Client
	apiBase    string
}

// NewCloudflareKVClient creates a CloudflareKVClient (uses default api.cloudflare.com).
func NewCloudflareKVClient(client *http.Client) *CloudflareKVClient {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &CloudflareKVClient{
		httpClient: client,
		apiBase:    "https://api.cloudflare.com/client/v4",
	}
}

func (c *CloudflareKVClient) kvURL(accountID, namespaceID, key string) string {
	return fmt.Sprintf("%s/accounts/%s/storage/kv/namespaces/%s/values/%s",
		strings.TrimRight(c.apiBase, "/"),
		url.PathEscape(accountID),
		url.PathEscape(namespaceID),
		url.PathEscape(key),
	)
}

func (c *CloudflareKVClient) Get(ctx context.Context, accountID, namespaceID, apiToken, key string) ([]byte, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.kvURL(accountID, namespaceID, key), nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, false, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, false, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, false, fmt.Errorf("cf kv GET %s status %d: %s", key, resp.StatusCode, string(body))
	}
	return body, true, nil
}

func (c *CloudflareKVClient) Put(ctx context.Context, accountID, namespaceID, apiToken, key string, value []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.kvURL(accountID, namespaceID, key), bytes.NewReader(value))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("cf kv PUT %s status %d: %s", key, resp.StatusCode, string(b))
	}
	return nil
}

func (c *CloudflareKVClient) Delete(ctx context.Context, accountID, namespaceID, apiToken, key string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.kvURL(accountID, namespaceID, key), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("cf kv DELETE %s status %d: %s", key, resp.StatusCode, string(b))
	}
	return nil
}

// ============================================================================
// 1. CF Public Probe Sync (Strict Sanitization Filter -> probe:live / history / meta)
// ============================================================================

// SanitizedProbeLive is written to PUBLIC_KV under "probe:live".
// Strictly omits: hidden servers, real ipv4/ipv6, private_remark, agent tokens, and private billing prices!
type SanitizedProbeLive struct {
	UpdatedAt string                   `json:"updated_at"`
	Nodes     []SanitizedProbeLiveNode `json:"nodes"`
}

type SanitizedProbeLiveNode struct {
	UUID              string                   `json:"uuid"`
	Name              string                   `json:"name"`
	Region            string                   `json:"region"`
	Online            bool                     `json:"online"`
	LastSeenAt        string                   `json:"last_seen_at,omitempty"`
	CPUUsage          float64                  `json:"cpu_usage"`
	MemUsedPct        float64                  `json:"mem_used_pct"`
	SwapUsedPct       float64                  `json:"swap_used_pct"`
	DiskUsedPct       float64                  `json:"disk_used_pct"`
	Load1             float64                  `json:"load1"`
	NetInRate         uint64                   `json:"net_in_rate"`
	NetOutRate        uint64                   `json:"net_out_rate"`
	CycleUsedBytes    int64                    `json:"cycle_used_bytes"`
	TrafficLimitBytes int64                    `json:"traffic_limit_bytes"`
	TrafficResetDay   int                      `json:"traffic_reset_day"`
	Latencies         []SanitizedLatencyItem   `json:"latencies,omitempty"`
	ReturnRoutes      []SanitizedRouteItem     `json:"return_routes,omitempty"`
}

type SanitizedLatencyItem struct {
	TargetID   string  `json:"target_id"`
	TargetName string  `json:"target_name"`
	AvgRTTMs   float64 `json:"avg_rtt_ms"`
	LossPct    float64 `json:"loss_pct"`
}

type SanitizedRouteItem struct {
	TargetID     string `json:"target_id"`
	CurrentRoute string `json:"current_route"`
	State        string `json:"state"`
}

// SanitizedProbeMeta is written to PUBLIC_KV under "probe:meta".
type SanitizedProbeMeta struct {
	UpdatedAt string                   `json:"updated_at"`
	Nodes     []SanitizedProbeMetaNode `json:"nodes"`
}

type SanitizedProbeMetaNode struct {
	UUID          string `json:"uuid"`
	Name          string `json:"name"`
	Tags          string `json:"tags"`
	Weight        int    `json:"weight"`
	Region        string `json:"region"`
	PublicRemark  string `json:"public_remark"`
	BandwidthText string `json:"bandwidth_text"`
	OS            string `json:"os,omitempty"`
	Arch          string `json:"arch,omitempty"`
	CPUCores      int    `json:"cpu_cores,omitempty"`
	MemTotal      uint64 `json:"mem_total,omitempty"`
	DiskTotal     uint64 `json:"disk_total,omitempty"`
}

// SanitizedProbeHistory is written to PUBLIC_KV under "probe:history" (merged 24h points).
type SanitizedProbeHistory struct {
	UpdatedAt string                        `json:"updated_at"`
	Nodes     map[string][]SanitizedHistPt  `json:"nodes"`
}

type SanitizedHistPt struct {
	TS        int64   `json:"ts"`
	CPUPct    float64 `json:"cpu_pct"`
	MemPct    float64 `json:"mem_pct"`
	NetInBPS  uint64  `json:"net_in_bps"`
	NetOutBPS uint64  `json:"net_out_bps"`
}

// BuildSanitizedProbeSnapshots constructs strictly sanitized probe:live, probe:history, and probe:meta payloads.
func (s *Service) BuildSanitizedProbeSnapshots(ctx context.Context) (*SanitizedProbeLive, *SanitizedProbeHistory, *SanitizedProbeMeta, error) {
	servers, err := s.ListServers(ctx, "", "", "")
	if err != nil {
		return nil, nil, nil, err
	}
	nowStr := db.FormatUTC(s.now().UTC())

	// Target names for latency display.
	targetNames := make(map[string]string)
	if targets, err := s.ListMonitorTargets(ctx, ""); err == nil {
		for _, t := range targets {
			targetNames[t.ID] = t.Name
		}
	}

	live := &SanitizedProbeLive{UpdatedAt: nowStr, Nodes: make([]SanitizedProbeLiveNode, 0)}
	meta := &SanitizedProbeMeta{UpdatedAt: nowStr, Nodes: make([]SanitizedProbeMetaNode, 0)}
	hist := &SanitizedProbeHistory{UpdatedAt: nowStr, Nodes: make(map[string][]SanitizedHistPt)}

	for _, srv := range servers {
		// Strict sanitization: NEVER export hidden servers!
		if srv.Hidden {
			continue
		}

		liveNode := SanitizedProbeLiveNode{
			UUID:              srv.UUID,
			Name:              srv.Name,
			Region:            srv.EffectiveRegion,
			Online:            srv.Online,
			TrafficLimitBytes: srv.TrafficLimitBytes,
			TrafficResetDay:   srv.TrafficResetDay,
		}
		if srv.LastSeenAt != nil {
			liveNode.LastSeenAt = *srv.LastSeenAt
		}
		if tr, err := s.GetServerTraffic(ctx, srv.UUID); err == nil {
			liveNode.CycleUsedBytes = tr.EffectiveBytes
		}

		metaNode := SanitizedProbeMetaNode{
			UUID:          srv.UUID,
			Name:          srv.Name,
			Tags:          srv.Tags,
			Weight:        srv.Weight,
			Region:        srv.EffectiveRegion,
			PublicRemark:  srv.PublicRemark, // ONLY public_remark (NEVER private_remark!)
			BandwidthText: srv.BandwidthText,
		}

		s.mu.RLock()
		if nt, ok := s.telemetry[srv.UUID]; ok {
			if nt.latest != nil {
				m := nt.latest.Metrics
				liveNode.CPUUsage = m.CPUUsage
				liveNode.Load1 = m.Load1
				liveNode.NetInRate = m.NetInRate
				liveNode.NetOutRate = m.NetOutRate
				if m.MemTotal > 0 {
					liveNode.MemUsedPct = float64(m.MemUsed) * 100.0 / float64(m.MemTotal)
				}
				if m.SwapTotal > 0 {
					liveNode.SwapUsedPct = float64(m.SwapUsed) * 100.0 / float64(m.SwapTotal)
				}
				if m.DiskTotal > 0 {
					liveNode.DiskUsedPct = float64(m.DiskUsed) * 100.0 / float64(m.DiskTotal)
				}
				metaNode.OS = m.OS
				metaNode.Arch = m.Arch
				metaNode.CPUCores = m.CPUCores
				metaNode.MemTotal = m.MemTotal
				metaNode.DiskTotal = m.DiskTotal
			}
			for tid, pts := range nt.pingSamples {
				if len(pts) > 0 {
					last := pts[len(pts)-1]
					liveNode.Latencies = append(liveNode.Latencies, SanitizedLatencyItem{
						TargetID:   tid,
						TargetName: targetNames[tid],
						AvgRTTMs:   last.rttMs,
						LossPct:    last.lossPct,
					})
				}
			}
			// Compact 24h history from 1h rollup (or 5m rollup fallback).
			pts := make([]SanitizedHistPt, 0, len(nt.rollup1h))
			cutoff24h := s.now().UTC().Add(-24 * time.Hour)
			for _, b := range nt.rollup1h {
				if b.BucketStart.Before(cutoff24h) || b.Count == 0 {
					continue
				}
				pts = append(pts, SanitizedHistPt{
					TS:        b.BucketStart.Unix(),
					CPUPct:    b.CPUSum / float64(b.Count),
					MemPct:    b.MemPctSum / float64(b.Count),
					NetInBPS:  b.NetInSum / uint64(b.Count),
					NetOutBPS: b.NetOutSum / uint64(b.Count),
				})
			}
			hist.Nodes[srv.UUID] = pts
		}
		s.mu.RUnlock()

		if rrStates, err := s.ListReturnRouteStates(ctx, srv.UUID); err == nil {
			for _, rs := range rrStates {
				liveNode.ReturnRoutes = append(liveNode.ReturnRoutes, SanitizedRouteItem{
					TargetID:     rs.TargetID,
					CurrentRoute: rs.CurrentRoute,
					State:        rs.State,
				})
			}
		}

		live.Nodes = append(live.Nodes, liveNode)
		meta.Nodes = append(meta.Nodes, metaNode)
	}

	return live, hist, meta, nil
}

// SyncPublicProbeToKV pushes probe:live (throttled to probe_push_interval_min, or 5s debounce on stateFlip),
// probe:history (30m throttle), and probe:meta (on content hash change) to PUBLIC_KV.
func (s *Service) SyncPublicProbeToKV(ctx context.Context, stateFlip bool) (pushedKeys []string, err error) {
	if s.kv == nil {
		return nil, nil
	}
	acct, ns, token, intervalMin, ok, err := s.loadPublicKVCreds(ctx)
	if err != nil || !ok {
		return nil, err
	}

	live, hist, meta, err := s.BuildSanitizedProbeSnapshots(ctx)
	if err != nil {
		return nil, err
	}

	now := s.now().UTC()
	liveInterval := time.Duration(intervalMin) * time.Minute
	if stateFlip {
		liveInterval = 5 * time.Second
	}

	s.mu.Lock()
	shouldPushLive := s.lastProbeLive.IsZero() || now.Sub(s.lastProbeLive) >= liveInterval
	shouldPushHist := s.lastProbeHist.IsZero() || now.Sub(s.lastProbeHist) >= 30*time.Minute
	metaNodesBytes, _ := json.Marshal(meta.Nodes)
	metaSum := sha256.Sum256(metaNodesBytes)
	metaHash := hex.EncodeToString(metaSum[:])
	shouldPushMeta := metaHash != s.lastProbeMetaH
	s.mu.Unlock()

	if shouldPushLive {
		raw, _ := json.Marshal(live)
		if err := s.kv.Put(ctx, acct, ns, token, KVKeyProbeLive, raw); err != nil {
			return pushedKeys, err
		}
		s.mu.Lock()
		s.lastProbeLive = now
		s.mu.Unlock()
		pushedKeys = append(pushedKeys, KVKeyProbeLive)
	}
	if shouldPushHist {
		raw, _ := json.Marshal(hist)
		if err := s.kv.Put(ctx, acct, ns, token, KVKeyProbeHistory, raw); err != nil {
			return pushedKeys, err
		}
		s.mu.Lock()
		s.lastProbeHist = now
		s.mu.Unlock()
		pushedKeys = append(pushedKeys, KVKeyProbeHistory)
	}
	if shouldPushMeta {
		raw, _ := json.Marshal(meta)
		if err := s.kv.Put(ctx, acct, ns, token, KVKeyProbeMeta, raw); err != nil {
			return pushedKeys, err
		}
		s.mu.Lock()
		s.lastProbeMetaH = metaHash
		s.mu.Unlock()
		pushedKeys = append(pushedKeys, KVKeyProbeMeta)
	}
	return pushedKeys, nil
}

// ============================================================================
// 2. SSH 2FA Queue Consumer (10-15s poller on isolated SSH_SECRET_KV)
// ============================================================================

// SSHQueueCommand mirrors the CF Functions payload written to ssh:cmd_queue (Spec 7.4).
type SSHQueueCommand struct {
	CmdID     string `json:"cmd_id"`
	NodeUUID  string `json:"node_uuid"`
	Action    string `json:"action"` // open | close
	Scope     string `json:"scope"`  // my_ip | all
	ClientIP  string `json:"client_ip"`
	TTLSec    int    `json:"ttl_sec"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
}

// SSHNodeEdgeStatus is written back to ssh:status:<node_uuid> for the CF 2FA knock UI.
type SSHNodeEdgeStatus struct {
	NodeUUID  string `json:"node_uuid"`
	CmdID     string `json:"cmd_id"`
	Action    string `json:"action"`
	Scope     string `json:"scope"`
	ClientIP  string `json:"client_ip,omitempty"`
	Open      bool   `json:"open"`
	ExpiresAt string `json:"expires_at,omitempty"`
	Status    string `json:"status"` // applied | rejected | expired | error
	Detail    string `json:"detail,omitempty"`
	UpdatedAt string `json:"updated_at"`
}

// PollSSHCommandQueueOnce polls ssh:cmd_queue from isolated SSH_SECRET_KV, validates 2m expires_at & cmd_id dedup,
// writes audit_logs with actor_type="cf_edge", dispatches firewall.ssh_temp via WSS Hub, updates ssh:status:<node_uuid>,
// and clears consumed commands from ssh:cmd_queue.
func (s *Service) PollSSHCommandQueueOnce(ctx context.Context) (processed int, err error) {
	if s.kv == nil {
		return 0, nil
	}
	acct, ns, token, ok, err := s.loadSSHKVCreds(ctx)
	if err != nil || !ok {
		return 0, err
	}

	raw, found, err := s.kv.Get(ctx, acct, ns, token, KVKeySSHCmdQueue)
	if err != nil || !found || len(bytes.TrimSpace(raw)) == 0 {
		return 0, err
	}

	var cmds []SSHQueueCommand
	if err := json.Unmarshal(raw, &cmds); err != nil {
		return 0, fmt.Errorf("decode ssh:cmd_queue: %w", err)
	}
	if len(cmds) == 0 {
		return 0, nil
	}

	now := s.now().UTC()
	nowStr := db.FormatUTC(now)

	// Prune old dedup entries (> 10m).
	s.mu.Lock()
	for id, seenAt := range s.sshDedup {
		if now.Sub(seenAt) > 10*time.Minute {
			delete(s.sshDedup, id)
		}
	}
	s.mu.Unlock()

	for _, cmd := range cmds {
		if strings.TrimSpace(cmd.CmdID) == "" || strings.TrimSpace(cmd.NodeUUID) == "" {
			continue
		}

		// Dedup by cmd_id.
		s.mu.Lock()
		_, dup := s.sshDedup[cmd.CmdID]
		if !dup {
			s.sshDedup[cmd.CmdID] = now
		}
		s.mu.Unlock()
		if dup {
			continue
		}

		// Validate 2-minute expires_at window (reject stale or excessively future-dated commands).
		expTime, parseErr := db.ParseUTC(cmd.ExpiresAt)
		if parseErr != nil || !expTime.After(now) || expTime.Sub(now) > sshCmdMaxWindow+30*time.Second {
			s.writeCFEdgeAudit(ctx, cmd, audit.StatusDenied, "command expired or invalid expires_at")
			s.putSSHStatus(ctx, acct, ns, token, SSHNodeEdgeStatus{
				NodeUUID:  cmd.NodeUUID,
				CmdID:     cmd.CmdID,
				Action:    cmd.Action,
				Scope:     cmd.Scope,
				ClientIP:  cmd.ClientIP,
				Open:      false,
				Status:    "expired",
				Detail:    "command expired outside 2m window",
				UpdatedAt: nowStr,
			})
			continue
		}

		grant, applyErr := s.ApplySSHTempAccess(ctx, cmd.NodeUUID, SSHTempAccessRequest{
			Action:   cmd.Action,
			Scope:    cmd.Scope,
			ClientIP: cmd.ClientIP,
			TTLSec:   cmd.TTLSec,
		}, "cf_2fa")
		if applyErr != nil {
			s.writeCFEdgeAudit(ctx, cmd, audit.StatusError, applyErr.Error())
			s.putSSHStatus(ctx, acct, ns, token, SSHNodeEdgeStatus{
				NodeUUID:  cmd.NodeUUID,
				CmdID:     cmd.CmdID,
				Action:    cmd.Action,
				Scope:     cmd.Scope,
				ClientIP:  cmd.ClientIP,
				Open:      false,
				Status:    "error",
				Detail:    applyErr.Error(),
				UpdatedAt: nowStr,
			})
			continue
		}

		processed++
		s.writeCFEdgeAudit(ctx, cmd, audit.StatusOK, "dispatched via cf_2fa queue")
		edgeStatus := SSHNodeEdgeStatus{
			NodeUUID:  cmd.NodeUUID,
			CmdID:     cmd.CmdID,
			Action:    cmd.Action,
			Scope:     grant.Scope,
			ClientIP:  grant.ClientIP,
			Open:      cmd.Action == "open",
			ExpiresAt: grant.ExpiresAt,
			Status:    "applied",
			UpdatedAt: nowStr,
		}
		if cmd.Action == "close" {
			edgeStatus.ExpiresAt = ""
		}
		s.putSSHStatus(ctx, acct, ns, token, edgeStatus)
	}

	// Clear consumed commands from ssh:cmd_queue.
	_ = s.kv.Put(ctx, acct, ns, token, KVKeySSHCmdQueue, []byte("[]"))
	return processed, nil
}

// StartSSHQueuePoller runs the 12-second SSH 2FA command queue poller until ctx is cancelled.
func (s *Service) StartSSHQueuePoller(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(sshQueuePollEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = s.PollSSHCommandQueueOnce(ctx)
			}
		}
	}()
}

func (s *Service) writeCFEdgeAudit(ctx context.Context, cmd SSHQueueCommand, status, detail string) {
	if s.audit == nil {
		return
	}
	_ = s.audit.RecordMap(ctx, audit.Entry{
		ActorType:    audit.ActorCFEdge,
		ActorID:      "cf-pages-2fa",
		ClientName:   "cf-edge-ssh-2fa",
		Action:       "firewall.ssh.temp." + cmd.Action,
		ResourceType: "server",
		ResourceID:   cmd.NodeUUID,
		IP:           cmd.ClientIP,
		Status:       status,
	}, map[string]any{
		"cmd_id":  cmd.CmdID,
		"scope":   cmd.Scope,
		"ttl_sec": cmd.TTLSec,
		"detail":  detail,
	})
}

func (s *Service) putSSHStatus(ctx context.Context, acct, ns, token string, st SSHNodeEdgeStatus) {
	b, _ := json.Marshal(st)
	_ = s.kv.Put(ctx, acct, ns, token, KVKeySSHStatusPfx+st.NodeUUID, b)
}

func (s *Service) loadPublicKVCreds(ctx context.Context) (accountID, nsID, apiToken string, intervalMin int, ok bool, err error) {
	var tokenEnc string
	err = s.db.QueryRowContext(ctx, `
		SELECT public_kv_account_id, public_kv_namespace_id, public_kv_token_enc, probe_push_interval_min
		FROM cf_edge_config
		WHERE id = 1
	`).Scan(&accountID, &nsID, &tokenEnc, &intervalMin)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", 3, false, nil
	}
	if err != nil {
		return "", "", "", 3, false, err
	}
	if accountID == "" || nsID == "" || tokenEnc == "" {
		return "", "", "", intervalMin, false, nil
	}
	if intervalMin <= 0 {
		intervalMin = 3
	}
	tok, err := s.decryptCFToken(tokenEnc, cfPublicKVTokenAAD)
	if err != nil {
		return "", "", "", intervalMin, false, err
	}
	return accountID, nsID, tok, intervalMin, true, nil
}

func (s *Service) loadSSHKVCreds(ctx context.Context) (accountID, nsID, apiToken string, ok bool, err error) {
	var tokenEnc string
	err = s.db.QueryRowContext(ctx, `
		SELECT ssh_kv_account_id, ssh_kv_namespace_id, ssh_kv_token_enc
		FROM cf_edge_config
		WHERE id = 1
	`).Scan(&accountID, &nsID, &tokenEnc)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", false, nil
	}
	if err != nil {
		return "", "", "", false, err
	}
	if accountID == "" || nsID == "" || tokenEnc == "" {
		return "", "", "", false, nil
	}
	tok, err := s.decryptCFToken(tokenEnc, cfSSHKVTokenAAD)
	if err != nil {
		return "", "", "", false, err
	}
	return accountID, nsID, tok, true, nil
}

func (s *Service) decryptCFToken(encoded, aad string) (string, error) {
	if s.keys == nil {
		return "", fmt.Errorf("keyring not configured")
	}
	if b, err := s.keys.Decrypt(crypto.PurposeCFToken, encoded, []byte(aad)); err == nil {
		return string(b), nil
	}
	// Fallback without AAD in case another module encrypted with generic AAD.
	b, err := s.keys.Decrypt(crypto.PurposeCFToken, encoded, nil)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
