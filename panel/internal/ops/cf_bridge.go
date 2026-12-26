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
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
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
	req.Header.Set("Content-Type", "application/octet-stream")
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

// SanitizedProbeLive is written to PUBLIC_KV under "probe:live" (aligned with cf-pages/functions/types.ts ProbeLiveKV).
// Strictly omits: hidden servers, real ipv4/ipv6, private_remark, agent tokens, and private billing prices!
type SanitizedProbeLive struct {
	UpdatedAt string                   `json:"updated_at"`
	Nodes     []SanitizedProbeLiveNode `json:"nodes"`
}

type SanitizedProbeLiveNode struct {
	UUID            string                 `json:"uuid"`
	Name            string                 `json:"name"`
	Region          string                 `json:"region"`
	OS              string                 `json:"os"`
	Arch            string                 `json:"arch"`
	Online          bool                   `json:"online"`
	LastSeenAt      string                 `json:"last_seen_at"`
	CPUPct          float64                `json:"cpu_pct"`
	MemPct          float64                `json:"mem_pct"`
	MemUsedBytes    uint64                 `json:"mem_used_bytes,omitempty"`
	SwapPct         float64                `json:"swap_pct"`
	SwapUsedBytes   uint64                 `json:"swap_used_bytes,omitempty"`
	SwapTotalBytes  uint64                 `json:"swap_total_bytes,omitempty"`
	DiskPct         float64                `json:"disk_pct"`
	DiskUsedBytes   uint64                 `json:"disk_used_bytes,omitempty"`
	Load1           float64                `json:"load_1"`
	Load5           float64                `json:"load_5,omitempty"`
	Load15          float64                `json:"load_15,omitempty"`
	NetUpBPS        uint64                 `json:"net_up_bps"`
	NetDownBPS      uint64                 `json:"net_down_bps"`
	TotalUpBytes    uint64                 `json:"total_up_bytes"`
	TotalDownBytes  uint64                 `json:"total_down_bytes"`
	MonthUsedBytes  int64                  `json:"month_used_bytes"`
	MonthRxBytes    int64                  `json:"month_rx_bytes,omitempty"`
	MonthTxBytes    int64                  `json:"month_tx_bytes,omitempty"`
	MonthLimitBytes int64                  `json:"month_limit_bytes"`
	TrafficResetDay int                    `json:"traffic_reset_day,omitempty"`
	UptimeSec       uint64                 `json:"uptime_sec,omitempty"`
	Processes       int                    `json:"processes,omitempty"`
	TCPConns        int                    `json:"tcp_conns,omitempty"`
	UDPConns        int                    `json:"udp_conns,omitempty"`
	AgentVersion    string                 `json:"agent_version,omitempty"`
	LatencyTargets  []SanitizedLatencyItem `json:"latency_targets"`
	ReturnRoutes    []SanitizedRouteItem   `json:"return_routes,omitempty"`
}

type SanitizedLatencyItem struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	RTTMs   *float64 `json:"rtt_ms"`
	LossPct float64  `json:"loss_pct"`
	Bars1H  []string `json:"bars_1h"`
}

type SanitizedRouteItem struct {
	ISP   string `json:"isp"`
	Route string `json:"route"`
	OK    bool   `json:"ok"`
}

// SanitizedProbeMeta is written to PUBLIC_KV under "probe:meta" (aligned with cf-worker/src/types.ts ProbeMetaKV).
type SanitizedProbeMeta struct {
	SiteTitle     string                   `json:"site_title"`
	SubPath       string                   `json:"sub_path,omitempty"`
	Theme         string                   `json:"theme,omitempty"`
	ThemeURL      string                   `json:"theme_url,omitempty"`
	ThemeOptions  map[string]any           `json:"theme_options,omitempty"`
	ThemeSettings map[string]any           `json:"theme_settings,omitempty"`
	CustomCTName  string                   `json:"custom_ct_name,omitempty"`
	CustomCUName  string                   `json:"custom_cu_name,omitempty"`
	CustomCMName  string                   `json:"custom_cm_name,omitempty"`
	CustomBDName  string                   `json:"custom_bd_name,omitempty"`
	UpdatedAt     string                   `json:"updated_at"`
	Nodes         []SanitizedProbeMetaNode `json:"nodes"`
}

type SanitizedProbeMetaNode struct {
	UUID            string `json:"uuid"`
	Name            string `json:"name"`
	Tags            string `json:"tags,omitempty"`
	Weight          int    `json:"weight"`
	Region          string `json:"region"`
	PublicRemark    string `json:"public_remark,omitempty"`
	BandwidthText   string `json:"bandwidth_text"`
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	CPUCores        int    `json:"cpu_cores"`
	CPUModel        string `json:"cpu_model,omitempty"`
	MemTotalBytes   uint64 `json:"mem_total_bytes"`
	DiskTotalBytes  uint64 `json:"disk_total_bytes"`
	HasIPv4         bool   `json:"has_ipv4,omitempty"`
	HasIPv6         bool   `json:"has_ipv6,omitempty"`
	TrafficCalcType string `json:"traffic_calc_type,omitempty"`
	BillingPrice    string `json:"billing_price,omitempty"`
	BillingCycle    string `json:"billing_cycle,omitempty"`
	Currency        string `json:"currency,omitempty"`
	ExpireDate      string `json:"expire_date,omitempty"`
	AutoRenewal     bool   `json:"auto_renewal,omitempty"`
}

// SanitizedProbeHistory is written to PUBLIC_KV under "probe:history" (aligned with cf-pages/functions/types.ts ProbeHistoryKV).
type SanitizedProbeHistory struct {
	UpdatedAt string                              `json:"updated_at"`
	Aggregate []SanitizedAggregateHistoryPoint    `json:"aggregate"`
	ByNode    map[string]SanitizedNodeHistoryData `json:"by_node"`
}

type SanitizedAggregateHistoryPoint struct {
	TS      string `json:"ts"`
	UpBPS   uint64 `json:"up_bps"`
	DownBPS uint64 `json:"down_bps"`
}

type SanitizedNodeHistoryData struct {
	Load []SanitizedLoadHistoryPoint `json:"load"`
	Ping []SanitizedPingHistoryPoint `json:"ping"`
}

type SanitizedLoadHistoryPoint struct {
	TS        string  `json:"ts"`
	CPU       float64 `json:"cpu"`
	Mem       float64 `json:"mem"`
	Load      float64 `json:"load"`
	NetInBPS  uint64  `json:"net_in_bps,omitempty"`
	NetOutBPS uint64  `json:"net_out_bps,omitempty"`
}

type SanitizedPingHistoryPoint struct {
	TS      string   `json:"ts"`
	Target  string   `json:"target"`
	RTTMs   *float64 `json:"rtt_ms"`
	LossPct float64  `json:"loss_pct"`
}

// BuildSanitizedProbeSnapshots constructs strictly sanitized probe:live, probe:history, and probe:meta payloads
// aligned 1:1 with cf-pages/functions/types.ts.
func (s *Service) BuildSanitizedProbeSnapshots(ctx context.Context) (*SanitizedProbeLive, *SanitizedProbeHistory, *SanitizedProbeMeta, error) {
	servers, err := s.ListServers(ctx, "", "", "")
	if err != nil {
		return nil, nil, nil, err
	}
	now := s.now().UTC()
	nowStr := db.FormatUTC(now)

	siteTitle := "Lite-Plus Next"
	var rawTitle string
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = 'site_title'`).Scan(&rawTitle); err == nil && strings.TrimSpace(rawTitle) != "" {
		siteTitle = strings.TrimSpace(rawTitle)
	}

	// Target names & map for latency & return-route aggregation display.
	targetNames := make(map[string]string)
	targetMap := make(map[string]MonitorTarget)
	if targets, err := s.ListMonitorTargets(ctx, ""); err == nil {
		for _, t := range targets {
			targetNames[t.ID] = t.Name
			targetMap[t.ID] = t
		}
	}

	live := &SanitizedProbeLive{UpdatedAt: nowStr, Nodes: make([]SanitizedProbeLiveNode, 0)}
	activeTheme := s.GetActiveProbeTheme(ctx)
	activeThemeURL := s.GetActiveProbeThemeURL(ctx)
	themeOpts := s.GetCFSMThemeOptions(ctx)
	subPath := "s"
	var rawSubPath string
	if err := s.db.QueryRowContext(ctx, `SELECT sub_path FROM cf_edge_config WHERE id = 1`).Scan(&rawSubPath); err == nil {
		if cleaned := strings.Trim(strings.TrimSpace(rawSubPath), "/"); cleaned != "" {
			subPath = cleaned
		}
	}
	slots := s.resolveCFSMLatencySlots(ctx)
	meta := &SanitizedProbeMeta{
		SiteTitle:     siteTitle,
		SubPath:       subPath,
		Theme:         activeTheme,
		ThemeURL:      activeThemeURL,
		ThemeOptions:  themeOpts,
		ThemeSettings: themeOpts,
		CustomCTName:  slots.slotNames["ct"],
		CustomCUName:  slots.slotNames["cu"],
		CustomCMName:  slots.slotNames["cm"],
		CustomBDName:  slots.slotNames["bd"],
		UpdatedAt:     nowStr,
		Nodes:         make([]SanitizedProbeMetaNode, 0),
	}
	hist := &SanitizedProbeHistory{
		UpdatedAt: nowStr,
		Aggregate: make([]SanitizedAggregateHistoryPoint, 0),
		ByNode:    make(map[string]SanitizedNodeHistoryData),
	}

	type aggBucket struct {
		ts      time.Time
		upBPS   uint64
		downBPS uint64
	}
	aggByTS := make(map[int64]*aggBucket)
	cutoff24h := now.Add(-24 * time.Hour)
	cutoff1h := now.Add(-1 * time.Hour)

	for _, srv := range servers {
		// Strict sanitization: NEVER export hidden servers!
		if srv.Hidden {
			continue
		}

		liveNode := SanitizedProbeLiveNode{
			UUID:            srv.UUID,
			Name:            srv.Name,
			Region:          srv.EffectiveRegion,
			Online:          srv.Online,
			MonthLimitBytes: srv.TrafficLimitBytes,
			TrafficResetDay: srv.TrafficResetDay,
			LatencyTargets:  make([]SanitizedLatencyItem, 0),
		}
		if srv.LastSeenAt != nil {
			liveNode.LastSeenAt = *srv.LastSeenAt
		}
		if tr, err := s.GetServerTraffic(ctx, srv.UUID); err == nil {
			liveNode.MonthUsedBytes = tr.EffectiveBytes
			liveNode.MonthRxBytes = tr.RawDownloadBytes
			liveNode.MonthTxBytes = tr.RawUploadBytes
			if tr.CalibrationDelta != 0 {
				switch srv.TrafficLimitType {
				case "up":
					liveNode.MonthTxBytes = tr.EffectiveBytes
				case "down":
					liveNode.MonthRxBytes = tr.EffectiveBytes
				default:
					liveNode.MonthRxBytes = maxInt64(0, tr.EffectiveBytes-liveNode.MonthTxBytes)
				}
			}
		}

		priceStr := ""
		if srv.BillingPriceMicros > 0 {
			priceStr = fmt.Sprintf("%.2f", float64(srv.BillingPriceMicros)/1_000_000.0)
		}
		metaNode := SanitizedProbeMetaNode{
			UUID:            srv.UUID,
			Name:            srv.Name,
			Tags:            srv.Tags,
			Weight:          srv.Weight,
			Region:          srv.EffectiveRegion,
			PublicRemark:    srv.PublicRemark, // ONLY public_remark (NEVER private_remark!)
			BandwidthText:   srv.BandwidthText,
			HasIPv4:         strings.TrimSpace(srv.IPv4) != "",
			HasIPv6:         strings.TrimSpace(srv.IPv6) != "",
			TrafficCalcType: cfsmTrafficCalcType(srv.TrafficLimitType),
			BillingPrice:    priceStr,
			BillingCycle:    cfsmBillingCycle(srv.BillingCycleDays),
			Currency:        cfsmCurrencySymbol(srv.BillingCurrency),
			ExpireDate:      cfsmFormatDateOnly(srv.BillingExpiredAt),
			AutoRenewal:     srv.AutoRenewal,
		}

		nodeHist := SanitizedNodeHistoryData{
			Load: make([]SanitizedLoadHistoryPoint, 0),
			Ping: make([]SanitizedPingHistoryPoint, 0),
		}

		s.mu.RLock()
		if nt, ok := s.telemetry[srv.UUID]; ok {
			latestLoad := 0.0
			if nt.latest != nil {
				m := nt.latest.Metrics
				liveNode.OS = m.OS
				liveNode.Arch = m.Arch
				liveNode.CPUPct = m.CPUUsage
				liveNode.Load1 = m.Load1
				liveNode.Load5 = m.Load5
				liveNode.Load15 = m.Load15
				latestLoad = m.Load1
				liveNode.NetUpBPS = m.NetOutRate
				liveNode.NetDownBPS = m.NetInRate
				liveNode.TotalUpBytes = m.NetOutTotal
				liveNode.TotalDownBytes = m.NetInTotal
				liveNode.MemUsedBytes = m.MemUsed
				liveNode.SwapUsedBytes = m.SwapUsed
				liveNode.SwapTotalBytes = m.SwapTotal
				liveNode.DiskUsedBytes = m.DiskUsed
				liveNode.UptimeSec = m.UptimeSec
				liveNode.Processes = m.Processes
				liveNode.TCPConns = m.TCPConns
				liveNode.UDPConns = m.UDPConns
				liveNode.AgentVersion = m.AgentVersion
				if m.MemTotal > 0 {
					liveNode.MemPct = float64(m.MemUsed) * 100.0 / float64(m.MemTotal)
				}
				if m.SwapTotal > 0 {
					liveNode.SwapPct = float64(m.SwapUsed) * 100.0 / float64(m.SwapTotal)
				}
				if m.DiskTotal > 0 {
					liveNode.DiskPct = float64(m.DiskUsed) * 100.0 / float64(m.DiskTotal)
				}
				metaNode.OS = m.OS
				metaNode.Arch = m.Arch
				metaNode.CPUCores = m.CPUCores
				metaNode.CPUModel = m.CPUModel
				metaNode.MemTotalBytes = m.MemTotal
				metaNode.DiskTotalBytes = m.DiskTotal
			}

			// Latency targets + 12-bar 1h status history & ping history records.
			tids := make([]string, 0, len(nt.pingSamples))
			for tid := range nt.pingSamples {
				tids = append(tids, tid)
			}
			sort.Strings(tids)
			for _, tid := range tids {
				pts := nt.pingSamples[tid]
				if len(pts) == 0 {
					continue
				}
				tName := targetNames[tid]
				if tName == "" {
					tName = tid
				}
				last := pts[len(pts)-1]
				var rttPtr *float64
				if last.lossPct < 100 && last.rttMs > 0 {
					v := last.rttMs
					rttPtr = &v
				}
				bars := buildLatencyBars1H(pts, cutoff1h)
				liveNode.LatencyTargets = append(liveNode.LatencyTargets, SanitizedLatencyItem{
					ID:      tid,
					Name:    tName,
					RTTMs:   rttPtr,
					LossPct: last.lossPct,
					Bars1H:  bars,
				})
				for _, pt := range pts {
					if pt.ts.Before(cutoff24h) {
						continue
					}
					var pRTT *float64
					if pt.lossPct < 100 && pt.rttMs > 0 {
						v := pt.rttMs
						pRTT = &v
					}
					nodeHist.Ping = append(nodeHist.Ping, SanitizedPingHistoryPoint{
						TS:      db.FormatUTC(pt.ts.UTC()),
						Target:  tName,
						RTTMs:   pRTT,
						LossPct: pt.lossPct,
					})
				}
			}

			// Compact 24h load & aggregate bandwidth history from 1h rollup (falling back to 5m/1m when fresh).
			sourceBuckets := nt.rollup1h
			if len(sourceBuckets) < 2 && len(nt.rollup5m) > len(sourceBuckets) {
				sourceBuckets = nt.rollup5m
			}
			if len(sourceBuckets) < 2 && len(nt.rollup1m) > len(sourceBuckets) {
				sourceBuckets = nt.rollup1m
			}
			for _, b := range sourceBuckets {
				if b.BucketStart.Before(cutoff24h) || b.Count == 0 {
					continue
				}
				avgCPU := b.CPUSum / float64(b.Count)
				avgMem := b.MemPctSum / float64(b.Count)
				avgUp := b.NetOutSum / uint64(b.Count)
				avgDown := b.NetInSum / uint64(b.Count)

				nodeHist.Load = append(nodeHist.Load, SanitizedLoadHistoryPoint{
					TS:        db.FormatUTC(b.BucketStart.UTC()),
					CPU:       avgCPU,
					Mem:       avgMem,
					Load:      latestLoad,
					NetInBPS:  avgDown,
					NetOutBPS: avgUp,
				})

				tsKey := b.BucketStart.UTC().Unix()
				agg, exists := aggByTS[tsKey]
				if !exists {
					agg = &aggBucket{ts: b.BucketStart.UTC()}
					aggByTS[tsKey] = agg
				}
				agg.upBPS += avgUp
				agg.downBPS += avgDown
			}
		}
		s.mu.RUnlock()

		hist.ByNode[srv.UUID] = nodeHist

		if rrStates, err := s.ListReturnRouteStates(ctx, srv.UUID); err == nil {
			agg := AggregateCarrierReturnRoutes(rrStates, targetMap)
			stackPresence := make(map[string]int)
			for _, item := range agg {
				if t, ok := targetMap[item.SourceTargetID]; ok {
					if norm := normalizeISP(t.ISP); norm != "" {
						if item.IPVersion == 6 {
							stackPresence[norm] |= 2
						} else {
							stackPresence[norm] |= 1
						}
					}
				}
			}
			for _, item := range agg {
				norm := ""
				if t, ok := targetMap[item.SourceTargetID]; ok {
					norm = normalizeISP(t.ISP)
				}
				label := item.ISP
				if norm != "" {
					label = norm
					if stackPresence[norm] == 3 && item.IPVersion == 6 {
						label = norm + "-v6"
					}
				} else if nm := targetNames[item.SourceTargetID]; nm != "" {
					label = nm
				} else {
					label = item.SourceTargetID
				}
				liveNode.ReturnRoutes = append(liveNode.ReturnRoutes, SanitizedRouteItem{
					ISP:   label,
					Route: item.Route,
					OK:    item.OK,
				})
			}
		}

		live.Nodes = append(live.Nodes, liveNode)
		meta.Nodes = append(meta.Nodes, metaNode)
	}

	aggKeys := make([]int64, 0, len(aggByTS))
	for k := range aggByTS {
		aggKeys = append(aggKeys, k)
	}
	sort.Slice(aggKeys, func(i, j int) bool { return aggKeys[i] < aggKeys[j] })
	for _, k := range aggKeys {
		b := aggByTS[k]
		hist.Aggregate = append(hist.Aggregate, SanitizedAggregateHistoryPoint{
			TS:      db.FormatUTC(b.ts),
			UpBPS:   b.upBPS,
			DownBPS: b.downBPS,
		})
	}

	return live, hist, meta, nil
}

func buildLatencyBars1H(pts []pingMetricPoint, cutoff1h time.Time) []string {
	recent := make([]pingMetricPoint, 0, 12)
	for _, pt := range pts {
		if !pt.ts.Before(cutoff1h) {
			recent = append(recent, pt)
		}
	}
	if len(recent) == 0 {
		recent = pts
	}
	if len(recent) > 12 {
		recent = recent[len(recent)-12:]
	}
	bars := make([]string, 0, len(recent))
	for _, pt := range recent {
		switch {
		case pt.lossPct >= 50 || pt.rttMs <= 0:
			bars = append(bars, "down")
		case pt.lossPct >= 5:
			bars = append(bars, "warn")
		default:
			bars = append(bars, "ok")
		}
	}
	return bars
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
	metaHashPayload, _ := json.Marshal(struct {
		SiteTitle     string                   `json:"site_title"`
		SubPath       string                   `json:"sub_path"`
		Theme         string                   `json:"theme"`
		ThemeURL      string                   `json:"theme_url"`
		ThemeSettings map[string]any           `json:"theme_settings"`
		Nodes         []SanitizedProbeMetaNode `json:"nodes"`
	}{
		SiteTitle:     meta.SiteTitle,
		SubPath:       meta.SubPath,
		Theme:         meta.Theme,
		ThemeURL:      meta.ThemeURL,
		ThemeSettings: meta.ThemeSettings,
		Nodes:         meta.Nodes,
	})
	metaSum := sha256.Sum256(metaHashPayload)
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

func probeThemeContentType(webPath string) string {
	switch strings.ToLower(filepath.Ext(webPath)) {
	case ".html", ".htm":
		return "text/html; charset=utf-8"
	case ".js", ".mjs":
		return "application/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".json":
		return "application/json; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".webp":
		return "image/webp"
	case ".gif":
		return "image/gif"
	case ".ico":
		return "image/x-icon"
	case ".woff2":
		return "font/woff2"
	case ".woff":
		return "font/woff"
	case ".ttf":
		return "font/ttf"
	case ".wasm":
		return "application/wasm"
	default:
		if ct := mime.TypeByExtension(filepath.Ext(webPath)); ct != "" {
			return ct
		}
		return "application/octet-stream"
	}
}

func (s *Service) triggerPublicProbeMetaSyncAsync() {
	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, _ = s.SyncPublicProbeToKV(bgCtx, false)
	}()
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
	pollIntervalSec, _ := s.loadSSHPollPolicy(ctx)
	effectiveMaxWindow := sshCmdMaxWindow
	if pollIntervalSec > 60 {
		if w := time.Duration(pollIntervalSec*2) * time.Second; w > effectiveMaxWindow {
			effectiveMaxWindow = w
		}
	}

	// Prune old dedup entries (> 10m).
	s.mu.Lock()
	for id, seenAt := range s.sshDedup {
		if now.Sub(seenAt) > 10*time.Minute {
			delete(s.sshDedup, id)
		}
	}
	s.mu.Unlock()

	for _, cmd := range cmds {
		isPanelCmd := cmd.Action == "panel_open" || cmd.Action == "panel_close"
		if strings.TrimSpace(cmd.CmdID) == "" || (!isPanelCmd && strings.TrimSpace(cmd.NodeUUID) == "") {
			continue
		}
		if isPanelCmd && strings.TrimSpace(cmd.NodeUUID) == "" {
			cmd.NodeUUID = "__panel__"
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

		// Validate command expires_at window (reject stale or excessively future-dated commands).
		expTime, parseErr := db.ParseUTC(cmd.ExpiresAt)
		if parseErr != nil || !expTime.After(now) || expTime.Sub(now) > effectiveMaxWindow+30*time.Second {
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

		if isPanelCmd {
			s.mu.RLock()
			toggleFn := s.onPanelPublicToggle
			s.mu.RUnlock()
			openPanel := cmd.Action == "panel_open"
			var toggleErr error
			if toggleFn == nil {
				toggleErr = fmt.Errorf("panel public toggle handler not configured")
			} else {
				toggleErr = toggleFn(ctx, openPanel)
			}
			if toggleErr != nil {
				s.writeCFEdgeAudit(ctx, cmd, audit.StatusError, toggleErr.Error())
				s.putSSHStatus(ctx, acct, ns, token, SSHNodeEdgeStatus{
					NodeUUID:  "__panel__",
					CmdID:     cmd.CmdID,
					Action:    cmd.Action,
					Scope:     "all",
					ClientIP:  cmd.ClientIP,
					Open:      false,
					Status:    "error",
					Detail:    toggleErr.Error(),
					UpdatedAt: nowStr,
				})
				continue
			}
			processed++
			s.writeCFEdgeAudit(ctx, cmd, audit.StatusOK, "panel public access updated via cf_2fa queue")
			s.putSSHStatus(ctx, acct, ns, token, SSHNodeEdgeStatus{
				NodeUUID:  "__panel__",
				CmdID:     cmd.CmdID,
				Action:    cmd.Action,
				Scope:     "all",
				ClientIP:  cmd.ClientIP,
				Open:      openPanel,
				Status:    "applied",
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

// GetSSHPollStats returns today's (CST) SSH 2FA KV poll count and last poll timestamp.
func (s *Service) GetSSHPollStats() (int, string) {
	now := s.now().UTC()
	today := now.In(BeijingTZ).Format("2006-01-02")
	s.mu.RLock()
	defer s.mu.RUnlock()
	cnt := 0
	if s.sshPollDay == today {
		cnt = s.sshPollCount
	}
	last := ""
	if !s.sshPollLastAt.IsZero() {
		last = db.FormatUTC(s.sshPollLastAt)
	}
	return cnt, last
}

func (s *Service) loadSSHPollPolicy(ctx context.Context) (intervalSec int, maxDaily int) {
	intervalSec = int(sshQueuePollEvery / time.Second)
	maxDaily = 0
	if s.db == nil {
		return intervalSec, maxDaily
	}
	var dbInterval, dbMax int
	if err := s.db.QueryRowContext(ctx, `SELECT ssh_poll_interval_sec, ssh_poll_max_daily FROM cf_edge_config WHERE id = 1`).Scan(&dbInterval, &dbMax); err == nil {
		intervalSec = dbInterval
		maxDaily = dbMax
	}
	return intervalSec, maxDaily
}

// TryScheduledSSHPoll enforces configured ssh_poll_max_daily (CST natural day) and records poll metrics.
// Returns (processed, skippedByLimit, err).
func (s *Service) TryScheduledSSHPoll(ctx context.Context) (int, bool, error) {
	_, maxDaily := s.loadSSHPollPolicy(ctx)
	now := s.now().UTC()
	today := now.In(BeijingTZ).Format("2006-01-02")

	s.mu.Lock()
	if s.sshPollDay != today {
		s.sshPollDay = today
		s.sshPollCount = 0
	}
	if maxDaily > 0 && s.sshPollCount >= maxDaily {
		s.mu.Unlock()
		return 0, true, nil
	}
	s.sshPollCount++
	s.sshPollLastAt = now
	s.mu.Unlock()

	n, err := s.PollSSHCommandQueueOnce(ctx)
	return n, false, err
}

// StartSSHQueuePoller runs the configurable SSH 2FA command queue poller until ctx is cancelled.
// Reloads ssh_poll_interval_sec and ssh_poll_max_daily dynamically on every cycle (0 = paused).
func (s *Service) StartSSHQueuePoller(ctx context.Context) {
	go func() {
		for {
			intervalSec, _ := s.loadSSHPollPolicy(ctx)
			wait := time.Duration(intervalSec) * time.Second
			if intervalSec <= 0 {
				wait = 10 * time.Second
			}
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			if intervalSec <= 0 {
				continue
			}
			if _, _, _, ok, _ := s.loadSSHKVCreds(ctx); !ok {
				continue
			}
			_, _, _ = s.TryScheduledSSHPoll(ctx)
		}
	}()
}

func (s *Service) handlePollSSHQueueNow(w http.ResponseWriter, r *http.Request) {
	processed, err := s.PollSSHCommandQueueOnce(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	now := s.now().UTC()
	today := now.In(BeijingTZ).Format("2006-01-02")
	s.mu.Lock()
	if s.sshPollDay != today {
		s.sshPollDay = today
		s.sshPollCount = 0
	}
	s.sshPollCount++
	s.sshPollLastAt = now
	cnt := s.sshPollCount
	s.mu.Unlock()

	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"processed":            processed,
		"ssh_poll_today_count": cnt,
		"ssh_poll_last_at":     db.FormatUTC(now),
	})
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

func (s *Service) fallbackCFAccountID(ctx context.Context) string {
	var acc string
	_ = s.db.QueryRowContext(ctx, `
		SELECT account_id FROM cf_credentials
		WHERE TRIM(account_id) != ''
		ORDER BY updated_at DESC LIMIT 1
	`).Scan(&acc)
	return strings.TrimSpace(acc)
}

func (s *Service) loadPublicKVCreds(ctx context.Context) (accountID, nsID, apiToken string, intervalMin int, ok bool, err error) {
	var tokenEnc, sshAcc string
	var probeEnabled int
	err = s.db.QueryRowContext(ctx, `
		SELECT probe_enabled, public_kv_account_id, public_kv_namespace_id, public_kv_token_enc, probe_push_interval_min, ssh_kv_account_id
		FROM cf_edge_config
		WHERE id = 1
	`).Scan(&probeEnabled, &accountID, &nsID, &tokenEnc, &intervalMin, &sshAcc)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", 3, false, nil
	}
	if err != nil {
		return "", "", "", 3, false, err
	}
	if probeEnabled == 0 {
		return "", "", "", intervalMin, false, nil
	}
	accountID = strings.TrimSpace(accountID)
	nsID = strings.TrimSpace(nsID)
	if accountID == "" {
		if strings.TrimSpace(sshAcc) != "" {
			accountID = strings.TrimSpace(sshAcc)
		} else {
			accountID = s.fallbackCFAccountID(ctx)
		}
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
	var tokenEnc, pubAcc string
	err = s.db.QueryRowContext(ctx, `
		SELECT ssh_kv_account_id, ssh_kv_namespace_id, ssh_kv_token_enc, public_kv_account_id
		FROM cf_edge_config
		WHERE id = 1
	`).Scan(&accountID, &nsID, &tokenEnc, &pubAcc)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", false, nil
	}
	if err != nil {
		return "", "", "", false, err
	}
	accountID = strings.TrimSpace(accountID)
	nsID = strings.TrimSpace(nsID)
	if accountID == "" {
		if strings.TrimSpace(pubAcc) != "" {
			accountID = strings.TrimSpace(pubAcc)
		} else {
			accountID = s.fallbackCFAccountID(ctx)
		}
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
