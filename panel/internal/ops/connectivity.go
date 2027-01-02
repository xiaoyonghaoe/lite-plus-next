package ops

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/netguard"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	maxExternalSourceNodes             = 30
	maxDirectionalPairs                = 200
	maxMatrixNodesPing                 = 16
	maxMatrixPairsPing                 = 240
	maxMatrixNodesTrace                = 12
	maxMatrixPairsTrace                = 132
	connectivityWorkerConcurrencyPing  = 12
	connectivityWorkerConcurrencyTrace = 8
	maxActiveConnectivityJobs          = 2
	maxFinishedConnectivityJobs        = 20
	connectivityJobTTL                 = 10 * time.Minute
	connectivityJobMaxDuration         = 10 * time.Minute
	connectivityPerNodeConcurrency     = 4
	connectivityPingTimeout            = 10 * time.Second
	connectivityTraceTimeout           = 35 * time.Second
	connectivityClassifyTimeout        = 10 * time.Second
	connectivityShutdownWaitTimeout    = 5 * time.Second
	maxConnectivityJSONBodyBytes       = 64 << 10

	connectivityJobRunning   = "running"
	connectivityJobCompleted = "completed"
	connectivityJobCanceled  = "canceled"

	connectivityItemPending   = "pending"
	connectivityItemRunning   = "running"
	connectivityItemCompleted = "completed"
	connectivityItemError     = "error"
	connectivityItemCanceled  = "canceled"
)

type resolvedProbeTarget struct {
	DisplayTarget string
	ResolvedIP    string
	Port          int
	IsIPv6        bool
	IPVersion     int    // 4 or 6
	Scheme        string // "" | "http" | "https"
	RawURL        string
	IsLiteralIP   bool
}

// SetProbeResolver overrides the DNS resolver used when validating external monitor probe targets.
// Passing nil restores net.DefaultResolver. Intended for deterministic unit testing.
func (s *Service) SetProbeResolver(r netguard.Resolver) {
	s.mu.Lock()
	s.probeResolver = r
	s.mu.Unlock()
}

func (s *Service) getProbeResolver() netguard.Resolver {
	s.mu.RLock()
	r := s.probeResolver
	s.mu.RUnlock()
	return r
}

func parseStrictPort(raw string) (int, error) {
	if raw == "" {
		return 0, errors.New("empty port")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, errors.New("port must contain only digits")
		}
	}
	p, err := strconv.Atoi(raw)
	if err != nil || p < 1 || p > 65535 {
		return 0, errors.New("port must be 1..65535")
	}
	return p, nil
}

func hasControlOrWhitespace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func parseProbeTargetSyntax(raw string, ipVersion int) (host string, port int, scheme, rawURL, cleaned string, err error) {
	if ipVersion != 0 && ipVersion != 4 && ipVersion != 6 {
		return "", 0, "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "ip_version must be 4 or 6").WithField("ip_version")
	}

	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "target is required").WithField("target")
	}
	if hasControlOrWhitespace(s) {
		return "", 0, "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "target must not contain whitespace or control characters").WithField("target")
	}

	var portStr string
	if strings.Contains(s, "://") {
		u, parseErr := url.Parse(s)
		if parseErr != nil {
			return "", 0, "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "invalid target URL").WithField("target")
		}
		if u.Opaque != "" {
			return "", 0, "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "opaque URL target is not allowed").WithField("target")
		}
		scheme = strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return "", 0, "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "only http and https URL schemes are allowed").
				WithField("target").
				WithAllowedValues("http", "https")
		}
		if u.User != nil || strings.Contains(u.Host, "@") {
			return "", 0, "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "target userinfo is not allowed").WithField("target")
		}
		host = u.Hostname()
		if host == "" {
			return "", 0, "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "target host is required").WithField("target")
		}
		if strings.Contains(host, "@") {
			return "", 0, "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "target userinfo is not allowed").WithField("target")
		}
		if strings.Contains(host, "%") {
			return "", 0, "", "", "", apierr.BadRequest(apierr.CodeSSRFBlocked, "zone-scoped target is not allowed").WithField("target")
		}
		portStr = u.Port()
		if portStr == "" {
			if scheme == "https" {
				port = 443
			} else {
				port = 80
			}
		} else {
			p, pErr := parseStrictPort(portStr)
			if pErr != nil {
				return "", 0, "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "port must be 1..65535").WithField("target")
			}
			port = p
		}
		rawURL = u.String()
	} else {
		authority := s
		if idx := strings.IndexAny(authority, "/?#"); idx >= 0 {
			authority = authority[:idx]
		}
		if authority == "" {
			return "", 0, "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "target host is required").WithField("target")
		}
		if strings.Contains(authority, "@") {
			return "", 0, "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "target userinfo is not allowed").WithField("target")
		}
		if strings.Contains(authority, "%") {
			return "", 0, "", "", "", apierr.BadRequest(apierr.CodeSSRFBlocked, "zone-scoped target is not allowed").WithField("target")
		}
		if h, p, splitErr := net.SplitHostPort(authority); splitErr == nil {
			host = h
			portStr = p
			if portStr == "" {
				return "", 0, "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "port must be 1..65535").WithField("target")
			}
		} else if strings.HasPrefix(authority, "[") && strings.HasSuffix(authority, "]") {
			host = authority[1 : len(authority)-1]
		} else if strings.ContainsAny(authority, "[]") {
			return "", 0, "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "invalid bracketed host syntax").WithField("target")
		} else {
			host = authority
		}
		if strings.ContainsAny(host, "[]") {
			return "", 0, "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "invalid host syntax").WithField("target")
		}
		if portStr != "" {
			p, pErr := parseStrictPort(portStr)
			if pErr != nil {
				return "", 0, "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "port must be 1..65535").WithField("target")
			}
			port = p
		}
		if host == "" {
			return "", 0, "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "target host is required").WithField("target")
		}
	}
	return host, port, scheme, rawURL, s, nil
}

func validateExternalProbeTarget(ctx context.Context, raw string, ipVersion int, resolver netguard.Resolver) (resolvedProbeTarget, error) {
	host, port, scheme, rawURL, s, err := parseProbeTargetSyntax(raw, ipVersion)
	if err != nil {
		return resolvedProbeTarget{}, err
	}

	isLiteralIP := net.ParseIP(host) != nil
	var allowed []netip.Addr
	if isLiteralIP {
		addr, err := netip.ParseAddr(host)
		if err != nil || addr.Zone() != "" {
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeSSRFBlocked, "invalid or zone-scoped target IP").WithField("target")
		}
		addr = addr.Unmap()
		if err := netguard.CheckAddr(addr); err != nil {
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeSSRFBlocked, fmt.Sprintf("target IP %s is not allowed: non-public address", addr)).WithField("target")
		}
		allowed = []netip.Addr{addr}
	} else {
		var err error
		allowed, err = netguard.ResolveAllowedIPs(ctx, host, resolver)
		if err != nil {
			msg := err.Error()
			if strings.Contains(msg, "non-public address") || strings.Contains(msg, "zone-scoped") {
				return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeSSRFBlocked, "target resolves to a non-public or restricted IP address").WithField("target")
			}
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "failed to resolve target hostname").WithField("target")
		}
	}

	var chosen netip.Addr
	switch ipVersion {
	case 4:
		for _, a := range allowed {
			if a.Is4() {
				chosen = a
				break
			}
		}
	case 6:
		for _, a := range allowed {
			if a.Is6() {
				chosen = a
				break
			}
		}
	default:
		for _, a := range allowed {
			if a.Is4() {
				chosen = a
				break
			}
		}
		if !chosen.IsValid() {
			for _, a := range allowed {
				if a.Is6() {
					chosen = a
					break
				}
			}
		}
	}

	if !chosen.IsValid() {
		return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("target has no allowed IPv%d address", ipVersion)).WithField("ip_version")
	}

	actualVer := 4
	if chosen.Is6() {
		actualVer = 6
	}
	return resolvedProbeTarget{
		DisplayTarget: s,
		ResolvedIP:    chosen.String(),
		Port:          port,
		IsIPv6:        chosen.Is6(),
		IPVersion:     actualVer,
		Scheme:        scheme,
		RawURL:        rawURL,
		IsLiteralIP:   isLiteralIP,
	}, nil
}

func validateHTTPingTarget(ctx context.Context, raw string, ipVersion int, resolver netguard.Resolver) (resolvedProbeTarget, error) {
	host, _, _, _, _, err := parseProbeTargetSyntax(raw, ipVersion)
	if err != nil {
		return resolvedProbeTarget{}, err
	}
	if net.ParseIP(host) == nil {
		return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "httping 不支持域名目标（防止裸 IP 破坏 Host/SNI 或 DNS rebinding）").
			WithField("target").
			WithSuggestion("请改用 tcping / icmp，或直接填写公网 IP URL")
	}
	return validateExternalProbeTarget(ctx, raw, ipVersion, resolver)
}

func validateRegisteredNodeIP(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, "invalid node IP address")
	}
	addr = addr.Unmap()
	if err := netguard.CheckAddr(addr); err != nil {
		return "", apierr.BadRequest(apierr.CodeSSRFBlocked, "node IP must be a public routable address")
	}
	return addr.String(), nil
}

func validateServerIPField(raw string, wantV4 bool, field string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid %s address", field)).WithField(field)
	}
	if wantV4 {
		if !addr.Is4() {
			return "", apierr.BadRequest(apierr.CodeValidationFailed, "ipv4 must be a valid IPv4 address").WithField(field)
		}
	} else {
		if !addr.Is6() || addr.Is4In6() {
			return "", apierr.BadRequest(apierr.CodeValidationFailed, "ipv6 must be a valid IPv6 address").WithField(field)
		}
	}
	return addr.String(), nil
}

func sanitizeReportedIP(raw string, wantV4 bool) string {
	ip, err := validateServerIPField(raw, wantV4, "ip")
	if err != nil {
		return ""
	}
	return ip
}

func formatPingTargetForAgent(mode string, res resolvedProbeTarget) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "tcping", "tcp":
		port := res.Port
		if port <= 0 {
			port = 80
		}
		return net.JoinHostPort(res.ResolvedIP, strconv.Itoa(port))
	case "icmp":
		return res.ResolvedIP
	case "httping", "http":
		if res.RawURL != "" {
			return res.RawURL
		}
		scheme := res.Scheme
		if scheme == "" {
			scheme = "http"
		}
		if res.Port > 0 {
			return scheme + "://" + net.JoinHostPort(res.ResolvedIP, strconv.Itoa(res.Port))
		}
		if res.IsIPv6 {
			return scheme + "://[" + res.ResolvedIP + "]"
		}
		return scheme + "://" + res.ResolvedIP
	default:
		return res.ResolvedIP
	}
}

func apiErrCode(err error) string {
	if err == nil {
		return ""
	}
	var ae *apierr.Error
	if errors.As(err, &ae) {
		return ae.Code
	}
	if strings.Contains(strings.ToLower(err.Error()), "offline") {
		return apierr.CodeAgentOffline
	}
	return apierr.CodeInternalError
}

func (s *Service) handleTopologyInboundPortCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeUUID  string `json:"node_uuid"`
		InboundID string `json:"inbound_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	req.NodeUUID = strings.TrimSpace(req.NodeUUID)
	req.InboundID = strings.TrimSpace(req.InboundID)
	if req.NodeUUID == "" || req.InboundID == "" {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "node_uuid and inbound_id are required"))
		return
	}
	var port int
	var protocol string
	err := s.db.QueryRowContext(r.Context(), `
		SELECT port, protocol FROM inbounds
		WHERE id = ? AND node_uuid = ? AND source_type = 'managed'
	`, req.InboundID, req.NodeUUID).Scan(&port, &protocol)
	if errors.Is(err, sql.ErrNoRows) {
		apierr.WriteError(w, apierr.NotFound(apierr.CodeNotFound, "managed inbound not found for node"))
		return
	}
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if port < 1 || port > 65535 {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "inbound port is invalid"))
		return
	}
	if s.hub == nil {
		apierr.WriteError(w, apierr.New(http.StatusServiceUnavailable, apierr.CodeAgentOffline, "WSS hub unavailable"))
		return
	}
	frame, err := s.hub.CallRPC(r.Context(), req.NodeUUID, wsproto.TypeNetPing, wsproto.NetPingRequest{
		Target:     fmt.Sprintf("127.0.0.1:%d", port),
		Mode:       "tcping",
		TimeoutSec: 3,
		Count:      2,
	})
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	var resp wsproto.NetPingResponse
	if err := frame.DecodePayload(&resp); err != nil {
		apierr.WriteError(w, apierr.New(http.StatusBadGateway, apierr.CodeInternalError, "invalid ping RPC response payload"))
		return
	}
	apierr.WriteJSON(w, http.StatusOK, resp)
}

// ── Async In-Memory Connectivity Probe Job API ─────────────────────────────

// ConnectivityCapabilitiesResponse describes runtime connectivity probe capabilities.
// It deliberately never exposes host filesystem paths.
type ConnectivityCapabilitiesResponse struct {
	ASNMMDBLoaded       bool `json:"asn_mmdb_loaded"`
	MaxMatrixNodes      int  `json:"max_matrix_nodes"`
	MaxMatrixNodesPing  int  `json:"max_matrix_nodes_ping"`
	MaxMatrixNodesTrace int  `json:"max_matrix_nodes_trace"`
	MaxPairs            int  `json:"max_pairs"`
	MaxPairsPing        int  `json:"max_pairs_ping"`
	MaxPairsTrace       int  `json:"max_pairs_trace"`
	MaxDirectionalPairs int  `json:"max_directional_pairs"`
	MaxExternalSources  int  `json:"max_external_sources"`
	MaxActiveJobs       int  `json:"max_active_jobs"`
	PerNodeConcurrency  int  `json:"per_node_concurrency"`
}

// ConnectivityJobAcceptedResponse is returned with HTTP 202 when a probe job is created.
type ConnectivityJobAcceptedResponse struct {
	JobID      string `json:"job_id"`
	Status     string `json:"status"`
	Target     string `json:"target,omitempty"`
	ResolvedIP string `json:"resolved_ip,omitempty"`
	IPVersion  int    `json:"ip_version,omitempty"`
	Total      int    `json:"total"`
	CreatedAt  string `json:"created_at"`
}

// ConnectivityJobItem describes a single directed probe edge inside a job.
type ConnectivityJobItem struct {
	SourceUUID string                         `json:"source_uuid"`
	SourceName string                         `json:"source_name,omitempty"`
	TargetUUID string                         `json:"target_uuid,omitempty"`
	TargetName string                         `json:"target_name,omitempty"`
	TargetIP   string                         `json:"target_ip,omitempty"`
	Status     string                         `json:"status"`
	ErrorCode  string                         `json:"error_code,omitempty"`
	Error      string                         `json:"error,omitempty"`
	Ping       *wsproto.NetPingResponse       `json:"ping,omitempty"`
	Traceroute *wsproto.NetTracerouteResponse `json:"traceroute,omitempty"`
	FinishedAt string                         `json:"finished_at,omitempty"`
}

// ConnectivityJobSnapshot is a deep-copied snapshot of a connectivity probe job.
type ConnectivityJobSnapshot struct {
	JobID          string                `json:"job_id"`
	Kind           string                `json:"kind"`
	Mode           string                `json:"mode"`
	IncludeReturn  bool                  `json:"include_return,omitempty"`
	Status         string                `json:"status"`
	Total          int                   `json:"total"`
	Completed      int                   `json:"completed"`
	Target         string                `json:"target,omitempty"`
	ResolvedIP     string                `json:"resolved_ip,omitempty"`
	IPVersion      int                   `json:"ip_version,omitempty"`
	Symmetric      *bool                 `json:"symmetric"`
	SymmetryReason string                `json:"symmetry_reason,omitempty"`
	CreatedAt      string                `json:"created_at"`
	FinishedAt     string                `json:"finished_at,omitempty"`
	Items          []ConnectivityJobItem `json:"items"`
}

type connectivityNodeInfo struct {
	UUID string
	Name string
	IPv4 string
	IPv6 string
}

type connectivityProbeTask struct {
	index         int
	sourceUUID    string
	targetUUID    string
	resolved      resolvedProbeTarget
	probeType     string
	pingMode      string
	traceProtocol string
	tracePort     int
	packetSize    int
}

type nodeSemaphore struct {
	ch   chan struct{}
	refs int
}

type connectivityJob struct {
	id            string
	kind          string
	mode          string
	includeReturn bool
	status        string
	total         int
	completed     int
	target        string
	resolvedIP    string
	ipVersion     int
	createdAt     time.Time
	finishedAt    time.Time
	items         []ConnectivityJobItem
	cancel        context.CancelFunc
}

type connectivityJobManager struct {
	mu           sync.Mutex
	now          func() time.Time
	rootCtx      context.Context
	rootCancel   context.CancelFunc
	shuttingDown bool
	inFlightJobs int
	wg           sync.WaitGroup
	jobs         map[string]*connectivityJob
	nodeSems     map[string]*nodeSemaphore
}

func newConnectivityJobManager(now func() time.Time) *connectivityJobManager {
	if now == nil {
		now = time.Now
	}
	rootCtx, rootCancel := context.WithCancel(context.Background())
	return &connectivityJobManager{
		now:        now,
		rootCtx:    rootCtx,
		rootCancel: rootCancel,
		jobs:       make(map[string]*connectivityJob),
		nodeSems:   make(map[string]*nodeSemaphore),
	}
}

func generateConnectivityJobID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (m *connectivityJobManager) nowUTC() time.Time {
	if m.now != nil {
		return m.now().UTC()
	}
	return time.Now().UTC()
}

func (m *connectivityJobManager) activeCountLocked() int {
	n := 0
	for _, j := range m.jobs {
		if j.status == connectivityJobRunning {
			n++
		}
	}
	return n
}

func (m *connectivityJobManager) pruneLocked(now time.Time) {
	type finishedEntry struct {
		id         string
		finishedAt time.Time
	}
	var finished []finishedEntry
	for id, j := range m.jobs {
		if j.status == connectivityJobRunning {
			continue
		}
		if !j.finishedAt.IsZero() && now.Sub(j.finishedAt) > connectivityJobTTL {
			delete(m.jobs, id)
			continue
		}
		finished = append(finished, finishedEntry{id: id, finishedAt: j.finishedAt})
	}
	if len(finished) <= maxFinishedConnectivityJobs {
		return
	}
	sort.Slice(finished, func(i, j int) bool {
		if !finished[i].finishedAt.Equal(finished[j].finishedAt) {
			return finished[i].finishedAt.Before(finished[j].finishedAt)
		}
		return finished[i].id < finished[j].id
	})
	removeCount := len(finished) - maxFinishedConnectivityJobs
	for i := 0; i < removeCount; i++ {
		delete(m.jobs, finished[i].id)
	}
}

func (m *connectivityJobManager) acquireNodeSem(ctx context.Context, nodeUUID string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	ns, ok := m.nodeSems[nodeUUID]
	if !ok {
		ns = &nodeSemaphore{ch: make(chan struct{}, connectivityPerNodeConcurrency)}
		m.nodeSems[nodeUUID] = ns
	}
	ns.refs++
	ch := ns.ch
	m.mu.Unlock()

	releaseRef := func() {
		m.mu.Lock()
		if cur, ok := m.nodeSems[nodeUUID]; ok && cur == ns {
			ns.refs--
			if ns.refs <= 0 {
				delete(m.nodeSems, nodeUUID)
			}
		}
		m.mu.Unlock()
	}

	select {
	case ch <- struct{}{}:
		return func() {
			<-ch
			releaseRef()
		}, nil
	case <-ctx.Done():
		releaseRef()
		return nil, ctx.Err()
	}
}

func isConnectivityItemFinished(status string) bool {
	return status == connectivityItemCompleted || status == connectivityItemError || status == connectivityItemCanceled
}

func clonePingResponse(in *wsproto.NetPingResponse) *wsproto.NetPingResponse {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
}

func cloneTracerouteResponse(in *wsproto.NetTracerouteResponse) *wsproto.NetTracerouteResponse {
	if in == nil {
		return nil
	}
	cp := *in
	if in.Hops != nil {
		cp.Hops = make([]wsproto.TracerouteHop, len(in.Hops))
		copy(cp.Hops, in.Hops)
	}
	if in.TransitPath != nil {
		cp.TransitPath = make([]string, len(in.TransitPath))
		copy(cp.TransitPath, in.TransitPath)
	}
	return &cp
}

func evaluateBidirectionalSymmetry(items []ConnectivityJobItem) (*bool, string) {
	if len(items) != 2 {
		return nil, ""
	}
	if !isConnectivityItemFinished(items[0].Status) || !isConnectivityItemFinished(items[1].Status) {
		return nil, ""
	}
	for _, it := range items {
		if it.Status == connectivityItemError || it.Status == connectivityItemCanceled {
			return nil, "反向节点离线/探测失败，无法判定对称性"
		}
		if it.Traceroute != nil && it.Traceroute.Error != "" {
			return nil, "反向节点离线/探测失败，无法判定对称性"
		}
	}
	if items[0].Traceroute == nil || items[1].Traceroute == nil ||
		len(items[0].Traceroute.TransitPath) == 0 || len(items[1].Traceroute.TransitPath) == 0 {
		return nil, "线索不足，无法判定对称性"
	}
	p0 := items[0].Traceroute.TransitPath
	revP1 := slices.Clone(items[1].Traceroute.TransitPath)
	slices.Reverse(revP1)
	if slices.Equal(p0, revP1) {
		v := true
		return &v, "去回程骨干链路一致"
	}
	v := false
	return &v, "去回程骨干链路不对称"
}

func (j *connectivityJob) snapshotLocked() ConnectivityJobSnapshot {
	items := make([]ConnectivityJobItem, len(j.items))
	for i, it := range j.items {
		items[i] = ConnectivityJobItem{
			SourceUUID: it.SourceUUID,
			SourceName: it.SourceName,
			TargetUUID: it.TargetUUID,
			TargetName: it.TargetName,
			TargetIP:   it.TargetIP,
			Status:     it.Status,
			ErrorCode:  it.ErrorCode,
			Error:      it.Error,
			Ping:       clonePingResponse(it.Ping),
			Traceroute: cloneTracerouteResponse(it.Traceroute),
			FinishedAt: it.FinishedAt,
		}
	}
	var sym *bool
	var symReason string
	if j.mode == "directional" && j.includeReturn && len(items) == 2 &&
		items[0].SourceUUID == items[1].TargetUUID && items[0].TargetUUID == items[1].SourceUUID {
		sym, symReason = evaluateBidirectionalSymmetry(items)
	}
	snap := ConnectivityJobSnapshot{
		JobID:          j.id,
		Kind:           j.kind,
		Mode:           j.mode,
		IncludeReturn:  j.includeReturn,
		Status:         j.status,
		Total:          j.total,
		Completed:      j.completed,
		Target:         j.target,
		ResolvedIP:     j.resolvedIP,
		IPVersion:      j.ipVersion,
		Symmetric:      sym,
		SymmetryReason: symReason,
		CreatedAt:      j.createdAt.UTC().Format(time.RFC3339),
		Items:          items,
	}
	if !j.finishedAt.IsZero() {
		snap.FinishedAt = j.finishedAt.UTC().Format(time.RFC3339)
	}
	return snap
}

func (m *connectivityJobManager) createJob(kind, mode string, includeReturn bool, target, resolvedIP string, ipVersion int, items []ConnectivityJobItem, hasRunnable bool) (*connectivityJob, context.Context, context.CancelFunc, error) {
	id, err := generateConnectivityJobID()
	if err != nil {
		return nil, nil, nil, apierr.Internal("failed to generate job id")
	}
	now := m.nowUTC()

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.shuttingDown || (m.rootCtx != nil && m.rootCtx.Err() != nil) {
		return nil, nil, nil, apierr.New(http.StatusServiceUnavailable, apierr.CodeAgentOffline, "服务正在关闭，暂不接受新探测任务")
	}
	m.pruneLocked(now)
	if hasRunnable && (m.activeCountLocked() >= maxActiveConnectivityJobs || m.inFlightJobs >= maxActiveConnectivityJobs) {
		return nil, nil, nil, apierr.TooManyRequests(apierr.CodeConflict, "当前活跃互联探测任务已达上限（2 个），请稍后或取消现有任务")
	}

	preCompleted := 0
	for _, it := range items {
		if isConnectivityItemFinished(it.Status) {
			preCompleted++
		}
	}

	j := &connectivityJob{
		id:            id,
		kind:          kind,
		mode:          mode,
		includeReturn: includeReturn,
		status:        connectivityJobRunning,
		total:         len(items),
		completed:     preCompleted,
		target:        target,
		resolvedIP:    resolvedIP,
		ipVersion:     ipVersion,
		createdAt:     now,
		items:         items,
	}

	var (
		jobCtx    context.Context
		jobCancel context.CancelFunc
	)
	if hasRunnable {
		if m.rootCtx == nil {
			m.rootCtx, m.rootCancel = context.WithCancel(context.Background())
		}
		jobCtx, jobCancel = context.WithTimeout(m.rootCtx, connectivityJobMaxDuration)
		j.cancel = jobCancel
		m.inFlightJobs++
		m.wg.Add(1)
	} else {
		j.status = connectivityJobCompleted
		j.finishedAt = now
	}

	m.jobs[id] = j
	m.pruneLocked(now)
	return j, jobCtx, jobCancel, nil
}

func (m *connectivityJobManager) getJob(id string) (ConnectivityJobSnapshot, bool) {
	now := m.nowUTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	j, ok := m.jobs[id]
	if !ok {
		return ConnectivityJobSnapshot{}, false
	}
	return j.snapshotLocked(), true
}

func (m *connectivityJobManager) releaseInFlightJob() {
	m.mu.Lock()
	if m.inFlightJobs > 0 {
		m.inFlightJobs--
	}
	m.mu.Unlock()
}

func (m *connectivityJobManager) cancelJob(id string) (bool, string) {
	now := m.nowUTC()
	m.mu.Lock()
	m.pruneLocked(now)
	j, ok := m.jobs[id]
	if !ok {
		m.mu.Unlock()
		return false, ""
	}
	if j.status == connectivityJobCompleted {
		m.mu.Unlock()
		return true, connectivityJobCompleted
	}
	if j.status == connectivityJobCanceled {
		m.mu.Unlock()
		return true, connectivityJobCanceled
	}
	cancelFn := j.cancel
	j.cancel = nil
	j.status = connectivityJobCanceled
	j.finishedAt = now
	nowStr := now.Format(time.RFC3339)
	for i := range j.items {
		if !isConnectivityItemFinished(j.items[i].Status) {
			j.items[i].Status = connectivityItemCanceled
			j.items[i].ErrorCode = ""
			if j.items[i].Error == "" {
				j.items[i].Error = "canceled"
			}
			j.items[i].FinishedAt = nowStr
		}
	}
	j.completed = j.total
	m.pruneLocked(now)
	m.mu.Unlock()

	if cancelFn != nil {
		cancelFn()
	}
	return true, connectivityJobCanceled
}

func (m *connectivityJobManager) markItemRunning(j *connectivityJob, idx int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if j.status != connectivityJobRunning || isConnectivityItemFinished(j.items[idx].Status) {
		return false
	}
	j.items[idx].Status = connectivityItemRunning
	return true
}

func (m *connectivityJobManager) finishItem(j *connectivityJob, idx int, update ConnectivityJobItem) {
	now := m.nowUTC()
	nowStr := now.Format(time.RFC3339)
	m.mu.Lock()
	defer m.mu.Unlock()
	if j.status != connectivityJobRunning || isConnectivityItemFinished(j.items[idx].Status) {
		return
	}
	j.items[idx].Status = update.Status
	j.items[idx].ErrorCode = update.ErrorCode
	j.items[idx].Error = update.Error
	j.items[idx].Ping = clonePingResponse(update.Ping)
	j.items[idx].Traceroute = cloneTracerouteResponse(update.Traceroute)
	j.items[idx].FinishedAt = nowStr
	j.completed++
}

func (m *connectivityJobManager) finishJob(j *connectivityJob, canceled bool) {
	now := m.nowUTC()
	nowStr := now.Format(time.RFC3339)
	m.mu.Lock()
	defer m.mu.Unlock()
	j.cancel = nil
	if j.status != connectivityJobRunning {
		return
	}
	if canceled {
		j.status = connectivityJobCanceled
		for i := range j.items {
			if !isConnectivityItemFinished(j.items[i].Status) {
				j.items[i].Status = connectivityItemCanceled
				if j.items[i].Error == "" {
					j.items[i].Error = "canceled"
				}
				j.items[i].FinishedAt = nowStr
			}
		}
		j.completed = j.total
	} else {
		j.status = connectivityJobCompleted
	}
	j.finishedAt = now
	m.pruneLocked(now)
}

func (m *connectivityJobManager) shutdown() {
	now := m.nowUTC()
	nowStr := now.Format(time.RFC3339)
	m.mu.Lock()
	m.shuttingDown = true
	rootCancel := m.rootCancel
	var cancels []context.CancelFunc
	for _, j := range m.jobs {
		if j.status == connectivityJobRunning {
			j.status = connectivityJobCanceled
			j.finishedAt = now
			for i := range j.items {
				if !isConnectivityItemFinished(j.items[i].Status) {
					j.items[i].Status = connectivityItemCanceled
					if j.items[i].Error == "" {
						j.items[i].Error = "panel shutting down"
					}
					j.items[i].FinishedAt = nowStr
				}
			}
			j.completed = j.total
			if j.cancel != nil {
				cancels = append(cancels, j.cancel)
				j.cancel = nil
			}
		}
	}
	m.mu.Unlock()

	if rootCancel != nil {
		rootCancel()
	}
	for _, fn := range cancels {
		fn()
	}

	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(connectivityShutdownWaitTimeout):
	}
}

func (s *Service) getConnectivityJobManager() *connectivityJobManager {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.connJobs == nil {
		s.connJobs = newConnectivityJobManager(s.now)
	}
	return s.connJobs
}

// ShutdownConnectivityJobs cancels all active in-memory connectivity probe jobs and waits briefly for workers to exit.
func (s *Service) ShutdownConnectivityJobs() {
	s.mu.RLock()
	mgr := s.connJobs
	s.mu.RUnlock()
	if mgr != nil {
		mgr.shutdown()
	}
}

func dedupUUIDs(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		v := strings.TrimSpace(item)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func decodeConnectivityJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxConnectivityJSONBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "request body exceeds 64 KiB limit"))
			return false
		}
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return false
	}
	return true
}

func (s *Service) lookupServersByUUID(ctx context.Context, uuids []string, fieldFor func(uuid string) string) (map[string]connectivityNodeInfo, error) {
	if len(uuids) == 0 {
		return map[string]connectivityNodeInfo{}, nil
	}
	placeholders := make([]string, len(uuids))
	args := make([]any, len(uuids))
	for i, id := range uuids {
		placeholders[i] = "?"
		args[i] = id
	}
	query := fmt.Sprintf("SELECT uuid, name, ipv4, ipv6 FROM servers WHERE uuid IN (%s)", strings.Join(placeholders, ","))
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	res := make(map[string]connectivityNodeInfo, len(uuids))
	for rows.Next() {
		var info connectivityNodeInfo
		if err := rows.Scan(&info.UUID, &info.Name, &info.IPv4, &info.IPv6); err != nil {
			return nil, err
		}
		res[info.UUID] = info
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, id := range uuids {
		if _, ok := res[id]; !ok {
			field := "source_uuids"
			if fieldFor != nil {
				if f := fieldFor(id); f != "" {
					field = f
				}
			}
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("server not found: %s", id)).WithField(field)
		}
	}
	return res, nil
}

func validateConnectivityCommonParams(probeType, pingMode, traceProtocol string, port, packetSize int) (normProbeType, normPingMode, normTraceProtocol string, err error) {
	normProbeType = strings.ToLower(strings.TrimSpace(probeType))
	if normProbeType == "" {
		normProbeType = "both"
	}
	switch normProbeType {
	case "ping", "traceroute", "both":
	default:
		return "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "invalid probe_type").
			WithField("probe_type").
			WithAllowedValues("ping", "traceroute", "both")
	}

	normPingMode = strings.ToLower(strings.TrimSpace(pingMode))
	if normPingMode == "" {
		normPingMode = "tcping"
	}
	switch normPingMode {
	case "tcping", "icmp", "httping":
	default:
		return "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "invalid ping_mode").
			WithField("ping_mode").
			WithAllowedValues("tcping", "icmp", "httping")
	}

	normTraceProtocol = strings.ToLower(strings.TrimSpace(traceProtocol))
	if normTraceProtocol == "" {
		normTraceProtocol = "icmp"
	}
	switch normTraceProtocol {
	case "icmp", "tcp", "auto":
	default:
		return "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "invalid trace_protocol").
			WithField("trace_protocol").
			WithAllowedValues("icmp", "tcp", "auto")
	}

	if port < 0 || port > 65535 {
		return "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "port must be 0 or 1..65535").WithField("port")
	}
	if packetSize != 0 && (packetSize < 48 || packetSize > 1472) {
		return "", "", "", apierr.BadRequest(apierr.CodeValidationFailed, "packet_size must be 0 or 48..1472").WithField("packet_size")
	}
	return normProbeType, normPingMode, normTraceProtocol, nil
}

func applyPortOverride(res resolvedProbeTarget, overridePort int) resolvedProbeTarget {
	if overridePort <= 0 {
		return res
	}
	res.Port = overridePort
	if res.RawURL != "" {
		if u, err := url.Parse(res.RawURL); err == nil && u.Scheme != "" {
			u.Host = net.JoinHostPort(res.ResolvedIP, strconv.Itoa(overridePort))
			res.RawURL = u.String()
		} else {
			res.RawURL = ""
		}
	}
	return res
}

func (s *Service) executeConnectivityTask(jobCtx context.Context, mgr *connectivityJobManager, task connectivityProbeTask) ConnectivityJobItem {
	out := ConnectivityJobItem{Status: connectivityItemCompleted}
	if jobCtx.Err() != nil {
		out.Status = connectivityItemCanceled
		out.Error = "canceled"
		return out
	}
	if s.hub == nil {
		out.Status = connectivityItemError
		out.ErrorCode = apierr.CodeAgentOffline
		out.Error = "WSS hub unavailable"
		return out
	}

	wantPing := task.probeType == "ping" || task.probeType == "both"
	wantTrace := task.probeType == "traceroute" || task.probeType == "both"

	// Strictly serial when probe_type == "both": ping first, then traceroute.
	var pingFailed bool
	if wantPing {
		runPing := func() (wsproto.Frame, error, bool) {
			release, err := mgr.acquireNodeSem(jobCtx, task.sourceUUID)
			if err != nil {
				return wsproto.Frame{}, err, false
			}
			defer release()
			pingCtx, cancel := context.WithTimeout(jobCtx, connectivityPingTimeout)
			defer cancel()
			frame, rpcErr := s.hub.CallRPC(pingCtx, task.sourceUUID, wsproto.TypeNetPing, wsproto.NetPingRequest{
				Target:     formatPingTargetForAgent(task.pingMode, task.resolved),
				Mode:       task.pingMode,
				TimeoutSec: int(connectivityPingTimeout / time.Second),
				Count:      4,
			})
			return frame, rpcErr, true
		}
		frame, rpcErr, acquired := runPing()
		if !acquired {
			out.Status = connectivityItemCanceled
			out.Error = "canceled"
			return out
		}

		if rpcErr != nil {
			if jobCtx.Err() != nil {
				out.Status = connectivityItemCanceled
				out.Error = "canceled"
				return out
			}
			code := apiErrCode(rpcErr)
			out.ErrorCode = code
			out.Error = rpcErr.Error()
			if !wantTrace || code == apierr.CodeAgentOffline {
				out.Status = connectivityItemError
				return out
			}
			pingFailed = true
		} else {
			var resp wsproto.NetPingResponse
			if err := frame.DecodePayload(&resp); err != nil {
				out.ErrorCode = apierr.CodeInternalError
				out.Error = "invalid ping RPC response payload"
				if !wantTrace {
					out.Status = connectivityItemError
					return out
				}
				pingFailed = true
			} else {
				out.Ping = &resp
			}
		}
	}

	if wantTrace {
		if jobCtx.Err() != nil {
			out.Status = connectivityItemCanceled
			out.Error = "canceled"
			return out
		}
		runTrace := func() (wsproto.Frame, error, bool) {
			release, err := mgr.acquireNodeSem(jobCtx, task.sourceUUID)
			if err != nil {
				return wsproto.Frame{}, err, false
			}
			defer release()
			traceCtx, cancel := context.WithTimeout(jobCtx, connectivityTraceTimeout)
			defer cancel()
			frame, rpcErr := s.hub.CallRPC(traceCtx, task.sourceUUID, wsproto.TypeNetTraceroute, wsproto.NetTracerouteRequest{
				Target:     task.resolved.ResolvedIP,
				IPVersion:  task.resolved.IPVersion,
				MaxHops:    30,
				TimeoutMs:  900,
				Protocol:   task.traceProtocol,
				Port:       task.tracePort,
				PacketSize: task.packetSize,
			})
			return frame, rpcErr, true
		}
		frame, rpcErr, acquired := runTrace()
		if !acquired {
			out.Status = connectivityItemCanceled
			out.Error = "canceled"
			return out
		}

		if rpcErr != nil {
			if jobCtx.Err() != nil {
				out.Status = connectivityItemCanceled
				out.Error = "canceled"
				return out
			}
			out.Status = connectivityItemError
			out.ErrorCode = apiErrCode(rpcErr)
			out.Error = rpcErr.Error()
			return out
		}
		var resp wsproto.NetTracerouteResponse
		if err := frame.DecodePayload(&resp); err != nil {
			out.Status = connectivityItemError
			out.ErrorCode = apierr.CodeInternalError
			out.Error = "invalid traceroute RPC response payload"
			return out
		}
		if resp.Error == "" || len(resp.Hops) > 0 {
			classifyCtx, ccancel := context.WithTimeout(jobCtx, connectivityClassifyTimeout)
			res := ClassifyReturnRouteDetailedContext(classifyCtx, "", resp.Hops, s.getReturnRouteClassifier())
			ccancel()
			resp.Hops = res.Hops
			resp.DetectedRoute = res.Route
			resp.Confidence = res.Confidence
			resp.Reason = res.Reason
			resp.TransitPath = res.TransitPath
		}
		out.Traceroute = &resp
	}

	if pingFailed && out.Traceroute == nil {
		out.Status = connectivityItemError
	}
	return out
}

func (s *Service) startConnectivityJobWorkers(mgr *connectivityJobManager, job *connectivityJob, jobCtx context.Context, jobCancel context.CancelFunc, probeType string, tasks []connectivityProbeTask) {
	if len(tasks) == 0 {
		return
	}
	workers := connectivityWorkerConcurrencyTrace
	if probeType == "ping" {
		workers = connectivityWorkerConcurrencyPing
	}
	if len(tasks) < workers {
		workers = len(tasks)
	}
	taskCh := make(chan connectivityProbeTask, len(tasks))
	for _, t := range tasks {
		taskCh <- t
	}
	close(taskCh)

	go func() {
		defer func() {
			jobCancel()
			mgr.releaseInFlightJob()
			mgr.wg.Done()
		}()

		var jobWG sync.WaitGroup
		for i := 0; i < workers; i++ {
			jobWG.Add(1)
			go func() {
				defer jobWG.Done()
				for task := range taskCh {
					if jobCtx.Err() != nil {
						mgr.finishItem(job, task.index, ConnectivityJobItem{
							Status: connectivityItemCanceled,
							Error:  "canceled",
						})
						continue
					}
					if !mgr.markItemRunning(job, task.index) {
						continue
					}
					res := s.executeConnectivityTask(jobCtx, mgr, task)
					mgr.finishItem(job, task.index, res)
				}
			}()
		}
		jobWG.Wait()
		mgr.finishJob(job, jobCtx.Err() != nil)
	}()
}

func (s *Service) handleGetConnectivityCapabilities(w http.ResponseWriter, _ *http.Request) {
	apierr.WriteJSON(w, http.StatusOK, ConnectivityCapabilitiesResponse{
		ASNMMDBLoaded:       s.HasASNMMDB(),
		MaxMatrixNodes:      maxMatrixNodesTrace,
		MaxMatrixNodesPing:  maxMatrixNodesPing,
		MaxMatrixNodesTrace: maxMatrixNodesTrace,
		MaxPairs:            maxMatrixPairsTrace,
		MaxPairsPing:        maxMatrixPairsPing,
		MaxPairsTrace:       maxMatrixPairsTrace,
		MaxDirectionalPairs: maxDirectionalPairs,
		MaxExternalSources:  maxExternalSourceNodes,
		MaxActiveJobs:       maxActiveConnectivityJobs,
		PerNodeConcurrency:  connectivityPerNodeConcurrency,
	})
}

func (s *Service) handleCreateServerConnectivityJob(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode          string   `json:"mode"`
		SourceUUIDs   []string `json:"source_uuids"`
		TargetUUIDs   []string `json:"target_uuids"`
		IncludeReturn bool     `json:"include_return,omitempty"`
		IPVersion     int      `json:"ip_version"`
		ProbeType     string   `json:"probe_type"`
		PingMode      string   `json:"ping_mode"`
		TraceProtocol string   `json:"trace_protocol"`
		Port          int      `json:"port"`
		PacketSize    int      `json:"packet_size"`
	}
	if !decodeConnectivityJSON(w, r, &req) {
		return
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	switch mode {
	case "directional", "matrix":
	default:
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "invalid mode").
			WithField("mode").
			WithAllowedValues("directional", "matrix"))
		return
	}

	ipVersion := req.IPVersion
	if ipVersion == 0 {
		ipVersion = 4
	}
	if ipVersion != 4 && ipVersion != 6 {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "ip_version must be 4 or 6").
			WithField("ip_version").
			WithAllowedValues("4", "6"))
		return
	}

	probeType, pingMode, traceProtocol, err := validateConnectivityCommonParams(req.ProbeType, req.PingMode, req.TraceProtocol, req.Port, req.PacketSize)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}

	sources := dedupUUIDs(req.SourceUUIDs)
	targets := dedupUUIDs(req.TargetUUIDs)

	type directedEdge struct{ src, tgt string }
	var (
		edges         []directedEdge
		allUUIDs      []string
		includeReturn = mode == "directional" && req.IncludeReturn
	)
	seenEdges := make(map[directedEdge]struct{})
	addEdge := func(src, tgt string, limit int) bool {
		if src == tgt {
			return true
		}
		e := directedEdge{src: src, tgt: tgt}
		if _, ok := seenEdges[e]; ok {
			return true
		}
		if len(edges) >= limit {
			return false
		}
		seenEdges[e] = struct{}{}
		edges = append(edges, e)
		return true
	}

	switch mode {
	case "directional":
		if len(sources) == 0 {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "source_uuids must contain at least 1 server").WithField("source_uuids"))
			return
		}
		if len(targets) == 0 {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "target_uuids must contain at least 1 server").WithField("target_uuids"))
			return
		}
		for _, src := range sources {
			for _, tgt := range targets {
				if !addEdge(src, tgt, maxDirectionalPairs) {
					apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("probe pairs exceed limit (%d)", maxDirectionalPairs)))
					return
				}
				if includeReturn && !addEdge(tgt, src, maxDirectionalPairs) {
					apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("probe pairs exceed limit (%d)", maxDirectionalPairs)))
					return
				}
			}
		}
		if len(edges) == 0 {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "no valid non-self probe pairs generated"))
			return
		}
		allUUIDs = dedupUUIDs(append(slices.Clone(sources), targets...))
	case "matrix":
		nodeLimit, pairLimit := maxMatrixNodesTrace, maxMatrixPairsTrace
		if probeType == "ping" {
			nodeLimit, pairLimit = maxMatrixNodesPing, maxMatrixPairsPing
		}
		if len(sources) < 2 || len(sources) > nodeLimit {
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("matrix mode requires 2..%d distinct source servers", nodeLimit)).WithField("source_uuids"))
			return
		}
		for i, src := range sources {
			for j, tgt := range sources {
				if i == j {
					continue
				}
				if !addEdge(src, tgt, pairLimit) {
					apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("probe pairs exceed limit (%d)", pairLimit)))
					return
				}
			}
		}
		allUUIDs = sources
	}

	fieldByUUID := make(map[string]string, len(allUUIDs))
	if mode != "matrix" {
		for _, id := range targets {
			fieldByUUID[id] = "target_uuids"
		}
	}
	for _, id := range sources {
		fieldByUUID[id] = "source_uuids"
	}
	nodes, err := s.lookupServersByUUID(r.Context(), allUUIDs, func(id string) string {
		return fieldByUUID[id]
	})
	if err != nil {
		apierr.WriteError(w, err)
		return
	}

	nowStr := s.now().UTC().Format(time.RFC3339)
	items := make([]ConnectivityJobItem, len(edges))
	var tasks []connectivityProbeTask

	tracePort := req.Port
	if tracePort <= 0 && (traceProtocol == "tcp" || traceProtocol == "auto") {
		tracePort = 80
	}

	resolver := s.getProbeResolver()
	for idx, edge := range edges {
		srcNode := nodes[edge.src]
		tgtNode := nodes[edge.tgt]
		rawIP := strings.TrimSpace(tgtNode.IPv4)
		if ipVersion == 6 {
			rawIP = strings.TrimSpace(tgtNode.IPv6)
		}

		item := ConnectivityJobItem{
			SourceUUID: srcNode.UUID,
			SourceName: srcNode.Name,
			TargetUUID: tgtNode.UUID,
			TargetName: tgtNode.Name,
			Status:     connectivityItemPending,
		}

		if rawIP == "" {
			item.Status = connectivityItemError
			item.ErrorCode = apierr.CodeValidationFailed
			item.Error = fmt.Sprintf("target node %s has no IPv%d address", tgtNode.Name, ipVersion)
			item.FinishedAt = nowStr
			items[idx] = item
			continue
		}

		if _, famErr := validateServerIPField(rawIP, ipVersion == 4, "target_ip"); famErr != nil {
			item.Status = connectivityItemError
			item.ErrorCode = apiErrCode(famErr)
			item.Error = famErr.Error()
			item.FinishedAt = nowStr
			items[idx] = item
			continue
		}

		validIP, ipErr := validateRegisteredNodeIP(rawIP)
		if ipErr != nil {
			item.Status = connectivityItemError
			item.ErrorCode = apiErrCode(ipErr)
			item.Error = ipErr.Error()
			item.FinishedAt = nowStr
			items[idx] = item
			continue
		}
		item.TargetIP = validIP

		var resolved resolvedProbeTarget
		if (probeType == "ping" || probeType == "both") && pingMode == "httping" {
			effPort := req.Port
			scheme := "http"
			if effPort <= 0 {
				effPort = 80
			} else if effPort == 443 {
				scheme = "https"
			}
			rawURL := scheme + "://" + net.JoinHostPort(validIP, strconv.Itoa(effPort))
			var vErr error
			resolved, vErr = validateHTTPingTarget(r.Context(), rawURL, ipVersion, resolver)
			if vErr != nil {
				item.Status = connectivityItemError
				item.ErrorCode = apiErrCode(vErr)
				item.Error = vErr.Error()
				item.FinishedAt = nowStr
				items[idx] = item
				continue
			}
		} else {
			resolved = resolvedProbeTarget{
				DisplayTarget: validIP,
				ResolvedIP:    validIP,
				Port:          req.Port,
				IsIPv6:        ipVersion == 6,
				IPVersion:     ipVersion,
				IsLiteralIP:   true,
			}
		}

		items[idx] = item
		tasks = append(tasks, connectivityProbeTask{
			index:         idx,
			sourceUUID:    srcNode.UUID,
			targetUUID:    tgtNode.UUID,
			resolved:      resolved,
			probeType:     probeType,
			pingMode:      pingMode,
			traceProtocol: traceProtocol,
			tracePort:     tracePort,
			packetSize:    req.PacketSize,
		})
	}

	mgr := s.getConnectivityJobManager()
	job, jobCtx, jobCancel, err := mgr.createJob("server", mode, includeReturn, "", "", ipVersion, items, len(tasks) > 0)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if len(tasks) > 0 {
		s.startConnectivityJobWorkers(mgr, job, jobCtx, jobCancel, probeType, tasks)
	}

	apierr.WriteJSON(w, http.StatusAccepted, ConnectivityJobAcceptedResponse{
		JobID:     job.id,
		Status:    job.status,
		Total:     job.total,
		CreatedAt: job.createdAt.UTC().Format(time.RFC3339),
	})
}

func (s *Service) handleCreateExternalConnectivityJob(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SourceUUIDs   []string `json:"source_uuids"`
		Target        string   `json:"target"`
		IPVersion     int      `json:"ip_version"`
		ProbeType     string   `json:"probe_type"`
		PingMode      string   `json:"ping_mode"`
		TraceProtocol string   `json:"trace_protocol"`
		Port          int      `json:"port"`
		PacketSize    int      `json:"packet_size"`
	}
	if !decodeConnectivityJSON(w, r, &req) {
		return
	}

	if req.IPVersion != 0 && req.IPVersion != 4 && req.IPVersion != 6 {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "ip_version must be 0, 4, or 6").
			WithField("ip_version").
			WithAllowedValues("0", "4", "6"))
		return
	}
	probeType, pingMode, traceProtocol, err := validateConnectivityCommonParams(req.ProbeType, req.PingMode, req.TraceProtocol, req.Port, req.PacketSize)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}

	sources := dedupUUIDs(req.SourceUUIDs)
	if len(sources) == 0 || len(sources) > maxExternalSourceNodes {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("source_uuids must contain 1..%d distinct servers", maxExternalSourceNodes)).WithField("source_uuids"))
		return
	}

	resolver := s.getProbeResolver()
	var resolved resolvedProbeTarget
	if (probeType == "ping" || probeType == "both") && pingMode == "httping" {
		resolved, err = validateHTTPingTarget(r.Context(), req.Target, req.IPVersion, resolver)
	} else {
		resolved, err = validateExternalProbeTarget(r.Context(), req.Target, req.IPVersion, resolver)
	}
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	resolved = applyPortOverride(resolved, req.Port)

	nodes, err := s.lookupServersByUUID(r.Context(), sources, func(string) string {
		return "source_uuids"
	})
	if err != nil {
		apierr.WriteError(w, err)
		return
	}

	tracePort := 0
	if traceProtocol == "tcp" || traceProtocol == "auto" {
		if resolved.Port > 0 {
			tracePort = resolved.Port
		} else {
			tracePort = 80
		}
	}

	items := make([]ConnectivityJobItem, len(sources))
	tasks := make([]connectivityProbeTask, len(sources))
	for idx, srcID := range sources {
		node := nodes[srcID]
		items[idx] = ConnectivityJobItem{
			SourceUUID: node.UUID,
			SourceName: node.Name,
			TargetIP:   resolved.ResolvedIP,
			Status:     connectivityItemPending,
		}
		tasks[idx] = connectivityProbeTask{
			index:         idx,
			sourceUUID:    node.UUID,
			resolved:      resolved,
			probeType:     probeType,
			pingMode:      pingMode,
			traceProtocol: traceProtocol,
			tracePort:     tracePort,
			packetSize:    req.PacketSize,
		}
	}

	mgr := s.getConnectivityJobManager()
	job, jobCtx, jobCancel, err := mgr.createJob("external", "external", false, resolved.DisplayTarget, resolved.ResolvedIP, resolved.IPVersion, items, true)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.startConnectivityJobWorkers(mgr, job, jobCtx, jobCancel, probeType, tasks)

	apierr.WriteJSON(w, http.StatusAccepted, ConnectivityJobAcceptedResponse{
		JobID:      job.id,
		Status:     job.status,
		Target:     resolved.DisplayTarget,
		ResolvedIP: resolved.ResolvedIP,
		IPVersion:  resolved.IPVersion,
		Total:      job.total,
		CreatedAt:  job.createdAt.UTC().Format(time.RFC3339),
	})
}

func (s *Service) handleGetConnectivityJob(w http.ResponseWriter, r *http.Request) {
	jobID := strings.TrimSpace(r.PathValue("job_id"))
	if jobID == "" {
		apierr.WriteError(w, apierr.NotFound(apierr.CodeNotFound, "connectivity probe job not found"))
		return
	}
	snap, ok := s.getConnectivityJobManager().getJob(jobID)
	if !ok {
		apierr.WriteError(w, apierr.NotFound(apierr.CodeNotFound, "connectivity probe job not found"))
		return
	}
	apierr.WriteJSON(w, http.StatusOK, snap)
}

func (s *Service) handleCancelConnectivityJob(w http.ResponseWriter, r *http.Request) {
	jobID := strings.TrimSpace(r.PathValue("job_id"))
	if jobID == "" {
		apierr.WriteError(w, apierr.NotFound(apierr.CodeNotFound, "connectivity probe job not found"))
		return
	}
	found, status := s.getConnectivityJobManager().cancelJob(jobID)
	if !found {
		apierr.WriteError(w, apierr.NotFound(apierr.CodeNotFound, "connectivity probe job not found"))
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"status": status,
	})
}
