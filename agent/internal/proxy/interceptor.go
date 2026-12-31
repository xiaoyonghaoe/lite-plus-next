package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	FlushByteThreshold = 64 * 1024 // 64 KiB atomic flush threshold
	FlushInterval      = 2 * time.Second
	MaxDomainKeys      = 2048
	TopDomainsLimit    = 30
)

var (
	ErrUserDenied         = errors.New("proxy user revoked/denied")
	ErrUserExpired        = errors.New("proxy user expired")
	ErrUserQuotaExceeded  = errors.New("proxy user quota exceeded")
	ErrDeviceLimitReached = errors.New("proxy user concurrent device IP limit reached")
)

// ConnMeta identifies the authenticated user, inbound/virtual inbound, and destination domain for a proxied connection.
type ConnMeta struct {
	UserID           string
	InboundID        string
	VirtualInboundID string
	ClientIP         string
	TargetDomain     string
}

type usageKey struct {
	userID           string
	inboundID        string
	virtualInboundID string
}

type domainKey struct {
	userID           string
	inboundID        string
	virtualInboundID string
	rootDomain       string
}

type byteCounter struct {
	up   int64
	down int64
}

type userPolicy struct {
	userID       string
	quotaBytes   int64
	usedBytes    int64
	rateLimitBPS int64
	deviceLimit  int
	expiresAt    int64
	limiter      *tokenBucket
}

// tokenBucket implements a thread-safe byte token bucket (rate = rate_limit_bps / 8 B/s).
type tokenBucket struct {
	mu       sync.Mutex
	rateBps  float64 // bytes per second
	burst    float64
	tokens   float64
	lastTime time.Time
}

func newTokenBucket(rateBitsPerSec int64) *tokenBucket {
	if rateBitsPerSec <= 0 {
		return nil
	}
	bytesPerSec := float64(rateBitsPerSec) / 8.0
	if bytesPerSec < 1024 {
		bytesPerSec = 1024
	}
	burst := bytesPerSec
	if burst < 32*1024 {
		burst = 32 * 1024
	}
	return &tokenBucket{
		rateBps:  bytesPerSec,
		burst:    burst,
		tokens:   burst,
		lastTime: time.Now(),
	}
}

func (tb *tokenBucket) Wait(ctx context.Context, n int) error {
	if tb == nil || n <= 0 {
		return nil
	}
	for {
		tb.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(tb.lastTime).Seconds()
		if elapsed > 0 {
			tb.tokens += elapsed * tb.rateBps
			if tb.tokens > tb.burst {
				tb.tokens = tb.burst
			}
			tb.lastTime = now
		}
		need := float64(n)
		if tb.tokens >= need || need > tb.burst && tb.tokens >= tb.burst {
			consume := need
			if consume > tb.tokens {
				consume = tb.tokens
			}
			tb.tokens -= consume
			tb.mu.Unlock()
			return nil
		}
		deficit := need - tb.tokens
		if deficit > tb.burst {
			deficit = tb.burst
		}
		waitDur := time.Duration(deficit / tb.rateBps * float64(time.Second))
		if waitDur < time.Millisecond {
			waitDur = time.Millisecond
		}
		tb.mu.Unlock()

		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

type activeSession interface {
	io.Closer
	Flush()
}

type activeConnEntry struct {
	sess   activeSession
	userID string
	ip     string
}

type authCredMapping struct {
	userID           string
	virtualInboundID string
}

// Interceptor is the unified single-layer proxy traffic interceptor:
// - zero reflect+unsafe, zero double loopback SOCKS5 bridging
// - per-user quota, token-bucket rate limit (rate_limit_bps / 8 B/s), concurrent public IP limit
// - 1s expiry kicker & immediate revoke kick
// - persistent deny lists (denied.json / expired.json / quota-denied.json)
// - atomic byte accounting flushed every 64 KiB / 2s / conn close
// - eTLD+1 root domain normalization (2048-key cap, Top-30 report) & (inbound_id, virtual_inbound_id) ledger
type Interceptor struct {
	layout         *agentrt.Layout
	statsOn        atomic.Bool
	lastActivityAt atomic.Int64
	nowFn          func() time.Time

	mu          sync.RWMutex
	policies    map[string]*userPolicy
	denied      map[string]int64 // userID -> unix timestamp
	expired     map[string]int64
	quotaDenied map[string]int64

	// Tag/auth_user lookup maps populated by ApplyCredentials for embedded core hooks.
	tagToInboundID map[string]string
	authUserMap    map[string]authCredMapping

	// Concurrent active connections/sessions & public IP tracking per user.
	activeConns map[activeSession]activeConnEntry
	userIPRefs  map[string]map[string]int   // userID -> ip -> active conn count
	userIPSeen  map[string]map[string]int64 // userID -> ip -> last seen unix ts

	// Buffered deltas awaiting next 15s metrics.usage flush.
	statsMu      sync.Mutex
	windowFrom   int64
	usageDeltas  map[usageKey]*byteCounter
	domainDeltas map[domainKey]*byteCounter
}

// NewInterceptor initializes the unified single-layer Interceptor and loads persistent deny lists.
func NewInterceptor(layout *agentrt.Layout) *Interceptor {
	now := time.Now().UTC()
	in := &Interceptor{
		layout:       layout,
		nowFn:        func() time.Time { return time.Now().UTC() },
		policies:       make(map[string]*userPolicy),
		denied:         make(map[string]int64),
		expired:        make(map[string]int64),
		quotaDenied:    make(map[string]int64),
		tagToInboundID: make(map[string]string),
		authUserMap:    make(map[string]authCredMapping),
		activeConns:    make(map[activeSession]activeConnEntry),
		userIPRefs:     make(map[string]map[string]int),
		userIPSeen:     make(map[string]map[string]int64),
		windowFrom:   now.Unix(),
		usageDeltas:  make(map[usageKey]*byteCounter),
		domainDeltas: make(map[domainKey]*byteCounter),
	}
	in.statsOn.Store(true)
	in.lastActivityAt.Store(now.Unix())
	in.loadDenyLists()
	return in
}

// ActiveConnCount returns the exact number of currently open proxy sessions/connections
// across all embedded cores (including both end-user traffic and internal __relay traffic).
func (in *Interceptor) ActiveConnCount() int {
	in.mu.RLock()
	n := len(in.activeConns)
	in.mu.RUnlock()
	return n
}

// IdleSeconds returns how many consecutive seconds the proxy has had zero active connections
// and zero transferred bytes. Returns 0 whenever any proxy connection is currently open.
func (in *Interceptor) IdleSeconds() int {
	if in.ActiveConnCount() > 0 {
		return 0
	}
	last := in.lastActivityAt.Load()
	now := in.nowFn().Unix()
	if last <= 0 || now <= last {
		return 0
	}
	return int(now - last)
}

// SetStatsEnabled toggles domain/traffic stats collection (lock-free fast path when disabled).
func (in *Interceptor) SetStatsEnabled(enabled bool) {
	in.statsOn.Store(enabled)
}

// StatsEnabled reports whether multi-dimensional traffic/domain stats are enabled.
func (in *Interceptor) StatsEnabled() bool {
	return in.statsOn.Load()
}

// ApplyCredentials updates user policies directly from explicit plaintext credentials in proxy.config.apply.
func (in *Interceptor) ApplyCredentials(inbounds []wsproto.ProxyInboundSpec) {
	in.mu.Lock()
	defer in.mu.Unlock()

	now := in.nowFn().Unix()
	seen := make(map[string]struct{})
	newTagMap := make(map[string]string, len(inbounds))
	newAuthMap := make(map[string]authCredMapping)
	for _, inb := range inbounds {
		if inb.Tag != "" {
			id := inb.ID
			if id == "" {
				id = inb.Tag
			}
			newTagMap[inb.Tag] = id
		}
		for _, cred := range inb.Credentials {
			if cred.AuthUser != "" && cred.UserID != "" {
				newAuthMap[cred.AuthUser] = authCredMapping{
					userID:           cred.UserID,
					virtualInboundID: cred.VirtualInboundID,
				}
			}
			if cred.UserID == "" {
				continue
			}
			seen[cred.UserID] = struct{}{}
			p := in.policies[cred.UserID]
			if p == nil {
				p = &userPolicy{userID: cred.UserID}
				in.policies[cred.UserID] = p
			}
			p.quotaBytes = cred.QuotaBytes
			p.usedBytes = cred.UsedBytes
			p.deviceLimit = cred.DeviceLimit
			p.expiresAt = cred.ExpiresAt
			if p.rateLimitBPS != cred.RateLimitBPS {
				p.rateLimitBPS = cred.RateLimitBPS
				p.limiter = newTokenBucket(cred.RateLimitBPS)
			}

			// Re-evaluate persistent deny sets against fresh Panel snapshot.
			delete(in.denied, cred.UserID)
			if cred.ExpiresAt > 0 && cred.ExpiresAt <= now {
				in.expired[cred.UserID] = now
			} else {
				delete(in.expired, cred.UserID)
			}
			if cred.QuotaBytes > 0 && cred.UsedBytes >= cred.QuotaBytes {
				in.quotaDenied[cred.UserID] = now
			} else {
				delete(in.quotaDenied, cred.UserID)
			}
		}
	}
	in.tagToInboundID = newTagMap
	in.authUserMap = newAuthMap
	in.persistDenyListsLocked()
}

// ResolveMeta resolves compiled core tags (including split dual-stack "<tag>__v1") and
// auth_user identifiers (e.g. "<user_id>@v<virtual_inbound_id>") into a canonical ConnMeta.
func (in *Interceptor) ResolveMeta(inboundTag, authUser, clientIP, targetDomain string) ConnMeta {
	baseTag := strings.TrimSpace(inboundTag)
	if idx := strings.Index(baseTag, "__v"); idx > 0 {
		baseTag = baseTag[:idx]
	}
	au := strings.TrimSpace(authUser)

	in.mu.RLock()
	inbID := in.tagToInboundID[baseTag]
	if inbID == "" {
		inbID = baseTag
	}
	mapped, hasAuth := in.authUserMap[au]
	in.mu.RUnlock()

	userID := au
	virtID := ""
	if hasAuth {
		userID = mapped.userID
		virtID = mapped.virtualInboundID
	} else if at := strings.Index(au, "@v"); at > 0 {
		userID = au[:at]
		virtID = au[at+2:]
	} else if at := strings.Index(au, "@"); at > 0 {
		userID = au[:at]
		virtID = au[at+1:]
	}

	return ConnMeta{
		UserID:           userID,
		InboundID:        inbID,
		VirtualInboundID: virtID,
		ClientIP:         strings.TrimSpace(clientIP),
		TargetDomain:     strings.TrimSpace(targetDomain),
	}
}

// RevokeUser immediately denies a user, persists denied.json, and kicks all active connections.
func (in *Interceptor) RevokeUser(userID string) int {
	in.mu.Lock()
	in.denied[userID] = in.nowFn().Unix()
	in.persistDenyListsLocked()
	toClose := in.collectUserConnsLocked(userID)
	in.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
	return len(toClose)
}

// KickUser disconnects all currently active connections for an enabled user WITHOUT
// blacklisting the user in denied.json, allowing immediate clean reconnect.
func (in *Interceptor) KickUser(userID string) int {
	in.mu.Lock()
	toClose := in.collectUserConnsLocked(userID)
	in.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
	return len(toClose)
}

// SyncQuota applies a proxy.user.sync_quota update from Panel and kicks if exhausted or expired.
func (in *Interceptor) SyncQuota(q wsproto.ProxyUserSyncQuotaPayload) int {
	in.mu.Lock()
	p := in.policies[q.UserID]
	if p == nil {
		p = &userPolicy{userID: q.UserID}
		in.policies[q.UserID] = p
	}
	p.quotaBytes = q.QuotaBytes
	p.usedBytes = q.UsedBytes
	p.deviceLimit = q.DeviceLimit
	p.expiresAt = q.ExpiresAt
	if p.rateLimitBPS != q.RateLimitBPS {
		p.rateLimitBPS = q.RateLimitBPS
		p.limiter = newTokenBucket(q.RateLimitBPS)
	}

	now := in.nowFn().Unix()
	shouldKick := false
	if q.Exhausted || (q.QuotaBytes > 0 && q.UsedBytes >= q.QuotaBytes) {
		in.quotaDenied[q.UserID] = now
		shouldKick = true
	} else {
		delete(in.quotaDenied, q.UserID)
	}
	if q.ExpiresAt > 0 && q.ExpiresAt <= now {
		in.expired[q.UserID] = now
		shouldKick = true
	} else {
		delete(in.expired, q.UserID)
	}
	in.persistDenyListsLocked()

	var toClose []activeSession
	if shouldKick {
		toClose = in.collectUserConnsLocked(q.UserID)
	}
	in.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
	return len(toClose)
}

// ClearUserIPs clears tracked online IPs for a user and terminates existing connections.
func (in *Interceptor) ClearUserIPs(userID string) int {
	in.mu.Lock()
	delete(in.userIPSeen, userID)
	delete(in.userIPRefs, userID)
	toClose := in.collectUserConnsLocked(userID)
	in.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
	return len(toClose)
}

// StartExpiryLoop kicks expired users every 1 second (Spec Section 2.7.C).
func (in *Interceptor) StartExpiryLoop(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Second)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				in.KickExpiredNow()
			}
		}
	}()
}

// KickExpiredNow checks all users for expiry, persists expired.json, and closes active connections.
func (in *Interceptor) KickExpiredNow() int {
	now := in.nowFn().Unix()
	var toClose []activeSession

	in.mu.Lock()
	changed := false
	for uid, p := range in.policies {
		if p.expiresAt > 0 && p.expiresAt <= now {
			if _, already := in.expired[uid]; !already {
				in.expired[uid] = now
				changed = true
			}
			toClose = append(toClose, in.collectUserConnsLocked(uid)...)
		}
	}
	if changed {
		in.persistDenyListsLocked()
	}
	in.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
	return len(toClose)
}

// InterceptSession validates access (deny lists, expiry, quota, concurrent public IP device_limit)
// and returns a tracked session for non-net.Conn streams (e.g. Xray transport.Link or UDP/QUIC PacketConn).
func (in *Interceptor) InterceptSession(closer io.Closer, meta ConnMeta) (*InterceptedSession, error) {
	pubIP := filterPublicIP(meta.ClientIP)
	now := in.nowFn().Unix()

	in.mu.Lock()
	limiter, err := in.authorizeLocked(meta.UserID, pubIP, now)
	if err != nil {
		in.mu.Unlock()
		return nil, err
	}

	rootDomain := ""
	if in.statsOn.Load() && meta.TargetDomain != "" {
		rootDomain = NormalizeRootDomain(meta.TargetDomain)
	}

	sess := &InterceptedSession{
		closer:     closer,
		in:         in,
		meta:       meta,
		pubIP:      pubIP,
		rootDomain: rootDomain,
		limiter:    limiter,
	}
	sess.lastFlush.Store(now)
	in.registerSessionLocked(sess, meta.UserID, pubIP, now)
	in.mu.Unlock()
	return sess, nil
}

// InterceptConn validates access (deny lists, expiry, quota, concurrent public IP device_limit)
// and wraps conn with single-layer rate limiting + atomic byte accounting.
func (in *Interceptor) InterceptConn(raw net.Conn, meta ConnMeta) (*InterceptedConn, error) {
	pubIP := filterPublicIP(meta.ClientIP)
	if pubIP == "" && raw != nil && raw.RemoteAddr() != nil {
		host, _, err := net.SplitHostPort(raw.RemoteAddr().String())
		if err == nil {
			pubIP = filterPublicIP(host)
		}
	}

	now := in.nowFn().Unix()
	in.mu.Lock()
	limiter, err := in.authorizeLocked(meta.UserID, pubIP, now)
	if err != nil {
		in.mu.Unlock()
		return nil, err
	}

	rootDomain := ""
	if in.statsOn.Load() && meta.TargetDomain != "" {
		rootDomain = NormalizeRootDomain(meta.TargetDomain)
	}

	ic := &InterceptedConn{
		Conn:       raw,
		in:         in,
		meta:       meta,
		pubIP:      pubIP,
		rootDomain: rootDomain,
		limiter:    limiter,
		lastFlush:  atomic.Int64{},
	}
	ic.lastFlush.Store(now)
	in.registerSessionLocked(ic, meta.UserID, pubIP, now)
	in.mu.Unlock()

	return ic, nil
}

func (in *Interceptor) authorizeLocked(userID, pubIP string, now int64) (*tokenBucket, error) {
	// System-managed internal relay & cross-core bridge credentials are always exempt
	// from user quotas, expiry, rate limits, and concurrent IP device limits.
	if wsproto.IsInternalRelayUser(userID) || wsproto.IsInternalBridgeTag(userID) {
		return nil, nil
	}
	if _, denied := in.denied[userID]; denied {
		return nil, ErrUserDenied
	}
	if _, exp := in.expired[userID]; exp {
		return nil, ErrUserExpired
	}
	if _, qd := in.quotaDenied[userID]; qd {
		return nil, ErrUserQuotaExceeded
	}

	p := in.policies[userID]
	if p == nil {
		return nil, nil
	}
	if p.expiresAt > 0 && p.expiresAt <= now {
		in.expired[userID] = now
		in.persistDenyListsLocked()
		return nil, ErrUserExpired
	}
	if p.quotaBytes > 0 && p.usedBytes >= p.quotaBytes {
		in.quotaDenied[userID] = now
		in.persistDenyListsLocked()
		return nil, ErrUserQuotaExceeded
	}
	if p.deviceLimit > 0 && pubIP != "" {
		refs := in.userIPRefs[userID]
		if refs != nil {
			if _, alreadyActive := refs[pubIP]; !alreadyActive && len(refs) >= p.deviceLimit {
				return nil, ErrDeviceLimitReached
			}
		}
	}
	return p.limiter, nil
}

func (in *Interceptor) registerSessionLocked(sess activeSession, userID, pubIP string, now int64) {
	in.activeConns[sess] = activeConnEntry{sess: sess, userID: userID, ip: pubIP}
	in.lastActivityAt.Store(now)
	if pubIP != "" && userID != "" && !wsproto.IsInternalRelayUser(userID) && !wsproto.IsInternalBridgeTag(userID) {
		if in.userIPRefs[userID] == nil {
			in.userIPRefs[userID] = make(map[string]int)
		}
		in.userIPRefs[userID][pubIP]++
		if in.userIPSeen[userID] == nil {
			in.userIPSeen[userID] = make(map[string]int64)
		}
		in.userIPSeen[userID][pubIP] = now
	}
}

// FlushUsageBatch drains accumulated deltas, computes Top-30 root domains, and returns
// a UsageMetricsPayload with a unique batch_id ready for metrics.usage reporting.
func (in *Interceptor) FlushUsageBatch() wsproto.UsageMetricsPayload {
	// First flush any pending bytes on currently open connections/sessions.
	in.mu.RLock()
	openConns := make([]activeSession, 0, len(in.activeConns))
	for c := range in.activeConns {
		openConns = append(openConns, c)
	}
	in.mu.RUnlock()
	for _, c := range openConns {
		c.Flush()
	}

	now := in.nowFn().Unix()
	in.statsMu.Lock()
	winFrom := in.windowFrom
	in.windowFrom = now
	uDeltas := in.usageDeltas
	dDeltas := in.domainDeltas
	in.usageDeltas = make(map[usageKey]*byteCounter)
	in.domainDeltas = make(map[domainKey]*byteCounter)
	in.statsMu.Unlock()

	records := make([]wsproto.UsageDeltaRecord, 0, len(uDeltas))
	for k, v := range uDeltas {
		if v.up == 0 && v.down == 0 {
			continue
		}
		records = append(records, wsproto.UsageDeltaRecord{
			UserID:           k.userID,
			InboundID:        k.inboundID,
			VirtualInboundID: k.virtualInboundID,
			UploadBytes:      v.up,
			DownloadBytes:    v.down,
		})
	}

	domains := make([]wsproto.DomainUsageEntry, 0, len(dDeltas))
	for k, v := range dDeltas {
		if v.up == 0 && v.down == 0 {
			continue
		}
		domains = append(domains, wsproto.DomainUsageEntry{
			UserID:           k.userID,
			InboundID:        k.inboundID,
			VirtualInboundID: k.virtualInboundID,
			RootDomain:       k.rootDomain,
			UploadBytes:      v.up,
			DownloadBytes:    v.down,
		})
	}
	sort.Slice(domains, func(i, j int) bool {
		ti := domains[i].UploadBytes + domains[i].DownloadBytes
		tj := domains[j].UploadBytes + domains[j].DownloadBytes
		if ti != tj {
			return ti > tj
		}
		return domains[i].RootDomain < domains[j].RootDomain
	})
	if len(domains) > TopDomainsLimit {
		domains = domains[:TopDomainsLimit]
	}

	// Collect active public IPs (refresh timestamps for currently connected IPs).
	in.mu.Lock()
	var onlineIPs []wsproto.UserOnlineIP
	for uid, refs := range in.userIPRefs {
		for ip, count := range refs {
			if count > 0 {
				if in.userIPSeen[uid] == nil {
					in.userIPSeen[uid] = make(map[string]int64)
				}
				in.userIPSeen[uid][ip] = now
			}
		}
	}
	for uid, seenMap := range in.userIPSeen {
		for ip, ts := range seenMap {
			if now-ts > 45 {
				delete(seenMap, ip)
				continue
			}
			onlineIPs = append(onlineIPs, wsproto.UserOnlineIP{
				UserID: uid,
				IP:     ip,
				SeenAt: ts,
			})
		}
		if len(seenMap) == 0 {
			delete(in.userIPSeen, uid)
		}
	}
	in.mu.Unlock()

	return wsproto.UsageMetricsPayload{
		BatchID:    uuid.NewString(),
		WindowFrom: winFrom,
		WindowTo:   now,
		Records:    records,
		TopDomains: domains,
		OnlineIPs:  onlineIPs,
	}
}

// recordFlush adds flushed up/down bytes into the delta ledger and enforces live quota.
func (in *Interceptor) recordFlush(meta ConnMeta, rootDomain string, up, down int64) (quotaExceeded bool) {
	if up <= 0 && down <= 0 {
		return false
	}
	in.lastActivityAt.Store(in.nowFn().Unix())
	// Exempt system-managed internal relay & cross-core bridge traffic from user quota,
	// traffic stats, and domain heatmaps so relayed traffic is accounted once at the entry inbound only.
	if wsproto.IsInternalRelayUser(meta.UserID) || wsproto.IsInternalBridgeTag(meta.InboundID) || wsproto.IsInternalBridgeTag(meta.UserID) {
		return false
	}

	// Always account user quota & usage delta.
	in.statsMu.Lock()
	uk := usageKey{
		userID:           meta.UserID,
		inboundID:        meta.InboundID,
		virtualInboundID: meta.VirtualInboundID,
	}
	uc := in.usageDeltas[uk]
	if uc == nil {
		uc = &byteCounter{}
		in.usageDeltas[uk] = uc
	}
	uc.up += up
	uc.down += down

	if in.statsOn.Load() && rootDomain != "" {
		dk := domainKey{
			userID:           meta.UserID,
			inboundID:        meta.InboundID,
			virtualInboundID: meta.VirtualInboundID,
			rootDomain:       rootDomain,
		}
		if dc, ok := in.domainDeltas[dk]; ok {
			dc.up += up
			dc.down += down
		} else if len(in.domainDeltas) < MaxDomainKeys {
			in.domainDeltas[dk] = &byteCounter{up: up, down: down}
		}
	}
	in.statsMu.Unlock()

	// Update live quota counter and kick if newly exceeded.
	in.mu.Lock()
	p := in.policies[meta.UserID]
	var toClose []activeSession
	if p != nil {
		p.usedBytes += up + down
		if p.quotaBytes > 0 && p.usedBytes >= p.quotaBytes {
			quotaExceeded = true
			if _, already := in.quotaDenied[meta.UserID]; !already {
				in.quotaDenied[meta.UserID] = in.nowFn().Unix()
				in.persistDenyListsLocked()
			}
			toClose = in.collectUserConnsLocked(meta.UserID)
		}
	}
	in.mu.Unlock()

	for _, c := range toClose {
		go func(conn activeSession) { _ = conn.Close() }(c)
	}
	return quotaExceeded
}

func (in *Interceptor) releaseSession(c activeSession) {
	in.mu.Lock()
	entry, ok := in.activeConns[c]
	if ok {
		delete(in.activeConns, c)
		in.lastActivityAt.Store(in.nowFn().Unix())
		if entry.ip != "" {
			if refs := in.userIPRefs[entry.userID]; refs != nil {
				refs[entry.ip]--
				if refs[entry.ip] <= 0 {
					delete(refs, entry.ip)
				}
				if len(refs) == 0 {
					delete(in.userIPRefs, entry.userID)
				}
			}
		}
	}
	in.mu.Unlock()
}

func (in *Interceptor) collectUserConnsLocked(userID string) []activeSession {
	var out []activeSession
	for c, e := range in.activeConns {
		if e.userID == userID {
			out = append(out, c)
		}
	}
	return out
}

func (in *Interceptor) loadDenyLists() {
	if in.layout == nil {
		return
	}
	loadMapFile(in.layout.DeniedPath(), in.denied)
	loadMapFile(in.layout.ExpiredPath(), in.expired)
	loadMapFile(in.layout.QuotaDeniedPath(), in.quotaDenied)
}

func (in *Interceptor) persistDenyListsLocked() {
	if in.layout == nil {
		return
	}
	_ = saveMapFile(in.layout.DeniedPath(), in.denied)
	_ = saveMapFile(in.layout.ExpiredPath(), in.expired)
	_ = saveMapFile(in.layout.QuotaDeniedPath(), in.quotaDenied)
}

func loadMapFile(path string, dst map[string]int64) {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return
	}
	_ = json.Unmarshal(raw, &dst)
}

func saveMapFile(path string, src map[string]int64) error {
	data, err := json.MarshalIndent(src, "", "  ")
	if err != nil {
		return err
	}
	return agentrt.AtomicWriteFile(path, data, 0o600)
}

// filterPublicIP returns the canonical IP string if ip is a non-loopback, non-unspecified,
// non-link-local, non-multicast address; otherwise returns "".
func filterPublicIP(raw string) string {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return ""
	}
	return addr.String()
}

// InterceptedConn wraps a net.Conn with single-layer token-bucket rate limiting
// and atomic byte accounting flushed every 64 KiB, every 2 seconds, or on Close().
type InterceptedConn struct {
	net.Conn
	in         *Interceptor
	meta       ConnMeta
	pubIP      string
	rootDomain string
	limiter    *tokenBucket

	upPending   atomic.Int64
	downPending atomic.Int64
	lastFlush   atomic.Int64
	closed      atomic.Bool
}

func (c *InterceptedConn) Read(p []byte) (int, error) {
	if c.Conn == nil {
		return 0, fmt.Errorf("nil underlying conn")
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		if c.limiter != nil {
			_ = c.limiter.Wait(context.Background(), n)
		}
		c.upPending.Add(int64(n))
		c.maybeFlush()
	}
	return n, err
}

func (c *InterceptedConn) Write(p []byte) (int, error) {
	if c.Conn == nil {
		return 0, fmt.Errorf("nil underlying conn")
	}
	if c.limiter != nil && len(p) > 0 {
		if err := c.limiter.Wait(context.Background(), len(p)); err != nil {
			return 0, err
		}
	}
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.downPending.Add(int64(n))
		c.maybeFlush()
	}
	return n, err
}

// Flush atomically transfers pending upload/download counters into the Interceptor ledger.
func (c *InterceptedConn) Flush() {
	up := c.upPending.Swap(0)
	down := c.downPending.Swap(0)
	c.lastFlush.Store(c.in.nowFn().Unix())
	if up > 0 || down > 0 {
		c.in.recordFlush(c.meta, c.rootDomain, up, down)
	}
}

func (c *InterceptedConn) maybeFlush() {
	total := c.upPending.Load() + c.downPending.Load()
	now := c.in.nowFn().Unix()
	last := c.lastFlush.Load()
	if total >= FlushByteThreshold || (now-last) >= int64(FlushInterval.Seconds()) {
		c.Flush()
	}
}

func (c *InterceptedConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.Flush()
		c.in.releaseSession(c)
		if c.Conn != nil {
			return c.Conn.Close()
		}
	}
	return nil
}

// InterceptedSession provides single-layer rate limiting, atomic 64 KiB/2s/close
// byte accounting, and instant kick support for non-net.Conn streams (Xray links & UDP/QUIC packets).
type InterceptedSession struct {
	closer     io.Closer
	in         *Interceptor
	meta       ConnMeta
	pubIP      string
	rootDomain string
	limiter    *tokenBucket

	upPending   atomic.Int64
	downPending atomic.Int64
	lastFlush   atomic.Int64
	closed      atomic.Bool
}

// WaitRateLimit blocks until the user's token bucket permits n bytes (no-op if unlimited).
func (s *InterceptedSession) WaitRateLimit(ctx context.Context, n int) error {
	if s == nil || s.limiter == nil || n <= 0 {
		return nil
	}
	return s.limiter.Wait(ctx, n)
}

// AddUpload records n uploaded bytes (client -> target).
func (s *InterceptedSession) AddUpload(n int64) {
	if s == nil || n <= 0 {
		return
	}
	s.upPending.Add(n)
	s.maybeFlush()
}

// AddDownload records n downloaded bytes (target -> client).
func (s *InterceptedSession) AddDownload(n int64) {
	if s == nil || n <= 0 {
		return
	}
	s.downPending.Add(n)
	s.maybeFlush()
}

// Flush atomically transfers pending upload/download counters into the Interceptor ledger.
func (s *InterceptedSession) Flush() {
	if s == nil {
		return
	}
	up := s.upPending.Swap(0)
	down := s.downPending.Swap(0)
	s.lastFlush.Store(s.in.nowFn().Unix())
	if up > 0 || down > 0 {
		s.in.recordFlush(s.meta, s.rootDomain, up, down)
	}
}

func (s *InterceptedSession) maybeFlush() {
	total := s.upPending.Load() + s.downPending.Load()
	now := s.in.nowFn().Unix()
	last := s.lastFlush.Load()
	if total >= FlushByteThreshold || (now-last) >= int64(FlushInterval.Seconds()) {
		s.Flush()
	}
}

// Close flushes remaining counters, releases the user's active IP ref, and closes the underlying stream.
func (s *InterceptedSession) Close() error {
	if s == nil {
		return nil
	}
	if s.closed.CompareAndSwap(false, true) {
		s.Flush()
		s.in.releaseSession(s)
		if s.closer != nil {
			return s.closer.Close()
		}
	}
	return nil
}
