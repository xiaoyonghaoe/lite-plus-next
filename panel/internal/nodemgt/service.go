package nodemgt

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/cf"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/georule"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// HubClient abstracts ws.Hub so nodemgt can be wired cleanly with *ws.Hub in production
// and mocked deterministically in unit tests.
type HubClient interface {
	SendFrame(nodeUUID string, frame wsproto.Frame) error
	CallRPC(ctx context.Context, nodeUUID, frameType string, payload any) (wsproto.Frame, error)
	OnlineNodes() []string
	RegisterHandler(frameType string, handler ws.FrameHandler)
	OnNodeState(fn ws.NodeStateHook)
}

// ACMEIssueResult contains the signed certificate chain and metadata returned by an ACME issuer.
type ACMEIssueResult struct {
	CertPEM           string
	Issuer            string
	FingerprintSHA256 string
	ExpiresAt         time.Time
}

// ACMEIssuer abstracts Let's Encrypt ACME DNS-01 certificate issuance for offline testability.
type ACMEIssuer interface {
	IssueDNS01(ctx context.Context, domains []string, csrDER []byte, present func(ctx context.Context, domain, txtValue string) (cleanup func(context.Context) error, err error)) (ACMEIssueResult, error)
}

// DryRunResult is the standardized AI-friendly preview envelope returned when dry_run=true.
type DryRunResult struct {
	DryRun        bool           `json:"dry_run"`
	Action        string         `json:"action"`
	Summary       string         `json:"summary"`
	AffectedNodes []string       `json:"affected_nodes,omitempty"`
	AffectedUsers int            `json:"affected_users,omitempty"`
	Changes       map[string]any `json:"changes,omitempty"`
	Warnings      []string       `json:"warnings,omitempty"`
}

// Service implements Milestone 3.2-3.4 Proxy NodeMgt orchestration.
type Service struct {
	db         *sql.DB
	keys       *crypto.KeyRing
	hub        HubClient
	cfSvc      *cf.Service
	acmeIssuer ACMEIssuer
	httpClient *http.Client
	dataDir    string
	now        func() time.Time

	srsCacheMu sync.RWMutex
	srsCache   map[string]*cachedSRS

	geoIPMu    sync.RWMutex
	mmdbCache  *georule.CountryMMDB
	geoIPCache map[string]string

	syncMu         sync.RWMutex
	nodeSyncStates map[string]NodeSyncState

	certRenewMu sync.Mutex

	panelAccessMu    sync.RWMutex
	panelListenPort  int
	panelTLSDomain   string
	panelTLSPublicIP string
	panelAccessCache *panelAccessCacheEntry

	// Optional hooks registered by sub.Service for debounced CF KV subscription sync.
	OnSubscriptionDirty   func(ctx context.Context, userIDs []string, usageOnly bool)
	OnSubscriptionDeleted func(ctx context.Context, rawToken string)
}

// NewService creates a nodemgt.Service.
func NewService(sqlDB *sql.DB, keys *crypto.KeyRing, hub HubClient, cfSvc *cf.Service) *Service {
	s := &Service{
		db:             sqlDB,
		keys:           keys,
		hub:            hub,
		cfSvc:          cfSvc,
		httpClient:     &http.Client{Timeout: 15 * time.Second},
		now:            db.NowUTC,
		srsCache:       make(map[string]*cachedSRS),
		geoIPCache:     make(map[string]string),
		nodeSyncStates: make(map[string]NodeSyncState),
	}
	s.loadNodeSyncStates(context.Background())
	s.acmeIssuer = NewACMEv2Issuer(sqlDB, keys, "")
	return s
}

// SetDataDir sets the writable data directory used for caching synced GeoData assets (e.g. Country.mmdb).
func (s *Service) SetDataDir(dir string) {
	s.geoIPMu.Lock()
	s.dataDir = strings.TrimSpace(dir)
	s.geoIPMu.Unlock()
}

// SetACMEIssuer overrides the ACME DNS-01 issuer (e.g. for tests or custom ACME directory).
func (s *Service) SetACMEIssuer(issuer ACMEIssuer) {
	if issuer != nil {
		s.acmeIssuer = issuer
	}
}

// SetHTTPClient overrides the outbound HTTP client used for geo-rules manifest / .srs fetches.
func (s *Service) SetHTTPClient(client *http.Client) {
	if client != nil {
		s.httpClient = client
	}
}

// SetClock overrides the clock (useful for deterministic monthly reset & renewal tests).
func (s *Service) SetClock(fn func() time.Time) {
	if fn != nil {
		s.now = fn
	}
}

// RegisterWSSHandlers binds metrics.usage, event.notify, and node reconnect hooks to the WSS hub.
func (s *Service) RegisterWSSHandlers(hub HubClient) {
	if hub == nil {
		return
	}
	s.hub = hub
	hub.RegisterHandler(wsproto.TypeMetricsUsage, s.HandleMetricsUsage)
	hub.RegisterHandler(wsproto.TypeEventNotify, s.HandleEventNotify)
	hub.OnNodeState(func(ctx context.Context, nodeUUID string, online bool) {
		if online {
			_ = s.PushNodeCerts(ctx, nodeUUID)
			_ = s.PushNodeSnapshot(ctx, nodeUUID)
		}
	})
}

// HandleEventNotify processes immediate agent notifications such as public_ip_changed.
func (s *Service) HandleEventNotify(ctx context.Context, nodeUUID string, frame wsproto.Frame) (*wsproto.Frame, error) {
	var payload wsproto.EventNotifyPayload
	if err := frame.DecodePayload(&payload); err != nil {
		return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid event.notify payload")
	}
	switch payload.Kind {
	case wsproto.EventPublicIPChanged:
		nowStr := db.FormatUTC(s.now())
		if payload.PublicIP4 != "" || payload.PublicIP6 != "" {
			_, _ = s.db.ExecContext(ctx, `
				UPDATE servers
				SET ipv4 = CASE WHEN ? != '' THEN ? ELSE ipv4 END,
				    ipv6 = CASE WHEN ? != '' THEN ? ELSE ipv6 END,
				    updated_at = ?
				WHERE uuid = ?
			`, payload.PublicIP4, payload.PublicIP4, payload.PublicIP6, payload.PublicIP6, nowStr, nodeUUID)
		}
		_ = s.OnServerIPChanged(ctx, nodeUUID)
	case wsproto.EventCertReloaded:
		if certID, ok := payload.Meta["cert_id"].(string); ok && certID != "" {
			fp, _ := payload.Meta["fingerprint_sha256"].(string)
			if fp == "" {
				// Legacy Agent fallback key
				fp, _ = payload.Meta["sha256"].(string)
			}
			issuer, _ := payload.Meta["issuer"].(string)
			expStr := parseEventExpiresAt(payload.Meta["expires_at"])
			_, _ = s.db.ExecContext(ctx, `
				UPDATE certs
				SET fingerprint_sha256 = CASE WHEN ? != '' THEN ? ELSE fingerprint_sha256 END,
				    issuer = CASE WHEN ? != '' THEN ? ELSE issuer END,
				    expires_at = CASE WHEN ? != '' THEN ? ELSE expires_at END,
				    status = 'issued',
				    updated_at = ?
				WHERE id = ?
			`, fp, fp, issuer, issuer, expStr, expStr, db.FormatUTC(s.now()), certID)
		}
	}
	return nil, nil
}

func parseEventExpiresAt(raw any) string {
	switch v := raw.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return ""
		}
		if t, err := db.ParseUTC(trimmed); err == nil {
			return db.FormatUTC(t)
		}
		return trimmed
	case float64:
		if v > 0 {
			return db.FormatUTC(time.Unix(int64(v), 0).UTC())
		}
	case int64:
		if v > 0 {
			return db.FormatUTC(time.Unix(v, 0).UTC())
		}
	case int:
		if v > 0 {
			return db.FormatUTC(time.Unix(int64(v), 0).UTC())
		}
	case json.Number:
		if n, err := v.Int64(); err == nil && n > 0 {
			return db.FormatUTC(time.Unix(n, 0).UTC())
		}
	}
	return ""
}

func (s *Service) isNodeOnline(nodeUUID string) bool {
	if s.hub == nil {
		return false
	}
	for _, id := range s.hub.OnlineNodes() {
		if id == nodeUUID {
			return true
		}
	}
	return false
}

func (s *Service) notifySubDirty(ctx context.Context, userIDs []string, usageOnly bool) {
	if s.OnSubscriptionDirty == nil || len(userIDs) == 0 {
		return
	}
	s.OnSubscriptionDirty(ctx, userIDs, usageOnly)
}

func (s *Service) notifySubDeleted(ctx context.Context, rawToken string) {
	if s.OnSubscriptionDeleted == nil || rawToken == "" {
		return
	}
	s.OnSubscriptionDeleted(ctx, rawToken)
}

// serverRecord is an internal projection of the servers table needed by nodemgt.
type serverRecord struct {
	UUID             string
	Name             string
	IPv4             string
	IPv6             string
	DialStack        string
	SSHPort          int
	SSHWhitelist     bool
	Online           bool
	CapabilitiesJSON string
}

func (s *Service) loadServer(ctx context.Context, nodeUUID string) (*serverRecord, error) {
	var srv serverRecord
	var sshWL, online int
	err := s.db.QueryRowContext(ctx, `
		SELECT uuid, name, ipv4, ipv6, dial_stack, ssh_port, ssh_whitelist_enabled, online, capabilities_json
		FROM servers WHERE uuid = ?
	`, nodeUUID).Scan(&srv.UUID, &srv.Name, &srv.IPv4, &srv.IPv6, &srv.DialStack,
		&srv.SSHPort, &sshWL, &online, &srv.CapabilitiesJSON)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, apierr.NotFound(apierr.CodeNotFound, fmt.Sprintf("server %q not found", nodeUUID)).
				WithField("node_uuid")
		}
		return nil, fmt.Errorf("load server %s: %w", nodeUUID, err)
	}
	srv.SSHWhitelist = sshWL == 1
	srv.Online = online == 1 || s.isNodeOnline(nodeUUID)
	return &srv, nil
}

// Idempotency helper using the locked idempotency_keys table.
func (s *Service) handleIdempotency(ctx context.Context, scope, key string, rawBody []byte) (status int, cachedBody []byte, hit bool, err error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return 0, nil, false, nil
	}
	sum := sha256.Sum256(rawBody)
	reqHash := hex.EncodeToString(sum[:])

	var storedScope, storedHash, storedBody, expiresAt string
	var storedStatus int
	err = s.db.QueryRowContext(ctx, `
		SELECT scope, request_hash, response_status, response_body, expires_at
		FROM idempotency_keys WHERE key = ?
	`, key).Scan(&storedScope, &storedHash, &storedStatus, &storedBody, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, false, nil
	}
	if err != nil {
		return 0, nil, false, err
	}
	if expT, perr := db.ParseUTC(expiresAt); perr == nil && !expT.After(s.now()) {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM idempotency_keys WHERE key = ?`, key)
		return 0, nil, false, nil
	}
	if storedScope != scope || storedHash != reqHash {
		return 0, nil, false, apierr.Conflict(apierr.CodeIdempotencyConflict,
			"Idempotency-Key was already used with a different request payload").
			WithSuggestion("use a fresh Idempotency-Key for a different request")
	}
	return storedStatus, []byte(storedBody), true, nil
}

func (s *Service) saveIdempotency(ctx context.Context, scope, key string, rawBody []byte, status int, respPayload any) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	sum := sha256.Sum256(rawBody)
	reqHash := hex.EncodeToString(sum[:])
	bodyBytes, err := json.Marshal(respPayload)
	if err != nil {
		return
	}
	bodyBytes = append(bodyBytes, '\n')
	now := s.now()
	_, _ = s.db.ExecContext(ctx, `
		INSERT OR REPLACE INTO idempotency_keys(key, scope, request_hash, response_status, response_body, expires_at, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)
	`, key, scope, reqHash, status, string(bodyBytes), db.FormatUTC(now.Add(24*time.Hour)), db.FormatUTC(now))
}

func recordAudit(r *http.Request, auditSvc *audit.Service, action, resType, resID string, detail map[string]any) {
	if auditSvc == nil {
		return
	}
	e := audit.Entry{
		ActorType:    audit.ActorSystem,
		Action:       action,
		ResourceType: resType,
		ResourceID:   resID,
		IP:           auth.ClientIP(r),
		Status:       audit.StatusOK,
	}
	if p, ok := auth.PrincipalFromContext(r.Context()); ok {
		e.ActorType = p.ActorType
		e.ActorID = p.AdminID
		e.TokenID = p.TokenID
		e.ClientName = p.ClientName
	}
	_ = auditSvc.RecordMap(r.Context(), e, detail)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func dedupStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		v := strings.TrimSpace(s)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}
