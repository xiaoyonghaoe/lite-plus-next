package ops

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/billing"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/notify"
	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/georule"
	"github.com/lite-plus/lite-plus-next/shared/netguard"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// BeijingTZ is UTC+8 fixed timezone for Beijing calendar boundaries.
var BeijingTZ = time.FixedZone("CST", 8*3600)

// Service orchestrates Milestone 5 operations: servers, traffic ledgers, telemetry,
// network monitoring & alerts, firewall/SSH/dynamic protection, and CF probe / SSH 2FA sync.
type Service struct {
	db       *sql.DB
	keys     *crypto.KeyRing
	hub      *ws.Hub
	auth     *auth.Service
	audit    *audit.Service
	notifier notify.Notifier
	billing  *billing.Service
	kv            KVClient
	onIPChanged        func(ctx context.Context, nodeUUID string)
	onServersChanged   func(ctx context.Context)
	onPanelPublicToggle func(ctx context.Context, open bool) error
	extraFirewallRules func(ctx context.Context, nodeUUID string) []wsproto.FirewallRuleSpec
	extraPortRedirects func(ctx context.Context, nodeUUID string) []wsproto.FirewallPortRedirectSpec
	geoIPLookup             func(ctx context.Context, ip string) string
	panelHostOverrideLookup func(ctx context.Context) string
	panelURL                string
	panelURLExplicit        bool
	dbPath                  string
	dataDir       string
	staticWebDir  string
	now           func() time.Time

	// In-memory telemetry, traffic glitch tracker, alert machines, deleted-node guard, and CF sync state.
	mu                 sync.RWMutex
	deletedNodes       map[string]struct{}
	telemetry          map[string]*nodeTelemetry
	trafficTrack       map[string]*trafficSampleState
	offlineAlerts      map[string]*offlineNodeState
	loadAlerts         map[string]*loadAlertState
	trafficAlerts      map[string]*steppedTrafficState
	pingLossAlerts     map[string]*pingLossState
	ewmaMachines          map[string]*EWMAStateMachine
	returnRouteClassifier *ReturnRouteClassifier
	probeResolver         netguard.Resolver
	asnMMDBMu             sync.RWMutex
	asnMMDB               *georule.ASNMMDB
	reachability          map[string]*reachabilityGroupState
	lastProbeAt        map[string]time.Time
	lastPruneAt        map[string]time.Time
	sshDedup           map[string]time.Time
	sshPollDay         string
	sshPollCount       int
	sshPollLastAt      time.Time
	pendingGroupLeaves map[string]map[string]int64
	activity           *ActivityTracker
	connJobs           *connectivityJobManager
	lastProbeLive      time.Time
	lastProbeHist      time.Time
	lastProbeMetaH     string
	panelShutdown      bool

	// Panel-driven non-root Agent auto-upgrade state & release proxy cache
	panelVersionFn       func() string
	upgradeHTTPClient    *http.Client
	upgradeCustomClient  bool
	upgradeReleaseRepo   string
	upgradeMu            sync.Mutex
	releaseChecksums     map[string]cachedChecksums
	assetDownloadLocks   map[string]*refMutex
	serverUpgradeLocks   map[string]*sync.Mutex
	upgradeNotifyDedup   map[string]time.Time
	upgradeRetryBackoff  map[string]upgradeBackoffEntry
}

// Option customizes ops.Service.
type Option func(*Service)

// WithClock overrides the clock used by ops.Service (for deterministic testing).
func WithClock(now func() time.Time) Option {
	return func(s *Service) {
		if now != nil {
			s.now = now
		}
	}
}

// WithKVClient injects a custom Cloudflare KV client (for tests or custom transport).
func WithKVClient(kv KVClient) Option {
	return func(s *Service) {
		if kv != nil {
			s.kv = kv
		}
	}
}

// WithPanelVersion overrides the target panel version used for agent auto-upgrade comparisons.
func WithPanelVersion(v string) Option {
	return func(s *Service) {
		if strings.TrimSpace(v) != "" {
			ver := strings.TrimSpace(v)
			s.panelVersionFn = func() string { return ver }
		}
	}
}

// WithUpgradeHTTPClient overrides the HTTP client used to fetch GitHub Releases checksums & agent binaries.
func WithUpgradeHTTPClient(c *http.Client) Option {
	return func(s *Service) {
		if c != nil {
			s.upgradeHTTPClient = c
			s.upgradeCustomClient = true
		}
	}
}

// WithPanelURL sets the explicit public panel URL embedded into 4-platform agent install commands.
func WithPanelURL(u string) Option {
	return func(s *Service) {
		s.panelURL = strings.TrimRight(strings.TrimSpace(u), "/")
		s.panelURLExplicit = s.panelURL != ""
	}
}

// WithDetectedPanelURL sets an auto-detected fallback panel URL (e.g. from TLS IP:port)
// that may be overridden by panel_host_override or incoming trusted reverse-proxy Host headers.
func WithDetectedPanelURL(u string) Option {
	return func(s *Service) {
		s.panelURL = strings.TrimRight(strings.TrimSpace(u), "/")
		s.panelURLExplicit = false
	}
}

// WithDBPath sets the SQLite database file path used to compute DB size in Dashboard KPIs.
func WithDBPath(p string) Option {
	return func(s *Service) {
		s.dbPath = p
	}
}

// WithDataDir sets the writable data directory used to store installed CFSM probe themes.
func WithDataDir(dir string) Option {
	return func(s *Service) {
		s.dataDir = strings.TrimSpace(dir)
	}
}

// WithStaticWebDir sets the panel's own static SPA directory so probe theme asset fallback never shadows panel bundles.
func WithStaticWebDir(dir string) Option {
	return func(s *Service) {
		s.staticWebDir = strings.TrimSpace(dir)
	}
}

// WithOnPublicIPChanged registers a callback invoked whenever a server's public IPv4/IPv6 changes.
func WithOnPublicIPChanged(fn func(ctx context.Context, nodeUUID string)) Option {
	return func(s *Service) {
		s.onIPChanged = fn
	}
}

// SetOnPublicIPChanged registers or replaces the callback invoked on server public IP changes.
func (s *Service) SetOnPublicIPChanged(fn func(ctx context.Context, nodeUUID string)) {
	s.mu.Lock()
	s.onIPChanged = fn
	s.mu.Unlock()
}

// SetOnServersChanged registers a callback invoked when servers are created or deleted
// (used to keep panel host nftables whitelist synchronized with managed servers).
func (s *Service) SetOnServersChanged(fn func(ctx context.Context)) {
	s.mu.Lock()
	s.onServersChanged = fn
	s.mu.Unlock()
}

// SetPanelPublicToggleHandler registers a callback invoked when the CF Worker 2FA queue
// requests opening or closing panel public access (`panel_open` / `panel_close`).
func (s *Service) SetPanelPublicToggleHandler(fn func(ctx context.Context, open bool) error) {
	s.mu.Lock()
	s.onPanelPublicToggle = fn
	s.mu.Unlock()
}

// SetExtraFirewallRulesProvider registers an optional provider of system-injected firewall rules
// (e.g., kernel nftables DROP rules for panel public lockdown on the panel host node).
func (s *Service) SetExtraFirewallRulesProvider(fn func(ctx context.Context, nodeUUID string) []wsproto.FirewallRuleSpec) {
	s.mu.Lock()
	s.extraFirewallRules = fn
	s.mu.Unlock()
}

// SetExtraPortRedirectsProvider registers an optional provider of NAT PREROUTING
// UDP port redirect rules (e.g., Hysteria2 port hopping derived from managed inbounds).
func (s *Service) SetExtraPortRedirectsProvider(fn func(ctx context.Context, nodeUUID string) []wsproto.FirewallPortRedirectSpec) {
	s.mu.Lock()
	s.extraPortRedirects = fn
	s.mu.Unlock()
}

// SetPanelHostOverrideLookup registers a callback returning the global panel_host_override setting.
func (s *Service) SetPanelHostOverrideLookup(fn func(ctx context.Context) string) {
	s.mu.Lock()
	s.panelHostOverrideLookup = fn
	s.mu.Unlock()
}

// SetGeoIPLookup registers an IP -> ISO country code lookup function (backed by GeoData Country.mmdb + fallback).
func (s *Service) SetGeoIPLookup(fn func(ctx context.Context, ip string) string) {
	s.mu.Lock()
	s.geoIPLookup = fn
	s.mu.Unlock()
}

// NewService creates a new ops.Service.
func NewService(
	sqlDB *sql.DB,
	keys *crypto.KeyRing,
	hub *ws.Hub,
	auditSvc *audit.Service,
	notifier notify.Notifier,
	billingSvc *billing.Service,
	opts ...Option,
) *Service {
	s := &Service{
		db:             sqlDB,
		keys:           keys,
		hub:            hub,
		audit:          auditSvc,
		notifier:       notifier,
		billing:        billingSvc,
		kv:             NewCloudflareKVClient(nil),
		panelURL:       "https://panel.example.com",
		now:            db.NowUTC,
		deletedNodes:   make(map[string]struct{}),
		telemetry:      make(map[string]*nodeTelemetry),
		trafficTrack:   make(map[string]*trafficSampleState),
		offlineAlerts:  make(map[string]*offlineNodeState),
		loadAlerts:     make(map[string]*loadAlertState),
		trafficAlerts:  make(map[string]*steppedTrafficState),
		pingLossAlerts: make(map[string]*pingLossState),
		ewmaMachines:          make(map[string]*EWMAStateMachine),
		returnRouteClassifier: DefaultReturnRouteClassifier(),
		reachability:          make(map[string]*reachabilityGroupState),
		lastProbeAt:        make(map[string]time.Time),
		lastPruneAt:        make(map[string]time.Time),
		sshDedup:           make(map[string]time.Time),
		pendingGroupLeaves:  make(map[string]map[string]int64),
		activity:            NewActivityTracker(hub, defaultAdminActiveWindow),
		panelVersionFn:      api.EffectiveVersion,
		upgradeHTTPClient:   netguard.NewSafeHTTPSClient(120*time.Second, nil),
		upgradeReleaseRepo:  defaultAgentReleaseRepo,
		releaseChecksums:    make(map[string]cachedChecksums),
		assetDownloadLocks:  make(map[string]*refMutex),
		serverUpgradeLocks:  make(map[string]*sync.Mutex),
		upgradeNotifyDedup:  make(map[string]time.Time),
		upgradeRetryBackoff: make(map[string]upgradeBackoffEntry),
	}
	for _, opt := range opts {
		opt(s)
	}
	s.connJobs = newConnectivityJobManager(s.now)
	return s
}

// SetReturnRouteClassifier overrides the 3-tier return-route ASN classifier (useful for tests or custom BGP tables).
func (s *Service) SetReturnRouteClassifier(c *ReturnRouteClassifier) {
	s.mu.Lock()
	s.returnRouteClassifier = c
	s.mu.Unlock()
}

// SetASNMMDB attaches or clears an optional offline ASN MMDB reader.
func (s *Service) SetASNMMDB(db *georule.ASNMMDB) {
	s.asnMMDBMu.Lock()
	s.asnMMDB = db
	s.asnMMDBMu.Unlock()
}

// HasASNMMDB reports whether an optional offline ASN MMDB reader is loaded.
func (s *Service) HasASNMMDB() bool {
	s.asnMMDBMu.RLock()
	has := s.asnMMDB != nil
	s.asnMMDBMu.RUnlock()
	return has
}

func (s *Service) lookupASNMMDB(ip string) (georule.ASNRecord, bool) {
	s.asnMMDBMu.RLock()
	db := s.asnMMDB
	s.asnMMDBMu.RUnlock()
	if db == nil {
		return georule.ASNRecord{}, false
	}
	return db.LookupASN(ip)
}

func (s *Service) getReturnRouteClassifier() *ReturnRouteClassifier {
	s.mu.RLock()
	c := s.returnRouteClassifier
	s.mu.RUnlock()
	if !s.HasASNMMDB() {
		return c
	}
	if c == nil {
		return &ReturnRouteClassifier{ASNMMDBLookup: s.lookupASNMMDB}
	}
	if c.ASNMMDBLookup != nil {
		return c
	}
	cloned := *c
	cloned.ASNMMDBLookup = s.lookupASNMMDB
	return &cloned
}

// SetPanelShuttingDown suppresses offline alerts during graceful panel shutdown.
func (s *Service) SetPanelShuttingDown(v bool) {
	s.mu.Lock()
	s.panelShutdown = v
	s.mu.Unlock()
	if v && s.activity != nil {
		s.activity.Stop()
	}
}

// RegisterWSHandlers attaches ops WSS frame handlers and online/offline hooks onto hub.
func (s *Service) RegisterWSHandlers(hub *ws.Hub) {
	if hub == nil {
		return
	}
	s.hub = hub
	if s.activity != nil {
		s.activity.SetHub(hub)
	}
	hub.RegisterHandler(wsproto.TypeMetricsSystem, s.HandleMetricsSystem)
	hub.RegisterHandler(wsproto.TypeEventNotify, s.HandleEventNotify)
	hub.OnNodeState(s.HandleNodeStateChange)
}

// RegisterRoutes mounts all Milestone 5 ops REST endpoints and attaches WSS handlers (matching api.ModuleRegistrar).
func (s *Service) RegisterRoutes(mux *http.ServeMux, deps api.RouteDeps) {
	if deps.Auth != nil && s.auth == nil {
		s.auth = deps.Auth
	}
	if deps.Audit != nil && s.audit == nil {
		s.audit = deps.Audit
	}
	if deps.Hub != nil {
		s.RegisterWSHandlers(deps.Hub)
	}

	readScoped := func(h http.HandlerFunc) http.Handler {
		return deps.Auth.Authenticate(deps.Auth.RequireScope(auth.ScopeAIRead, deps.Audit)(h))
	}
	operateScoped := func(h http.HandlerFunc) http.Handler {
		return deps.Auth.Authenticate(deps.Auth.RequireScope(auth.ScopeAIOperate, deps.Audit)(h))
	}
	sessionOnly := func(h http.HandlerFunc) http.Handler {
		return deps.Auth.Authenticate(deps.Auth.RequireSessionOnly(deps.Audit)(h))
	}

	// Public non-root agent install scripts (Linux systemd, macOS launchd, Windows PowerShell)
	mux.HandleFunc("GET /install-agent.sh", s.handleInstallAgentLinuxScript)
	mux.HandleFunc("GET /install-agent-macos.sh", s.handleInstallAgentMacOSScript)
	mux.HandleFunc("GET /install-agent.ps1", s.handleInstallAgentWindowsScript)
	// Agent-authenticated release binary proxy cache (allows firewalled VPS nodes to download via Panel)
	mux.HandleFunc("GET /api/agent/releases/{version}/{asset}", s.handleAgentReleaseProxyDownload)

	// Dashboard summary
	mux.Handle("GET /api/v1/dashboard/summary", readScoped(s.handleDashboardSummary))

	// Servers management (NO server groups anywhere)
	mux.Handle("GET /api/v1/servers", readScoped(s.handleListServers))
	mux.Handle("POST /api/v1/servers", sessionOnly(s.handleCreateServer))
	mux.Handle("POST /api/v1/servers/reorder", operateScoped(s.handleReorderServers))
	mux.Handle("POST /api/v1/servers/detect-regions", operateScoped(s.handleDetectServerRegions))
	mux.Handle("GET /api/v1/servers/{uuid}", readScoped(s.handleGetServer))
	mux.Handle("PUT /api/v1/servers/{uuid}", operateScoped(s.handleUpdateServer))
	mux.Handle("DELETE /api/v1/servers/{uuid}", sessionOnly(s.handleDeleteServer))
	mux.Handle("POST /api/v1/servers/{uuid}/rotate-token", sessionOnly(s.handleRotateServerToken))
	mux.Handle("POST /api/v1/servers/{uuid}/upgrade", sessionOnly(s.handleTriggerServerUpgrade))
	mux.Handle("GET /api/v1/servers/{uuid}/upgrade-history", readScoped(s.handleListServerUpgradeHistory))
	mux.Handle("POST /api/v1/servers/upgrade-batch", sessionOnly(s.handleBatchUpgradeServers))
	mux.Handle("POST /api/v1/servers/upgrade-cache/clear", sessionOnly(s.handleClearUpgradeCache))

	// Deployment profile & 4-platform install commands
	mux.Handle("GET /api/v1/servers/{uuid}/deployment", readScoped(s.handleGetDeployment))
	mux.Handle("PUT /api/v1/servers/{uuid}/deployment", sessionOnly(s.handlePutDeployment))
	mux.Handle("POST /api/v1/servers/{uuid}/deployment/apply", sessionOnly(s.handleApplyDeployment))
	mux.Handle("GET /api/v1/servers/{uuid}/install-commands", readScoped(s.handleGetInstallCommands))

	// Server telemetry & traffic ledgers / non-destructive calibration
	mux.Handle("GET /api/v1/servers/{uuid}/metrics", readScoped(s.handleGetServerMetrics))
	mux.Handle("GET /api/v1/servers/{uuid}/traffic", readScoped(s.handleGetServerTraffic))
	mux.Handle("POST /api/v1/servers/{uuid}/traffic/calibrate", operateScoped(s.handleCalibrateTraffic))
	mux.Handle("DELETE /api/v1/servers/{uuid}/traffic/calibrate", operateScoped(s.handleResetTrafficCalibration))

	// Network monitoring, zstaticcdn catalog, dual-view bindings & alerts
	mux.Handle("GET /api/v1/monitor/zstaticcdn", readScoped(s.handleSearchZStaticCDN))
	mux.Handle("GET /api/v1/monitor/targets", readScoped(s.handleListMonitorTargets))
	mux.Handle("POST /api/v1/monitor/targets", operateScoped(s.handleCreateMonitorTarget))
	mux.Handle("PUT /api/v1/monitor/targets/{id}", operateScoped(s.handleUpdateMonitorTarget))
	mux.Handle("DELETE /api/v1/monitor/targets/{id}", operateScoped(s.handleDeleteMonitorTarget))
	mux.Handle("GET /api/v1/monitor/bindings/by-server", readScoped(s.handleGetBindingsByServer))
	mux.Handle("PUT /api/v1/monitor/bindings/by-server/{uuid}", operateScoped(s.handleSetBindingsByServer))
	mux.Handle("GET /api/v1/monitor/bindings/by-target", readScoped(s.handleGetBindingsByTarget))
	mux.Handle("PUT /api/v1/monitor/bindings/by-target/{id}", operateScoped(s.handleSetBindingsByTarget))
	mux.Handle("POST /api/v1/monitor/ping", operateScoped(s.handleRunPingRPC))
	mux.Handle("POST /api/v1/monitor/traceroute", operateScoped(s.handleRunTracerouteRPC))
	mux.Handle("POST /api/v1/topology/inbound-port-check", operateScoped(s.handleTopologyInboundPortCheck))
	mux.Handle("GET /api/v1/monitor/connectivity/capabilities", readScoped(s.handleGetConnectivityCapabilities))
	mux.Handle("POST /api/v1/monitor/connectivity/server-probe", operateScoped(s.handleCreateServerConnectivityJob))
	mux.Handle("POST /api/v1/monitor/connectivity/external-probe", operateScoped(s.handleCreateExternalConnectivityJob))
	mux.Handle("GET /api/v1/monitor/connectivity/jobs/{job_id}", operateScoped(s.handleGetConnectivityJob))
	mux.Handle("DELETE /api/v1/monitor/connectivity/jobs/{job_id}", operateScoped(s.handleCancelConnectivityJob))
	mux.Handle("GET /api/v1/monitor/return-routes", readScoped(s.handleListReturnRouteStates))

	mux.Handle("GET /api/v1/monitor/alerts/rules", readScoped(s.handleListAlertRules))
	mux.Handle("POST /api/v1/monitor/alerts/rules", operateScoped(s.handleCreateAlertRule))
	mux.Handle("PUT /api/v1/monitor/alerts/rules/{id}", operateScoped(s.handleUpdateAlertRule))
	mux.Handle("DELETE /api/v1/monitor/alerts/rules/{id}", operateScoped(s.handleDeleteAlertRule))
	mux.Handle("PUT /api/v1/monitor/alerts/rules/{id}/silence", operateScoped(s.handleSetAlertRuleSilence))
	mux.Handle("GET /api/v1/monitor/alerts/events", readScoped(s.handleListAlertEvents))
	mux.Handle("POST /api/v1/monitor/traffic-report/send", operateScoped(s.handleSendTrafficReport))

	// Firewall Tab 1 (Port/Inbound Rules — strictly excludes SSH rules)
	mux.Handle("GET /api/v1/firewall/nodes/{uuid}/policy", readScoped(s.handleGetFirewallPolicy))
	mux.Handle("PUT /api/v1/firewall/nodes/{uuid}/policy", sessionOnly(s.handlePutFirewallPolicy))
	mux.Handle("GET /api/v1/firewall/nodes/{uuid}/rules", readScoped(s.handleListFirewallRules))
	mux.Handle("POST /api/v1/firewall/nodes/{uuid}/rules", sessionOnly(s.handleCreateFirewallRule))
	mux.Handle("PUT /api/v1/firewall/nodes/{uuid}/rules/{id}", sessionOnly(s.handleUpdateFirewallRule))
	mux.Handle("DELETE /api/v1/firewall/nodes/{uuid}/rules/{id}", sessionOnly(s.handleDeleteFirewallRule))
	mux.Handle("POST /api/v1/firewall/nodes/{uuid}/snapshot", sessionOnly(s.handleFirewallSnapshot))
	mux.Handle("POST /api/v1/firewall/nodes/{uuid}/adopt", sessionOnly(s.handleFirewallAdopt))
	mux.Handle("POST /api/v1/firewall/nodes/{uuid}/apply", sessionOnly(s.handleFirewallApply))

	// Firewall Tab 2 (SSH Open Rules — global/node whitelist, anti-lockout, per-node toggle, temp open/close)
	mux.Handle("GET /api/v1/firewall/ssh/whitelist", readScoped(s.handleListSSHWhitelist))
	mux.Handle("POST /api/v1/firewall/ssh/whitelist", sessionOnly(s.handleCreateSSHWhitelist))
	mux.Handle("DELETE /api/v1/firewall/ssh/whitelist/{id}", sessionOnly(s.handleDeleteSSHWhitelist))
	mux.Handle("GET /api/v1/firewall/ssh/nodes", readScoped(s.handleListSSHNodes))
	mux.Handle("PUT /api/v1/firewall/ssh/nodes/{uuid}", sessionOnly(s.handleUpdateSSHNode))
	mux.Handle("POST /api/v1/firewall/ssh/nodes/{uuid}/temp", sessionOnly(s.handleSSHTempAccess))
	mux.Handle("POST /api/v1/firewall/ssh/nodes/{uuid}/knock-test", sessionOnly(s.handleSSHKnockTest))
	mux.Handle("GET /api/v1/firewall/ssh/nodes/{uuid}/temp", readScoped(s.handleListSSHTempGrants))
	mux.Handle("POST /api/v1/cf/ssh-2fa/poll-now", sessionOnly(s.handlePollSSHQueueNow))

	// Dynamic Protection
	mux.Handle("GET /api/v1/protection/nodes/{uuid}", readScoped(s.handleGetProtectionConfig))
	mux.Handle("PUT /api/v1/protection/nodes/{uuid}", sessionOnly(s.handlePutProtectionConfig))
	mux.Handle("GET /api/v1/protection/nodes/{uuid}/bans", readScoped(s.handleListProtectionBans))
	mux.Handle("POST /api/v1/protection/nodes/{uuid}/bans", sessionOnly(s.handleCreateProtectionBan))
	mux.Handle("DELETE /api/v1/protection/nodes/{uuid}/bans/{id}", sessionOnly(s.handleRevokeProtectionBan))
	mux.Handle("GET /api/v1/protection/groups", readScoped(s.handleListProtectionGroups))
	mux.Handle("POST /api/v1/protection/groups", sessionOnly(s.handleCreateProtectionGroup))
	mux.Handle("DELETE /api/v1/protection/groups/{id}", sessionOnly(s.handleDeleteProtectionGroup))
	mux.Handle("POST /api/v1/protection/groups/{id}/members/{uuid}/leave", sessionOnly(s.handleLeaveProtectionGroup))
	mux.Handle("POST /api/v1/protection/groups/{id}/broadcast-ban", sessionOnly(s.handleBroadcastGroupBan))

	// CF-Server-Monitor (CFSM) Probe Theme Management (admin, pure online theme_url)
	mux.Handle("GET /api/v1/probe/themes", readScoped(s.handleListProbeThemes))
	mux.Handle("GET /api/v1/probe/themes/market", readScoped(s.handleGetProbeThemeMarket))
	mux.Handle("GET /api/v1/probe/themes/commits", readScoped(s.handleGetProbeThemeCommits))
	mux.Handle("PUT /api/v1/probe/themes/market-source", sessionOnly(s.handleSetProbeThemeMarketSource))
	mux.Handle("PUT /api/v1/probe/themes/active", sessionOnly(s.handleSetActiveProbeTheme))
	mux.Handle("PUT /api/v1/probe/themes/options", sessionOnly(s.handleUpdateProbeThemeSettings))
	mux.Handle("PUT /api/v1/probe/themes/{short}/settings", sessionOnly(s.handleUpdateProbeThemeSettings))

	// Native CF-Server-Monitor (CFSM) Public Probe APIs & Real-Time WebSocket
	mux.HandleFunc("GET /api/config", s.handleCFSMConfig)
	mux.HandleFunc("POST /api/theme_options", s.handleCFSMThemeOptions)
	mux.HandleFunc("GET /api/servers", s.handleCFSMServers)
	mux.HandleFunc("GET /api/server", s.handleCFSMServer)
	mux.HandleFunc("GET /api/history/all", s.handleCFSMHistoryAll)
	mux.HandleFunc("GET /api/ws", s.handleCFSMWebSocket)

	if deps.RegisterDynamic != nil {
		deps.RegisterDynamic(s.handleDynamicProbeTheme)
	}
}

func (s *Service) recordAudit(r *http.Request, action, resourceType, resourceID, status string, detail map[string]any) {
	if s.audit == nil {
		return
	}
	entry := audit.Entry{
		ActorType:    audit.ActorSystem,
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Status:       status,
	}
	if r != nil {
		entry.IP = auth.ClientIP(r)
		if p, ok := auth.PrincipalFromContext(r.Context()); ok {
			entry.ActorType = p.ActorType
			entry.ActorID = p.AdminID
			entry.TokenID = p.TokenID
			entry.ClientName = p.ClientName
		}
	}
	_ = s.audit.RecordMap(context.Background(), entry, detail)
}

func (s *Service) readBodyAndCheckIdempotency(w http.ResponseWriter, r *http.Request, scope string) ([]byte, string, string, bool) {
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "failed to read request body"))
		return nil, "", "", true
	}
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	sum := sha256.Sum256(rawBody)
	reqHash := hex.EncodeToString(sum[:])

	if idemKey == "" || strings.EqualFold(r.URL.Query().Get("dry_run"), "true") {
		return rawBody, idemKey, reqHash, false
	}

	var storedScope, storedHash, respBody, expiresAt string
	var respStatus int
	err = s.db.QueryRowContext(r.Context(), `
		SELECT scope, request_hash, response_status, response_body, expires_at
		FROM idempotency_keys
		WHERE key = ?
	`, idemKey).Scan(&storedScope, &storedHash, &respStatus, &respBody, &expiresAt)
	if err == sql.ErrNoRows {
		return rawBody, idemKey, reqHash, false
	}
	if err != nil {
		apierr.WriteError(w, err)
		return nil, "", "", true
	}
	if exp, parseErr := db.ParseUTC(expiresAt); parseErr == nil && !exp.After(s.now().UTC()) {
		_, _ = s.db.ExecContext(r.Context(), `DELETE FROM idempotency_keys WHERE key = ?`, idemKey)
		return rawBody, idemKey, reqHash, false
	}
	if storedScope != scope || storedHash != reqHash {
		apierr.WriteError(w, apierr.Conflict(apierr.CodeIdempotencyConflict, "Idempotency-Key already used with a different request payload"))
		return nil, "", "", true
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(respStatus)
	_, _ = w.Write([]byte(respBody))
	return nil, "", "", true
}

func (s *Service) writeIdempotentJSON(ctx context.Context, w http.ResponseWriter, scope, idemKey, reqHash string, status int, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if idemKey != "" {
		now := s.now().UTC()
		_, _ = s.db.ExecContext(ctx, `
			INSERT OR REPLACE INTO idempotency_keys(key, scope, request_hash, response_status, response_body, expires_at, created_at)
			VALUES(?, ?, ?, ?, ?, ?, ?)
		`, idemKey, scope, reqHash, status, string(raw), db.FormatUTC(now.Add(24*time.Hour)), db.FormatUTC(now))
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
