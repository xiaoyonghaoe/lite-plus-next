package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/ai"
	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/billing"
	"github.com/lite-plus/lite-plus-next/panel/internal/cf"
	"github.com/lite-plus/lite-plus-next/panel/internal/config"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/panel/internal/notify"
	"github.com/lite-plus/lite-plus-next/panel/internal/ops"
	"github.com/lite-plus/lite-plus-next/panel/internal/sub"
	"github.com/lite-plus/lite-plus-next/panel/internal/ws"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/georule"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// Options configures BuildServer for both production lite-panel and hermetic integration tests.
type Options struct {
	Config         config.Config
	Store          *db.Store       // optional: if nil, opened from Config.DBPath
	KeyRing        *crypto.KeyRing // optional: if nil, loaded/generated from Config.MasterKeyFile/Hex
	Logger         *slog.Logger
	PanelURL       string
	CFAPI          cf.API             // optional Cloudflare API client (mockable in tests)
	OpsKVClient    ops.KVClient       // optional KV client override for ops (defaults to CFAPI adapter or live CF KV)
	NotifyOptions  []notify.Option    // optional notify.Service overrides
	BillingOptions []billing.Option   // optional billing.Service overrides
	OpsOptions     []ops.Option       // optional ops.Service overrides
	ACMEIssuer     nodemgt.ACMEIssuer // optional ACME issuer override
	SubFetcher     *sub.UpstreamFetcher
	LeadDays       int // expiry reminder lead days (default 7)
}

// Instance holds all wired panel services, the HTTP router, and background loop lifecycle.
type Instance struct {
	Config  config.Config
	Store   *db.Store
	KeyRing *crypto.KeyRing
	Logger  *slog.Logger

	Audit   *audit.Service
	Auth    *auth.Service
	Hub     *ws.Hub
	CF      *cf.Service
	Notify  *notify.Service
	Billing *billing.Service
	Ops     *ops.Service
	NodeMgt *nodemgt.Service
	Sub     *sub.Service
	AI      *ai.Service
	Server  *api.Server

	ownsStore bool
	leadDays  int
	startOnce sync.Once
	cancelBg  context.CancelFunc
}

// BuildServer assembles all Lite-Plus Next backend modules, REST routes, WSS handlers,
// and cross-module event hooks into a ready-to-serve Instance.
func BuildServer(ctx context.Context, opts Options) (*Instance, error) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	cfg := opts.Config
	cfg.ApplyTLSDefaults(cfg.RPID != "")

	panelURL := opts.PanelURL
	if panelURL == "" && cfg.TLSEnabled {
		host := cfg.TLSDomain
		if host == "" {
			host = cfg.TLSPublicIP
		}
		if host != "" {
			port := config.ExtractListenPort(cfg.ListenAddr)
			if port != "" && port != "443" {
				panelURL = "https://" + host + ":" + port
			} else {
				panelURL = "https://" + host
			}
		}
	}

	keyRing := opts.KeyRing
	if keyRing == nil {
		masterKey, err := crypto.LoadOrGenerateMasterKey(cfg.MasterKeyFile, cfg.MasterKeyHex)
		if err != nil {
			return nil, fmt.Errorf("init master key: %w", err)
		}
		keyRing, err = crypto.NewKeyRing(masterKey)
		if err != nil {
			return nil, fmt.Errorf("create keyring: %w", err)
		}
	}

	store := opts.Store
	ownsStore := false
	if store == nil {
		var err error
		store, err = db.Open(ctx, cfg.DBPath)
		if err != nil {
			return nil, fmt.Errorf("open sqlite db: %w", err)
		}
		ownsStore = true
	}

	if err := auth.SetTrustedProxies(cfg.TrustedProxies); err != nil {
		return nil, fmt.Errorf("configure LITE_TRUSTED_PROXIES: %w", err)
	}
	auditSvc := audit.NewService(store.DB)
	authSvc := auth.NewService(store.DB, keyRing, cfg)
	hub := ws.NewHub(store.DB, keyRing, logger)

	cfSvc := cf.NewService(store.DB, keyRing, opts.CFAPI)
	notifySvc := notify.NewService(store.DB, keyRing, opts.NotifyOptions...)
	billingSvc := billing.NewService(store.DB, notifySvc, opts.BillingOptions...)

	// Share CF KV client between cf/sub and ops when a custom CFAPI or OpsKVClient is provided.
	opsOpts := make([]ops.Option, 0, len(opts.OpsOptions)+5)
	if cfg.DBPath != "" {
		opsOpts = append(opsOpts, ops.WithDBPath(cfg.DBPath))
	}
	if cfg.DataDir != "" {
		opsOpts = append(opsOpts, ops.WithDataDir(cfg.DataDir))
	}
	if cfg.StaticWebDir != "" {
		opsOpts = append(opsOpts, ops.WithStaticWebDir(cfg.StaticWebDir))
	}
	if panelURL != "" {
		if opts.PanelURL != "" {
			opsOpts = append(opsOpts, ops.WithPanelURL(panelURL))
		} else {
			opsOpts = append(opsOpts, ops.WithDetectedPanelURL(panelURL))
		}
	}
	if opts.OpsKVClient != nil {
		opsOpts = append(opsOpts, ops.WithKVClient(opts.OpsKVClient))
	} else if opts.CFAPI != nil {
		opsOpts = append(opsOpts, ops.WithKVClient(&cfKVAdapter{api: opts.CFAPI}))
	}
	opsOpts = append(opsOpts, opts.OpsOptions...)
	opsSvc := ops.NewService(store.DB, keyRing, hub, auditSvc, notifySvc, billingSvc, opsOpts...)

	asnMMDBPath := strings.TrimSpace(cfg.ASNMMDBPath)
	if asnMMDBPath == "" && strings.TrimSpace(cfg.DataDir) != "" {
		asnMMDBPath = filepath.Join(cfg.DataDir, "geodata", "GeoLite2-ASN.mmdb")
	}
	if asnMMDBPath != "" {
		if asnDB, err := georule.OpenASNMMDB(asnMMDBPath); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				logger.Warn("failed to load optional ASN MMDB; continuing without offline ASN lookup",
					"file", filepath.Base(asnMMDBPath),
					"err", redactMMDBErr(err, asnMMDBPath))
			}
		} else {
			opsSvc.SetASNMMDB(asnDB)
			logger.Info("loaded optional ASN MMDB", "file", filepath.Base(asnMMDBPath))
		}
	}

	nodemgtSvc := nodemgt.NewService(store.DB, keyRing, hub, cfSvc)
	if cfg.DataDir != "" {
		nodemgtSvc.SetDataDir(cfg.DataDir)
	}
	nodemgtSvc.SetPanelRuntimeEndpoint(cfg.ListenAddr, cfg.TLSDomain, cfg.TLSPublicIP)
	nodemgtSvc.SetEnvTrustedProxies(cfg.TrustedProxies)
	if err := nodemgtSvc.ApplyTrustedProxyConfig(ctx); err != nil {
		logger.Warn("failed to apply persisted trusted proxy config", "err", err)
	}
	opsSvc.SetPanelHostOverrideLookup(nodemgtSvc.GetPanelHostOverride)
	opsSvc.SetGeoIPLookup(nodemgtSvc.LookupCountryISO)
	if opts.ACMEIssuer != nil {
		nodemgtSvc.SetACMEIssuer(opts.ACMEIssuer)
	}

	cfSvc.OnGetSSHPollStats = opsSvc.GetSSHPollStats
	notifySvc.SetBotActionHandler(&botActionAdapter{
		nodemgt: nodemgtSvc,
		ops:     opsSvc,
		audit:   auditSvc,
	})

	subSvc := sub.NewService(store.DB, keyRing, cfSvc)
	if opts.SubFetcher != nil {
		subSvc.SetFetcher(opts.SubFetcher)
	}

	aiSvc := ai.NewService(store.DB, authSvc, auditSvc, opsSvc, nodemgtSvc, billingSvc, subSvc)

	// ── Cross-module event hooks ─────────────────────────────────────────
	// 1. Auth login success / 3m-5-fail lockout -> Telegram notify `login` event.
	authSvc.SetLoginEventHook(func(hctx context.Context, ev auth.LoginEvent) {
		sev := notify.SeverityInfo
		title := "管理员登录成功通知"
		body := fmt.Sprintf("账号: %s\n方式: %s\n来源 IP: %s", ev.Username, ev.Method, ev.IP)
		if ev.Locked || !ev.Success {
			sev = notify.SeverityCritical
			title = "管理员登录安全锁定告警"
			body = fmt.Sprintf("账号: %s\n方式: %s\n来源 IP: %s\n原因: %s", ev.Username, ev.Method, ev.IP, ev.Reason)
		}
		_ = notifySvc.Send(hctx, notify.Event{
			Type:       notify.EventLogin,
			Severity:   sev,
			Title:      title,
			Body:       body,
			OccurredAt: db.NowUTC(),
		})
	})

	// 1b. Admin account lifecycle security events -> Telegram notify `login` event.
	authSvc.SetSecurityEventHook(func(hctx context.Context, ev auth.SecurityEvent) {
		title := "管理员账户安全变更通知"
		var body string
		switch ev.Kind {
		case "username_changed":
			title = "管理员用户名已变更"
			body = fmt.Sprintf("原用户名: %s\n新用户名: %s\n来源 IP: %s", ev.OldUsername, ev.Username, ev.IP)
		case "password_changed":
			title = "管理员密码已修改"
			action := "当前会话已轮换"
			if ev.CurrentRevoked {
				action = "全部会话已注销"
			}
			body = fmt.Sprintf("账号: %s\n来源 IP: %s\n下线其他会话数: %d\n状态: %s", ev.Username, ev.IP, ev.RevokedCount, action)
		case "sessions_revoked":
			title = "管理员会话已撤销"
			scope := ev.Scope
			if scope == "" {
				scope = "unknown"
			}
			body = fmt.Sprintf("账号: %s\n范围: %s\n撤销数量: %d\n来源 IP: %s", ev.Username, scope, ev.RevokedCount, ev.IP)
		default:
			body = fmt.Sprintf("账号: %s\n事件: %s\n来源 IP: %s", ev.Username, ev.Kind, ev.IP)
		}
		_ = notifySvc.Send(hctx, notify.Event{
			Type:       notify.EventLogin,
			Severity:   notify.SeverityWarning,
			Title:      title,
			Body:       body,
			OccurredAt: db.NowUTC(),
		})
	})

	// 2. Public IP change / server CRUD -> nodemgt firewall & panel lockdown sync.
	opsSvc.SetOnPublicIPChanged(func(hctx context.Context, nodeUUID string) {
		_ = nodemgtSvc.OnServerIPChanged(hctx, nodeUUID)
	})
	opsSvc.SetExtraFirewallRulesProvider(nodemgtSvc.PanelLockdownFirewallRules)
	opsSvc.SetExtraPortRedirectsProvider(nodemgtSvc.NodePortRedirects)
	opsSvc.SetOnServersChanged(func(hctx context.Context) {
		_ = nodemgtSvc.SyncPanelLockdownFirewall(hctx)
	})
	opsSvc.SetPanelPublicToggleHandler(func(hctx context.Context, open bool) error {
		_, err := nodemgtSvc.SetPublicPanelAccess(hctx, open)
		return err
	})

	// 3. NodeMgt subscription mutations / usage -> sub debounced CF KV sync & deletion.
	nodemgtSvc.OnSubscriptionDirty = func(hctx context.Context, userIDs []string, usageOnly bool) {
		subSvc.MarkDirty(hctx, userIDs, usageOnly)
	}
	nodemgtSvc.OnSubscriptionDeleted = func(hctx context.Context, rawToken string) {
		_ = subSvc.DeleteSubscriptionFromKV(hctx, rawToken)
	}

	// ── Mount ALL modules onto api.Server ────────────────────────────────
	srv := api.NewServer(
		cfg,
		authSvc,
		auditSvc,
		hub,
		cfSvc.RegisterRoutes,
		nodemgtSvc.RegisterRoutes,
		subSvc.RegisterRoutes,
		opsSvc.RegisterRoutes,
		billingSvc.RegisterRoutes,
		notifySvc.RegisterRoutes,
		aiSvc.RegisterRoutes,
	)
	srv.SetOnAdminActivity(opsSvc.TouchAdminActivity)
	srv.SetPanelAccessGate(nodemgtSvc.IsPanelRequestAllowed)
	cfSvc.GetAdminTOTPSecret = authSvc.GetEnabledAdminTOTPSecret
	srv.SetOnTOTPChanged(cfSvc.HandleAdminTOTPChanged)

	// 4. Composite WSS event.notify handler:
	// Both ops and nodemgt handle event.notify frames (ops updates DB IP, triggers protection_hit group bans
	// & audit log, and invokes OnPublicIPChanged -> nodemgt.OnServerIPChanged; nodemgt handles cert_reloaded).
	hub.RegisterHandler(wsproto.TypeEventNotify, func(hctx context.Context, nodeUUID string, frame wsproto.Frame) (*wsproto.Frame, error) {
		var payload wsproto.EventNotifyPayload
		if err := frame.DecodePayload(&payload); err != nil {
			return nil, err
		}
		// ops updates servers.ipv4/ipv6, invokes onIPChanged (-> nodemgt.OnServerIPChanged + CF DDNS),
		// broadcasts group bans on protection_hit, and writes audit logs.
		_, opsErr := opsSvc.HandleEventNotify(hctx, nodeUUID, frame)
		// nodemgt handles cert_reloaded (skipping duplicate public_ip_changed work already fired by ops hook).
		if payload.Kind != wsproto.EventPublicIPChanged {
			_, _ = nodemgtSvc.HandleEventNotify(hctx, nodeUUID, frame)
		}
		return nil, opsErr
	})

	// 5. Node online/offline state flips also trigger debounced CF public probe sync (5s debounce).
	hub.OnNodeState(func(hctx context.Context, _ string, _ bool) {
		_, _ = opsSvc.SyncPublicProbeToKV(hctx, true)
	})

	// 6. Updating CF edge config (e.g. sub_path or Public KV credentials) immediately syncs probe:meta.
	cfSvc.OnEdgeConfigUpdated = func(hctx context.Context) {
		_, _ = opsSvc.SyncPublicProbeToKV(hctx, false)
	}

	leadDays := opts.LeadDays
	if leadDays <= 0 {
		leadDays = 7
	}

	return &Instance{
		Config:    cfg,
		Store:     store,
		KeyRing:   keyRing,
		Logger:    logger,
		Audit:     auditSvc,
		Auth:      authSvc,
		Hub:       hub,
		CF:        cfSvc,
		Notify:    notifySvc,
		Billing:   billingSvc,
		Ops:       opsSvc,
		NodeMgt:   nodemgtSvc,
		Sub:       subSvc,
		AI:        aiSvc,
		Server:    srv,
		ownsStore: ownsStore,
		leadDays:  leadDays,
	}, nil
}

// Handler returns the root http.Handler for the assembled panel server.
func (i *Instance) Handler() http.Handler {
	return i.Server.Handler()
}

// Start launches all background schedulers and polling loops bound to ctx.
func (i *Instance) Start(ctx context.Context) {
	i.startOnce.Do(func() {
		bgCtx, cancel := context.WithCancel(ctx)
		i.cancelBg = cancel

		i.Sub.StartKVSyncLoop(bgCtx)
		i.Billing.StartSchedulers(bgCtx, i.leadDays)
		i.Billing.StartFXRefreshLoop(bgCtx)
		i.Notify.StartCallbackPoller(bgCtx)
		i.Ops.SeedOfflineStates(bgCtx)
		i.Ops.StartSSHQueuePoller(bgCtx)
		i.Ops.StartMonitorProbeLoop(bgCtx)
		i.Ops.StartTrafficReportScheduler(bgCtx)
		i.Ops.StartAgentUpgradeScheduler(bgCtx)
		i.NodeMgt.StartCertRenewScheduler(bgCtx)
		i.NodeMgt.StartGeoManifestScheduler(bgCtx)
		i.NodeMgt.StartSNICatalogScheduler(bgCtx)

		// Offline-grace evaluator (180s), 15s user monthly traffic reset check, periodic CF probe KV sync,
		// 5m 3-tier stats rollup pruning, traffic flush, and SQLite WAL checkpoint.
		go func() {
			ticker := time.NewTicker(15 * time.Second)
			walTicker := time.NewTicker(5 * time.Minute)
			defer ticker.Stop()
			defer walTicker.Stop()
			for {
				select {
				case <-bgCtx.Done():
					return
				case <-ticker.C:
					i.Ops.CheckOfflineGrace(bgCtx, db.NowUTC(), 0)
					_, _ = i.Ops.SyncPublicProbeToKV(bgCtx, false)
					_, _ = i.NodeMgt.CheckMonthlyResets(bgCtx)
				case <-walTicker.C:
					i.Ops.FlushPendingTraffic(bgCtx, "")
					i.NodeMgt.PruneAndTrimStatsBuckets(bgCtx)
					if i.Store != nil {
						_ = i.Store.CheckpointWAL(bgCtx)
					}
				}
			}
		}()
	})
}

// Shutdown suppresses shutdown offline alerts, stops background loops, and closes DB if owned.
func (i *Instance) Shutdown() {
	if i.Ops != nil {
		i.Ops.SetPanelShuttingDown(true)
		i.Ops.ShutdownConnectivityJobs()
		i.Ops.FlushPendingTraffic(context.Background(), "")
	}
	if i.Notify != nil {
		i.Notify.StopQQBotDiscover()
	}
	if i.cancelBg != nil {
		i.cancelBg()
	}
	if i.ownsStore && i.Store != nil {
		_ = i.Store.Close()
	}
}

// cfKVAdapter adapts cf.API to ops.KVClient so tests and production share one KV implementation.
type cfKVAdapter struct {
	api cf.API
}

func (a *cfKVAdapter) Get(ctx context.Context, accountID, namespaceID, apiToken, key string) ([]byte, bool, error) {
	return a.api.GetKV(ctx, accountID, namespaceID, apiToken, key)
}

func (a *cfKVAdapter) Put(ctx context.Context, accountID, namespaceID, apiToken, key string, value []byte) error {
	return a.api.PutKV(ctx, accountID, namespaceID, apiToken, key, value)
}

func (a *cfKVAdapter) Delete(ctx context.Context, accountID, namespaceID, apiToken, key string) error {
	return a.api.DeleteKV(ctx, accountID, namespaceID, apiToken, key)
}

func mmdbBaseName(p string) string {
	trimmed := strings.TrimRight(p, `/\`)
	if trimmed == "" {
		return ""
	}
	idx := strings.LastIndexByte(trimmed, '/')
	if b := strings.LastIndexByte(trimmed, '\\'); b > idx {
		idx = b
	}
	if idx >= 0 {
		return trimmed[idx+1:]
	}
	return trimmed
}

func redactMMDBErr(err error, path string) string {
	if err == nil {
		return ""
	}
	base := mmdbBaseName(path)
	var pe *fs.PathError
	if errors.As(err, &pe) {
		peBase := base
		if pe.Path != "" {
			peBase = mmdbBaseName(pe.Path)
		}
		if pe.Err != nil && err == pe {
			return pe.Op + " " + peBase + ": " + pe.Err.Error()
		}
	}

	msg := err.Error()
	rawPaths := []string{path, filepath.Clean(path)}
	if abs, absErr := filepath.Abs(path); absErr == nil && abs != "" {
		rawPaths = append(rawPaths, abs)
	}
	if pe != nil && pe.Path != "" {
		rawPaths = append(rawPaths, pe.Path, filepath.Clean(pe.Path))
	}

	seen := make(map[string]struct{}, len(rawPaths)*4)
	candidates := make([]string, 0, len(rawPaths)*4)
	add := func(c string) {
		if c == "" || c == base || c == "." || c == string(filepath.Separator) || c == "/" {
			return
		}
		if _, ok := seen[c]; !ok {
			seen[c] = struct{}{}
			candidates = append(candidates, c)
		}
	}
	for _, rp := range rawPaths {
		slashed := strings.ReplaceAll(rp, `\`, "/")
		add(strconv.Quote(rp))
		add(strconv.Quote(slashed))
		add(rp)
		add(slashed)
		add(strings.ReplaceAll(slashed, "/", `\`))
		add(strconv.Quote(strings.ReplaceAll(slashed, "/", `\`)))
	}
	slices.SortFunc(candidates, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	for _, c := range candidates {
		msg = replaceAllFold(msg, c, base)
	}
	return msg
}

func replaceAllFold(s, old, repl string) string {
	if old == "" {
		return s
	}
	lowerS := strings.ToLower(s)
	lowerOld := strings.ToLower(old)
	if len(lowerS) != len(s) || len(lowerOld) != len(old) {
		return strings.ReplaceAll(s, old, repl)
	}
	if !strings.Contains(lowerS, lowerOld) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for {
		idx := strings.Index(lowerS[i:], lowerOld)
		if idx < 0 {
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i : i+idx])
		b.WriteString(repl)
		i += idx + len(old)
	}
	return b.String()
}

// botActionAdapter bridges Telegram Bot menu commands to nodemgt (panel access) and ops (node SSH).
type botActionAdapter struct {
	nodemgt *nodemgt.Service
	ops     *ops.Service
	audit   *audit.Service
}

func (a *botActionAdapter) GetPanelAccessState(ctx context.Context) (*notify.BotPanelAccessState, error) {
	cfg, err := a.nodemgt.GetPanelAccessConfig(ctx)
	if err != nil {
		return nil, err
	}
	return &notify.BotPanelAccessState{
		BlockPublicPanel: cfg.BlockPublicPanel,
		AdminProxyOnly:   cfg.AdminProxyOnly,
		ListenPort:       cfg.EffectivePort,
	}, nil
}

func (a *botActionAdapter) SetPanelPublicAccess(ctx context.Context, open bool) (*notify.BotPanelAccessState, error) {
	cfg, err := a.nodemgt.SetPublicPanelAccess(ctx, open)
	if err != nil {
		return nil, err
	}
	if a.audit != nil {
		act := "settings.panel_access.bot_close_public"
		if open {
			act = "settings.panel_access.bot_open_public"
		}
		_ = a.audit.RecordMap(ctx, audit.Entry{
			ActorType:    audit.ActorAdmin,
			ActorID:      "telegram-bot",
			ClientName:   "telegram-bot",
			Action:       act,
			ResourceType: "panel_access_config",
			ResourceID:   "1",
			Status:       audit.StatusOK,
		}, map[string]any{"block_public_panel": cfg.BlockPublicPanel})
	}
	return &notify.BotPanelAccessState{
		BlockPublicPanel: cfg.BlockPublicPanel,
		AdminProxyOnly:   cfg.AdminProxyOnly,
		ListenPort:       cfg.EffectivePort,
	}, nil
}

func (a *botActionAdapter) ListNodesSSH(ctx context.Context) ([]notify.BotNodeSSHState, error) {
	nodes, err := a.ops.ListSSHNodes(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]notify.BotNodeSSHState, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, notify.BotNodeSSHState{
			UUID:      n.ServerUUID,
			Name:      n.ServerName,
			Online:    n.Online,
			SSHPort:   n.SSHPort,
			SSHLocked: n.SSHWhitelistEnabled,
		})
	}
	return out, nil
}

func (a *botActionAdapter) SetNodeSSHOpen(ctx context.Context, nodeUUID string, open bool) (*notify.BotNodeSSHState, error) {
	st, err := a.ops.SetNodeSSHPublicFromBot(ctx, nodeUUID, open)
	if err != nil {
		return nil, err
	}
	return &notify.BotNodeSSHState{
		UUID:      st.ServerUUID,
		Name:      st.ServerName,
		Online:    st.Online,
		SSHPort:   st.SSHPort,
		SSHLocked: st.SSHWhitelistEnabled,
	}, nil
}
