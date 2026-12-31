package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	_ "golang.org/x/crypto/x509roots/fallback"

	"github.com/lite-plus/lite-plus-next/agent/internal/decoy"
	"github.com/lite-plus/lite-plus-next/agent/internal/diag"
	"github.com/lite-plus/lite-plus-next/agent/internal/firewall"
	"github.com/lite-plus/lite-plus-next/agent/internal/install"
	"github.com/lite-plus/lite-plus-next/agent/internal/probe"
	"github.com/lite-plus/lite-plus-next/agent/internal/protection"
	"github.com/lite-plus/lite-plus-next/agent/internal/proxy"
	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/agent/internal/upgrade"
	"github.com/lite-plus/lite-plus-next/agent/internal/wsclient"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/buildinfo"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func currentAgentVersion() string {
	return buildinfo.Version
}

// AgentRuntime wires all Lite-Plus Next Agent subsystems onto a single multiplexed WSS Client.
type AgentRuntime struct {
	Layout     *agentrt.Layout
	Client     *wsclient.Client
	Decoy      *decoy.Manager
	Proxy      *proxy.Manager
	Firewall   *firewall.Manager
	Protection *protection.Manager
	LogWatcher *protection.LogWatcher
	Collector            *probe.Collector
	Ledger               *probe.TrafficLedger
	Upgrade              *upgrade.Manager
	Logger               *slog.Logger
	DisablePublicIPProbe bool
	metricsWake          chan struct{}
}

// NewAgentRuntime constructs and wires all Agent subsystems and RPC handlers.
func NewAgentRuntime(cfg wsclient.Config, dataDir string) (*AgentRuntime, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if strings.TrimSpace(cfg.Endpoint) != "" {
		if err := wsclient.ValidateEndpoint(cfg.Endpoint, cfg.AllowInsecureWS); err != nil {
			return nil, err
		}
	}
	tlsCfg, err := wsclient.BuildTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	layout := agentrt.NewLayout(dataDir)
	if err := layout.EnsureDirs(); err != nil {
		return nil, fmt.Errorf("init AGENT_DATA_DIR: %w", err)
	}
	cfg.PendingUsagePath = layout.PendingUsagePath()

	panelBaseURL := strings.TrimSpace(cfg.Endpoint)
	panelBaseURL = strings.Replace(panelBaseURL, "wss://", "https://", 1)
	panelBaseURL = strings.Replace(panelBaseURL, "ws://", "http://", 1)
	panelBaseURL = strings.TrimSuffix(strings.TrimRight(panelBaseURL, "/"), "/api/agent/ws")

	decoyHTTPClient := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg.Clone(),
		},
	}

	client := wsclient.New(cfg)
	decoyMgr := decoy.NewManager(decoy.Config{
		CustomRootDir: layout.DecoyDir(),
		PanelBaseURL:  panelBaseURL,
		BearerToken:   cfg.BearerToken,
		HTTPClient:    decoyHTTPClient,
		Logger:        cfg.Logger,
	})

	var collector *probe.Collector
	proxyMgr := proxy.NewManager(proxy.ManagerConfig{
		Layout: layout,
		Logger: cfg.Logger,
		OnDecoyApply: func(ctx context.Context, sites []wsproto.DecoySiteSpec) error {
			return decoyMgr.Apply(ctx, sites)
		},
		OnInboundsChg: func(activeInbounds int) {
			if collector != nil {
				go func(n int) {
					m := collector.Collect(context.Background())
					agentrt.AdjustMemLimit(m.MemTotal/(1024*1024), n)
				}(activeInbounds)
			}
		},
	})

	// Hot-swap decoy certificates & hot-reload proxy cores when a managed or watched cert changes.
	proxyMgr.Certs().OnReload(func(meta proxy.CertMeta, certPEM, keyPEM []byte) {
		domain := ""
		if len(meta.DNSNames) > 0 {
			domain = meta.DNSNames[0]
		}
		if len(certPEM) > 0 && len(keyPEM) > 0 {
			_ = decoyMgr.UpsertCertificate(meta.CertID, domain, certPEM, keyPEM)
		}
		_ = proxyMgr.ReloadLastGood(context.Background())
		_ = client.SendEvent(wsproto.EventCertReloaded, "certificate reloaded", map[string]any{
			"cert_id":            meta.CertID,
			"fingerprint_sha256": meta.SHA256,
			"issuer":             meta.Issuer,
			"expires_at":         meta.ExpiresAtRFC3339(),
		})
	})

	fwMgr := firewall.NewManager(firewall.Config{
		Layout:        layout,
		WatchdogProbe: buildPanelConnectivityProbe(cfg.Endpoint, cfg.BearerToken, tlsCfg),
		OnTamper: func(detail string) {
			_ = client.SendEvent(wsproto.EventFirewallTampered, detail, nil)
		},
		Logger: cfg.Logger,
	})

	protMgr := protection.NewManager(protection.Config{
		OnHit: func(meta map[string]any) {
			_ = client.SendEvent(wsproto.EventProtectionHit, "protection rule triggered", meta)
		},
		Logger: cfg.Logger,
	})
	logWatcher := protection.NewLogWatcher(layout.LogCursorPath())

	ledger, err := probe.NewTrafficLedger(layout.NetStaticPath(), probe.ResetSchedule{
		ResetDay:  1,
		ResetTime: "00:00:00",
		Timezone:  "Asia/Shanghai",
	})
	if err != nil {
		cfg.Logger.Warn("failed loading net_static.json, starting fresh ledger", "err", err)
		ledger, _ = probe.NewTrafficLedger("", probe.ResetSchedule{})
	}

	upgradeHTTPClient := &http.Client{
		Timeout: 120 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg.Clone(),
		},
	}
	upgradeMgr := upgrade.NewManager(upgrade.Config{
		Layout:           layout,
		CurrentVersion:   currentAgentVersion(),
		AgentToken:       cfg.BearerToken,
		PanelEndpointURL: panelBaseURL,
		HTTPClient:       upgradeHTTPClient,
		Logger:           cfg.Logger,
		ActiveConnsFn:    proxyMgr.ActiveBusinessConns,
		IdleSecondsFn:    proxyMgr.IdleSeconds,
		OnResult: func(ev upgrade.ResultEvent) {
			_ = client.SendEvent(wsproto.EventAgentUpgradeResult, ev.Detail, map[string]any{
				"outcome":      ev.Outcome,
				"from_version": ev.FromVersion,
				"to_version":   ev.ToVersion,
				"detail":       ev.Detail,
			})
		},
	})

	collector = probe.NewCollector(probe.Config{
		AgentVersion:  currentAgentVersion(),
		Ledger:        ledger,
		XrayVersionFn: proxyMgr.XrayVersion,
		SingVersionFn: proxyMgr.SingVersion,
		CapsFn: func(ctx context.Context) *wsproto.AgentCaps {
			fwOK, fwVer := fwMgr.Capabilities(ctx)
			return &wsproto.AgentCaps{
				RemoteProtocol:  2,
				Firewall:        fwOK,
				FirewallVersion: fwVer,
				FirewallGeoIP:   fwMgr.GeoIPSupported(ctx),
				Protection:      protMgr.Available(),
				DualStackListen: proxyMgr.DualStackOverlap(),
				SelfUpgrade:     upgradeMgr.CanSelfUpgrade(),
			}
		},
		UpgradeStatusFn: func() (int, int, string, string, string) {
			st := upgradeMgr.Status()
			return st.ActiveProxyConns, st.IdleSeconds, st.State, st.StagedVersion, st.LastError
		},
		OnPublicIPChanged: func(ip4, ip6 string) {
			_ = client.Enqueue(wsproto.TypeEventNotify, wsproto.EventNotifyPayload{
				Kind:      wsproto.EventPublicIPChanged,
				Message:   "agent public IP changed",
				PublicIP4: ip4,
				PublicIP6: ip6,
			})
		},
	})

	rt := &AgentRuntime{
		Layout:      layout,
		Client:      client,
		Decoy:       decoyMgr,
		Proxy:       proxyMgr,
		Firewall:    fwMgr,
		Protection:  protMgr,
		LogWatcher:  logWatcher,
		Collector:   collector,
		Ledger:      ledger,
		Upgrade:     upgradeMgr,
		Logger:      cfg.Logger,
		metricsWake: make(chan struct{}, 1),
	}
	rt.registerHandlers()
	return rt, nil
}

func (a *AgentRuntime) registerHandlers() {
	// Proxy & Decoy RPCs
	a.Client.RegisterHandler(wsproto.TypeProxyConfigApply, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var p wsproto.ProxyConfigApplyPayload
		if err := f.DecodePayload(&p); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid proxy.config.apply payload")
		}
		res, err := a.Proxy.ApplyConfig(ctx, p)
		if err != nil {
			ack := wsproto.GenericAckResponse{OK: false, RolledBack: res.RolledBack, Detail: err.Error()}
			rep, _ := wsproto.NewReply(f.Type, f.RequestID, 0, ack)
			return &rep, nil
		}
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, wsproto.GenericAckResponse{
			OK:     true,
			Detail: fmt.Sprintf("rev=%d inbounds=%d drained_anytls=%d", res.Revision, res.ActiveInbounds, res.DrainedAnyTLS),
		})
		return &rep, err
	})

	a.Client.RegisterHandler(wsproto.TypeProxyCertApply, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var p wsproto.ProxyCertApplyPayload
		if err := f.DecodePayload(&p); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid proxy.cert.apply payload")
		}
		meta, err := a.Proxy.Certs().ApplyCert(p)
		if err != nil {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, err.Error())
		}
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, wsproto.GenericAckResponse{
			OK:     true,
			Detail: fmt.Sprintf("cert=%s sha256=%s", meta.CertID, meta.SHA256),
		})
		return &rep, err
	})

	a.Client.RegisterHandler(wsproto.TypeProxyCertCSR, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var req wsproto.ProxyCertCSRRequest
		if err := f.DecodePayload(&req); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid proxy.cert.csr payload")
		}
		resp, err := a.Proxy.Certs().GenerateCSR(req)
		if err != nil {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, err.Error())
		}
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, resp)
		return &rep, err
	})

	a.Client.RegisterHandler(wsproto.TypeProxyUserRevoke, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var p wsproto.ProxyUserRevokePayload
		if err := f.DecodePayload(&p); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid proxy.user.revoke payload")
		}
		var kicked int
		var detail string
		if p.DisconnectOnly || p.Reason == "admin_force_kick" {
			kicked = a.Proxy.Interceptor().KickUser(p.UserID)
			detail = fmt.Sprintf("kicked %s (disconnect_only=true, closed=%d)", p.UserID, kicked)
		} else {
			kicked = a.Proxy.Interceptor().RevokeUser(p.UserID)
			detail = fmt.Sprintf("revoked %s (kicked=%d)", p.UserID, kicked)
		}
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, wsproto.GenericAckResponse{
			OK:     true,
			Detail: detail,
		})
		return &rep, err
	})

	a.Client.RegisterHandler(wsproto.TypeProxyUserSyncQuota, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var p wsproto.ProxyUserSyncQuotaPayload
		if err := f.DecodePayload(&p); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid proxy.user.sync_quota payload")
		}
		kicked := a.Proxy.Interceptor().SyncQuota(p)
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, wsproto.GenericAckResponse{
			OK:     true,
			Detail: fmt.Sprintf("quota synced %s (kicked=%d)", p.UserID, kicked),
		})
		return &rep, err
	})

	a.Client.RegisterHandler(wsproto.TypeProxyUserClearIPs, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var p wsproto.ProxyUserClearIPsPayload
		if err := f.DecodePayload(&p); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid proxy.user.clear_ips payload")
		}
		kicked := a.Proxy.Interceptor().ClearUserIPs(p.UserID)
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, wsproto.GenericAckResponse{
			OK:     true,
			Detail: fmt.Sprintf("cleared ips for %s (kicked=%d)", p.UserID, kicked),
		})
		return &rep, err
	})

	// Instant Diagnostic RPCs
	a.Client.RegisterHandler(wsproto.TypeProxyOutboundProbe, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var req wsproto.ProxyOutboundProbeRequest
		if err := f.DecodePayload(&req); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid proxy.outbound.probe payload")
		}
		resp := diag.RunOutboundProbe(ctx, req)
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, resp)
		return &rep, err
	})

	a.Client.RegisterHandler(wsproto.TypeProxyRealityProbe, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var req wsproto.ProxyRealityProbeRequest
		if err := f.DecodePayload(&req); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid proxy.reality.probe payload")
		}
		resp := diag.RunRealityProbe(ctx, req)
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, resp)
		return &rep, err
	})

	a.Client.RegisterHandler(wsproto.TypeNetPing, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var req wsproto.NetPingRequest
		if err := f.DecodePayload(&req); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid net.ping payload")
		}
		resp := diag.RunPing(ctx, req)
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, resp)
		return &rep, err
	})

	a.Client.RegisterHandler(wsproto.TypeNetTraceroute, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var req wsproto.NetTracerouteRequest
		if err := f.DecodePayload(&req); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid net.traceroute payload")
		}
		resp := diag.RunTraceroute(ctx, req)
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, resp)
		return &rep, err
	})

	// Firewall & Protection RPCs
	a.Client.RegisterHandler(wsproto.TypeFirewallApply, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var p wsproto.FirewallApplyPayload
		if err := f.DecodePayload(&p); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid firewall.apply payload")
		}
		ack, err := a.Firewall.Apply(ctx, p)
		if err != nil {
			return nil, err
		}
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, ack)
		return &rep, err
	})

	a.Client.RegisterHandler(wsproto.TypeFirewallSnapshot, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		snap, err := a.Firewall.Snapshot(ctx)
		if err != nil {
			return nil, err
		}
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, snap)
		return &rep, err
	})

	a.Client.RegisterHandler(wsproto.TypeFirewallSSHTemp, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var p wsproto.FirewallSSHTempPayload
		if err := f.DecodePayload(&p); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid firewall.ssh_temp payload")
		}
		ack, err := a.Firewall.ApplySSHTemp(ctx, p)
		if err != nil {
			return nil, err
		}
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, ack)
		return &rep, err
	})

	a.Client.RegisterHandler(wsproto.TypeProtectionApply, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var p wsproto.ProtectionApplyPayload
		if err := f.DecodePayload(&p); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid protection.apply payload")
		}
		ack, err := a.Protection.Apply(ctx, p)
		if err != nil {
			return nil, err
		}
		// Decode extended L7 log sources & policy thresholds from the same JSON frame and configure LogWatcher.
		var ext struct {
			LogSources []struct {
				ID         string `json:"id"`
				Parser     string `json:"parser"`
				Format     string `json:"format"`
				Path       string `json:"path"`
				DeployMode string `json:"deploy_mode"`
			} `json:"log_sources"`
			Policies []struct {
				ID               string   `json:"id"`
				Mode             string   `json:"mode"`
				LogSourceID      string   `json:"log_source_id"`
				RequestThreshold int      `json:"request_threshold"`
				RequestWindowSec int      `json:"request_window_sec"`
				Paths            []string `json:"paths"`
				PathStatus       []int    `json:"path_status"`
				PathThreshold    int      `json:"path_threshold"`
				PathWindowSec    int      `json:"path_window_sec"`
				BanDurationSec   int      `json:"ban_duration_sec"`
				GroupID          string   `json:"group_id"`
			} `json:"policies"`
		}
		if err := f.DecodePayload(&ext); err == nil {
			if !p.Enabled || !p.RuntimeEnabled {
				_ = a.LogWatcher.Configure(nil, nil)
			} else {
				sources := make([]protection.LogSourceConfig, 0, len(ext.LogSources))
				for _, ls := range ext.LogSources {
					format := ls.Format
					if format == "" {
						format = ls.Parser
					}
					sources = append(sources, protection.LogSourceConfig{
						ID:         ls.ID,
						Format:     format,
						Path:       ls.Path,
						DeployMode: ls.DeployMode,
					})
				}
				rules := make([]protection.L7PolicyRule, 0, len(ext.Policies))
				for _, pol := range ext.Policies {
					if pol.LogSourceID == "" {
						continue
					}
					rules = append(rules, protection.L7PolicyRule{
						ID:               pol.ID,
						SourceID:         pol.LogSourceID,
						Mode:             pol.Mode,
						RequestThreshold: pol.RequestThreshold,
						RequestWindowSec: pol.RequestWindowSec,
						Paths:            pol.Paths,
						PathStatus:       pol.PathStatus,
						PathThreshold:    pol.PathThreshold,
						PathWindowSec:    pol.PathWindowSec,
						BanDurationSec:   pol.BanDurationSec,
						GroupID:          pol.GroupID,
					})
				}
				if cfgErr := a.LogWatcher.Configure(sources, rules); cfgErr != nil {
					a.Logger.Warn("failed configuring L7 log watcher", "err", cfgErr)
				}
			}
		}
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, ack)
		return &rep, err
	})

	a.Client.RegisterHandler(wsproto.TypeProtectionBan, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var p wsproto.ProtectionBanPayload
		if err := f.DecodePayload(&p); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid protection.ban payload")
		}
		ack, err := a.Protection.ApplyBan(ctx, p)
		if err != nil {
			return nil, err
		}
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, ack)
		return &rep, err
	})

	a.Client.RegisterHandler(wsproto.TypeProtectionGroupSnapshot, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var p wsproto.ProtectionGroupSnapshotPayload
		if err := f.DecodePayload(&p); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid protection.group_snapshot payload")
		}
		ack, err := a.Protection.ApplyGroupSnapshot(ctx, p)
		if err != nil {
			return nil, err
		}
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, ack)
		return &rep, err
	})

	// Agent Runtime Config RPC
	a.Client.RegisterHandler(wsproto.TypeAgentConfigApply, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var p wsproto.AgentConfigApplyPayload
		if err := f.DecodePayload(&p); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid agent.config.apply payload")
		}
		isIntervalModeOnly := p.IntervalMode != "" &&
			p.Revision == 0 &&
			p.ReportIntervalSec == 0 &&
			!p.MemIncludeCache &&
			!p.EnableGPU &&
			len(p.NICAllowlist) == 0 &&
			len(p.NICDenylist) == 0 &&
			len(p.MountAllowlist) == 0 &&
			p.TrafficResetDay == 0 &&
			p.TrafficResetTime == "" &&
			p.TrafficResetTZ == ""
		if isIntervalModeOnly {
			a.Collector.SetIntervalMode(p.IntervalMode)
		} else {
			a.Collector.ApplyAgentConfig(p)
			if p.IntervalMode != "" {
				a.Collector.SetIntervalMode(p.IntervalMode)
			}
			if p.TrafficResetDay > 0 || p.TrafficResetTime != "" || p.TrafficResetTZ != "" {
				a.Ledger.UpdateSchedule(probe.ResetSchedule{
					ResetDay:  p.TrafficResetDay,
					ResetTime: p.TrafficResetTime,
					Timezone:  p.TrafficResetTZ,
				})
			}
		}
		if p.IntervalMode != "" || p.ReportIntervalSec > 0 {
			a.wakeMetricsLoop()
		}
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, wsproto.GenericAckResponse{OK: true, Detail: "agent config applied"})
		return &rep, err
	})

	// Non-Root Agent Self-Upgrade RPCs (2-phase Stage -> Apply + Cancel)
	a.Client.RegisterHandler(wsproto.TypeAgentUpgradeStage, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var p wsproto.AgentUpgradeStagePayload
		if err := f.DecodePayload(&p); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid agent.upgrade.stage payload")
		}
		ack, _ := a.Upgrade.Stage(ctx, p)
		a.wakeMetricsLoop()
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, ack)
		return &rep, err
	})

	a.Client.RegisterHandler(wsproto.TypeAgentUpgradeApply, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var p wsproto.AgentUpgradeApplyPayload
		if err := f.DecodePayload(&p); err != nil {
			return nil, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid agent.upgrade.apply payload")
		}
		ack, _ := a.Upgrade.Apply(ctx, p)
		a.wakeMetricsLoop()
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, ack)
		return &rep, err
	})

	a.Client.RegisterHandler(wsproto.TypeAgentUpgradeCancel, func(ctx context.Context, f wsproto.Frame) (*wsproto.Frame, error) {
		var p wsproto.AgentUpgradeCancelPayload
		_ = f.DecodePayload(&p)
		ack := a.Upgrade.Cancel(p.Reason)
		a.wakeMetricsLoop()
		rep, err := wsproto.NewReply(f.Type, f.RequestID, 0, ack)
		return &rep, err
	})
}

func (a *AgentRuntime) wakeMetricsLoop() {
	if a.metricsWake == nil {
		return
	}
	select {
	case a.metricsWake <- struct{}{}:
	default:
	}
}

// StartBackgroundLoops starts all periodic collectors, expiry kicks, cert watch,
// firewall tamper self-heal, traffic ledger sampling, and GC free-memory loops.
func (a *AgentRuntime) StartBackgroundLoops(ctx context.Context) {
	// Layer-2 post-upgrade boot watchdog (reverts .bak if WSS cannot connect in 30s).
	if a.Upgrade != nil {
		a.Upgrade.StartBootVerifier(ctx)
	}

	// Restore last known good proxy snapshot on boot if available.
	_ = a.Proxy.RestoreLastGoodSnapshot(ctx)

	a.Proxy.Interceptor().StartExpiryLoop(ctx)
	a.Proxy.Certs().StartWatchLoop(ctx)
	a.Proxy.Geo().StartRefreshLoop(ctx)
	a.Firewall.StartSelfHealLoop(ctx)
	a.LogWatcher.StartCursorFlushLoop(ctx)
	agentrt.StartFreeOSMemoryLoop(ctx, agentrt.DefaultFreeOSMemInterval)

	// 2-second L7 protection log tail loop feeding hits into protection.Manager.RecordHit.
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, hit := range a.LogWatcher.TailAllOnce() {
					a.Protection.RecordHit(ctx, hit)
				}
			}
		}
	}()

	a.Ledger.Start(ctx, func() (uint64, uint64) {
		allow, deny := a.Collector.NICFilters()
		return probe.ReadHostNetBytes(allow, deny)
	})

	// Prime CPU/network baseline counters so the first heartbeat reports real deltas.
	_ = a.Collector.Collect(ctx)

	// Send an immediate metrics.system heartbeat as soon as WSS connects/reconnects.
	a.Client.OnConnect(func(connCtx context.Context) {
		a.Logger.Info("agent wss connected to panel")
		if a.Upgrade != nil {
			a.Upgrade.NotifyPanelConnected()
		}
		metrics := a.Collector.Collect(connCtx)
		_ = a.Client.Enqueue(wsproto.TypeMetricsSystem, metrics)
	})

	// Public IP refresh loop (immediately + every 5 minutes) unless disabled.
	if !a.DisablePublicIPProbe {
		go func() {
			a.Collector.RefreshPublicIPs(ctx)
			ticker := time.NewTicker(5 * time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					a.Collector.RefreshPublicIPs(ctx)
				}
			}
		}()
	}

	// Adaptive metrics.system reporting loop.
	go func() {
		for {
			interval := a.Collector.CurrentInterval()
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-a.metricsWake:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				if a.Client.IsConnected() && a.Collector.IntervalMode() == wsproto.IntervalModeFast {
					metrics := a.Collector.Collect(ctx)
					_ = a.Client.Enqueue(wsproto.TypeMetricsSystem, metrics)
				}
			case <-timer.C:
				if a.Client.IsConnected() {
					metrics := a.Collector.Collect(ctx)
					_ = a.Client.Enqueue(wsproto.TypeMetricsSystem, metrics)
				}
			}
		}
	}()

	// 15-second proxy usage flush loop (persists pending-usage.json before enqueueing).
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				batch := a.Proxy.Interceptor().FlushUsageBatch()
				if len(batch.Records) > 0 || len(batch.TopDomains) > 0 || len(batch.OnlineIPs) > 0 {
					_ = a.Client.EnqueueUsage(batch)
				}
			}
		}
	}()
}

// Shutdown cleanly stops decoy servers, proxy cores, and flushes atomic state files.
func (a *AgentRuntime) Shutdown(ctx context.Context) {
	_ = a.Decoy.Stop()
	a.Proxy.Stop(ctx)
	_ = a.Ledger.Persist()
	_ = a.LogWatcher.FlushCursors()
}

func buildPanelConnectivityProbe(wsEndpoint, bearer string, tlsCfg *tls.Config) firewall.ConnectivityProbe {
	httpURL := strings.Replace(wsEndpoint, "wss://", "https://", 1)
	httpURL = strings.Replace(httpURL, "ws://", "http://", 1)
	if idx := strings.Index(httpURL, "/api/agent/ws"); idx > 0 {
		httpURL = httpURL[:idx] + "/api/v1/health"
	}
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   1500 * time.Millisecond,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 1500 * time.Millisecond,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     30 * time.Second,
	}
	if tlsCfg != nil {
		tr.TLSClientConfig = tlsCfg.Clone()
	}
	client := &http.Client{
		Timeout:   2500 * time.Millisecond,
		Transport: tr,
	}
	return func(ctx context.Context) error {
		if httpURL == "" {
			return nil
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, httpURL, nil)
		if err != nil {
			return err
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		return nil
	}
}

func main() {
	var (
		endpoint             = flag.String("endpoint", os.Getenv("LITE_AGENT_ENDPOINT"), "Panel WSS endpoint (e.g. wss://panel.example.com/api/agent/ws)")
		token                = flag.String("token", os.Getenv("LITE_AGENT_TOKEN"), "Agent Bearer token")
		dataDir              = flag.String("data-dir", firstEnv(agentrt.DefaultDataDir, "LITE_AGENT_DATA_DIR", "AGENT_DATA_DIR"), "Agent state directory")
		caCert               = flag.String("ca-cert", os.Getenv("LITE_AGENT_CA_CERT"), "PEM CA certificate path for verifying Panel TLS")
		tlsServerName        = flag.String("tls-server-name", os.Getenv("LITE_AGENT_TLS_SERVER_NAME"), "TLS SNI/ServerName override when connecting to Panel")
		insecureTLS          = flag.Bool("insecure-tls", envBool("LITE_AGENT_INSECURE_TLS"), "Skip TLS verification when connecting to Panel")
		allowInsecureWS      = flag.Bool("allow-insecure-ws", envBool("LITE_AGENT_ALLOW_INSECURE_WS"), "Allow unencrypted ws:// endpoint (local tests only)")
		disablePublicIPProbe = flag.Bool("disable-public-ip-probe", envBool("LITE_AGENT_DISABLE_PUBLIC_IP_PROBE"), "Disable outbound public IP probing")
		showVersion          = flag.Bool("version", false, "Print version and exit")
		printSystemd         = flag.Bool("print-systemd", false, "Print hardened non-root systemd unit and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("lite-agent %s\n", currentAgentVersion())
		return
	}
	if *printSystemd {
		fmt.Print(install.RenderSystemdUnit(install.Params{
			Endpoint:    *endpoint,
			Token:       *token,
			DataDir:     *dataDir,
			InsecureTLS: *insecureTLS,
		}))
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if *endpoint == "" || *token == "" {
		logger.Error("both --endpoint and --token (or LITE_AGENT_ENDPOINT/LITE_AGENT_TOKEN) are required")
		os.Exit(2)
	}
	if err := wsclient.ValidateEndpoint(*endpoint, *allowInsecureWS); err != nil {
		logger.Error("invalid agent endpoint", "err", err)
		os.Exit(2)
	}

	// Apply low-memory GC=50 and Linux PR_SET_THP_DISABLE immediately on startup.
	probeInit := probe.NewCollector(probe.Config{AgentVersion: currentAgentVersion()})
	initSnap := probeInit.Collect(context.Background())
	agentrt.ApplyMemoryGuard(agentrt.MemGuardConfig{
		GOGC:      agentrt.DefaultGOGC,
		HostMemMB: initSnap.MemTotal / (1024 * 1024),
		Logger:    logger,
	})

	rt, err := NewAgentRuntime(wsclient.Config{
		Endpoint:           *endpoint,
		BearerToken:        *token,
		CFAccessClientID:   os.Getenv("CF_ACCESS_CLIENT_ID"),
		CFAccessSecret:     os.Getenv("CF_ACCESS_CLIENT_SECRET"),
		CACertPath:         *caCert,
		TLSServerName:      *tlsServerName,
		InsecureSkipVerify: *insecureTLS,
		AllowInsecureWS:    *allowInsecureWS,
		Logger:             logger,
	}, *dataDir)
	if err != nil {
		logger.Error("failed initializing agent runtime", "err", err)
		os.Exit(1)
	}
	rt.DisablePublicIPProbe = *disablePublicIPProbe

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger.Info("lite-agent starting (non-root sandbox ready)",
		"version", currentAgentVersion(),
		"data_dir", rt.Layout.Root,
		"sing_box", rt.Proxy.SingVersion(),
		"xray", rt.Proxy.XrayVersion(),
	)

	rt.StartBackgroundLoops(ctx)
	err = rt.Client.Run(ctx)
	rt.Shutdown(context.Background())
	if err != nil && err != context.Canceled {
		logger.Error("lite-agent stopped with error", "err", err)
		os.Exit(1)
	}
}

func firstEnv(fallback string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return fallback
}

func envBool(k string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(k)))
	return v == "1" || v == "true" || v == "yes"
}
