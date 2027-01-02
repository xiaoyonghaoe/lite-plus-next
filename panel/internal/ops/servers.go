package ops

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/audit"
	"github.com/lite-plus/lite-plus-next/panel/internal/auth"
	"github.com/lite-plus/lite-plus-next/panel/internal/billing"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/buildinfo"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/netguard"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	AgentTokenLength     = 22
	TokenRotationGrace   = 24 * time.Hour
	DefaultSSHPort       = 22
	DefaultTrafficType   = TrafficModeSum
	DefaultResetDay      = 1
	DefaultDialStack     = "ipv4"
)

var (
	bandwidthRe    = regexp.MustCompile(`(?i)^\s*(\d+(?:\.\d+)?)\s*(k|kb|kbps|m|mb|mbps|g|gb|gbps|t|tb|tbps)\s*$`)
	validDialStack = map[string]struct{}{
		"dual": {}, "ipv4": {}, "ipv6": {}, "prefer_ipv4": {}, "prefer_ipv6": {},
	}
)

// ServerLatencySample summarizes the most recent probe result for one monitor target on a server.
type ServerLatencySample struct {
	TargetID   string  `json:"target_id"`
	TargetName string  `json:"target_name"`
	AvgRTTMs   float64 `json:"avg_rtt_ms"`
	LossPct    float64 `json:"loss_pct"`
	UpdatedAt  string  `json:"updated_at"`
}

// Server is the API representation of a managed VPS node (STRICTLY NO server groups).
type Server struct {
	UUID                   string                `json:"uuid"`
	Name                   string                `json:"name"`
	Tags                   string                `json:"tags"`
	Weight                 int                   `json:"weight"`
	Region                 string                `json:"region"`
	RegionOverride         string                `json:"region_override"`
	EffectiveRegion        string                `json:"effective_region"`
	PublicRemark           string                `json:"public_remark"`
	PrivateRemark          string                `json:"private_remark"`
	Hidden                 bool                  `json:"hidden"`
	BandwidthText          string                `json:"bandwidth_text"`
	IPv4                   string                `json:"ipv4"`
	IPv6                   string                `json:"ipv6"`
	DialStack              string                `json:"dial_stack"`
	SSHPort                int                   `json:"ssh_port"`
	SSHWhitelistEnabled    bool                  `json:"ssh_whitelist_enabled"` // ALWAYS defaults to false!
	TrafficLimitBytes      int64                 `json:"traffic_limit_bytes"`
	TrafficLimitType       string                `json:"traffic_limit_type"`
	TrafficResetDay        int                   `json:"traffic_reset_day"`
	TrafficResetTime       string                `json:"traffic_reset_time,omitempty"`
	TrafficResetTZ         string                `json:"traffic_reset_tz,omitempty"`
	BillingPriceMicros     int64                 `json:"billing_price_micros"`
	BillingCurrency        string                `json:"billing_currency"`
	BillingCycleDays       int                   `json:"billing_cycle_days"`
	BillingExpiredAt       *string               `json:"billing_expired_at,omitempty"`
	AutoRenewal            bool                  `json:"auto_renewal"`
	Online                 bool                  `json:"online"`
	LastSeenAt             *string               `json:"last_seen_at,omitempty"`
	TokenGraceExpiresAt    *string               `json:"token_grace_expires_at,omitempty"`
	Capabilities           wsproto.AgentCaps     `json:"capabilities"`
	CreatedAt              string                `json:"created_at"`
	UpdatedAt              string                `json:"updated_at"`

	// Live system telemetry & cycle traffic (populated from in-memory telemetry & daily ledgers)
	CPUPct         float64               `json:"cpu_pct"`
	MemPct         float64               `json:"mem_pct"`
	MemUsedBytes   uint64                `json:"mem_used_bytes"`
	MemTotalBytes  uint64                `json:"mem_total_bytes"`
	DiskPct        float64               `json:"disk_pct"`
	DiskUsedBytes  uint64                `json:"disk_used_bytes"`
	DiskTotalBytes uint64                `json:"disk_total_bytes"`
	Load1          float64               `json:"load_1"`
	Load5          float64               `json:"load_5"`
	Load15         float64               `json:"load_15"`
	NetUpBPS       uint64                `json:"net_up_bps"`
	NetDownBPS     uint64                `json:"net_down_bps"`
	NetInTotal     uint64                `json:"net_in_total"`
	NetOutTotal    uint64                `json:"net_out_total"`
	MonthUsedBytes int64                 `json:"month_used_bytes"`
	OS             string                `json:"os,omitempty"`
	Arch           string                `json:"arch,omitempty"`
	CPUCores       int                   `json:"cpu_cores,omitempty"`
	CPUModel       string                `json:"cpu_model,omitempty"`
	UptimeSec      uint64                `json:"uptime_sec,omitempty"`
	TCPConns       int                   `json:"tcp_conns,omitempty"`
	UDPConns       int                   `json:"udp_conns,omitempty"`
	Processes      int                   `json:"processes,omitempty"`
	AgentVersion             string                `json:"agent_version,omitempty"`
	PanelVersion             string                `json:"panel_version,omitempty"`
	UpgradeAvailable         bool                  `json:"upgrade_available"`
	UpgradeMode              string                `json:"upgrade_mode"`
	UpgradeAutoStage         bool                  `json:"upgrade_auto_stage"`
	UpgradeIdleSeconds       int                   `json:"upgrade_idle_seconds"`
	UpgradeWindowStart       string                `json:"upgrade_window_start"`
	UpgradeWindowEnd         string                `json:"upgrade_window_end"`
	UpgradeTimezone          string                `json:"upgrade_timezone"`
	UpgradeStatus            string                `json:"upgrade_status"`
	UpgradeStagedVersion     string                `json:"upgrade_staged_version,omitempty"`
	UpgradeError             string                `json:"upgrade_error,omitempty"`
	UpgradeRolledBackVersion string                `json:"upgrade_rolled_back_version,omitempty"`
	HasUpgradeBackup         bool                  `json:"has_upgrade_backup"`
	ActiveProxyConns         *int                  `json:"active_proxy_conns,omitempty"`
	IdleSeconds              *int                  `json:"idle_seconds,omitempty"`
	AvgLatencyMs             float64               `json:"avg_latency_ms,omitempty"`
	Latencies                []ServerLatencySample `json:"latencies,omitempty"`
}

// CreateServerRequest creates a new managed server.
// Note: SSHWhitelistEnabled defaults to false (0) per hard product-subtraction red line.
type CreateServerRequest struct {
	Name                   string  `json:"name"`
	Tags                   string  `json:"tags,omitempty"`
	Weight                 *int    `json:"weight,omitempty"`
	Region                 string  `json:"region,omitempty"`
	RegionOverride         string  `json:"region_override,omitempty"`
	AutoOrderByRegion      *bool   `json:"auto_order_by_region,omitempty"`
	PublicRemark           string  `json:"public_remark,omitempty"`
	PrivateRemark          string  `json:"private_remark,omitempty"`
	Hidden                 bool    `json:"hidden,omitempty"`
	BandwidthText          string  `json:"bandwidth_text,omitempty"`
	IPv4                   string  `json:"ipv4,omitempty"`
	IPv6                   string  `json:"ipv6,omitempty"`
	DialStack              string  `json:"dial_stack,omitempty"`
	SSHPort                int     `json:"ssh_port,omitempty"`
	TrafficLimitBytes      int64   `json:"traffic_limit_bytes,omitempty"`
	TrafficLimitType       string  `json:"traffic_limit_type,omitempty"`
	TrafficResetDay        *int    `json:"traffic_reset_day,omitempty"`
	TrafficResetTime       string  `json:"traffic_reset_time,omitempty"`
	TrafficResetTZ         string  `json:"traffic_reset_tz,omitempty"`
	BillingPriceMicros     int64   `json:"billing_price_micros,omitempty"`
	BillingCurrency        string  `json:"billing_currency,omitempty"`
	BillingCycleDays       *int    `json:"billing_cycle_days,omitempty"`
	BillingExpiredAt       *string `json:"billing_expired_at,omitempty"`
	AutoRenewal            bool    `json:"auto_renewal,omitempty"`
	UpgradeMode            string  `json:"upgrade_mode,omitempty"`
	UpgradeAutoStage       *bool   `json:"upgrade_auto_stage,omitempty"`
	UpgradeIdleSeconds     *int    `json:"upgrade_idle_seconds,omitempty"`
	UpgradeWindowStart     string  `json:"upgrade_window_start,omitempty"`
	UpgradeWindowEnd       string  `json:"upgrade_window_end,omitempty"`
	UpgradeTimezone        string  `json:"upgrade_timezone,omitempty"`
	DryRun                 bool    `json:"dry_run,omitempty"`
}

// CreateServerResult returns the created server plus its one-time plaintext 22-char Base62 agent token.
type CreateServerResult struct {
	Server     Server `json:"server"`
	AgentToken string `json:"agent_token"`
}

// UpdateServerRequest updates mutable server metadata, traffic policy, SSH port, and billing fields.
type UpdateServerRequest struct {
	Name               *string `json:"name,omitempty"`
	Tags               *string `json:"tags,omitempty"`
	Weight             *int    `json:"weight,omitempty"`
	Region             *string `json:"region,omitempty"`
	RegionOverride     *string `json:"region_override,omitempty"`
	PublicRemark       *string `json:"public_remark,omitempty"`
	PrivateRemark      *string `json:"private_remark,omitempty"`
	Hidden             *bool   `json:"hidden,omitempty"`
	BandwidthText      *string `json:"bandwidth_text,omitempty"`
	IPv4               *string `json:"ipv4,omitempty"`
	IPv6               *string `json:"ipv6,omitempty"`
	DialStack          *string `json:"dial_stack,omitempty"`
	SSHPort            *int    `json:"ssh_port,omitempty"`
	TrafficLimitBytes  *int64  `json:"traffic_limit_bytes,omitempty"`
	TrafficLimitType   *string `json:"traffic_limit_type,omitempty"`
	TrafficResetDay    *int    `json:"traffic_reset_day,omitempty"`
	TrafficResetTime   *string `json:"traffic_reset_time,omitempty"`
	TrafficResetTZ     *string `json:"traffic_reset_tz,omitempty"`
	BillingPriceMicros *int64  `json:"billing_price_micros,omitempty"`
	BillingCurrency    *string `json:"billing_currency,omitempty"`
	BillingCycleDays   *int    `json:"billing_cycle_days,omitempty"`
	BillingExpiredAt   *string `json:"billing_expired_at,omitempty"`
	AutoRenewal        *bool   `json:"auto_renewal,omitempty"`
	UpgradeMode        *string `json:"upgrade_mode,omitempty"`
	UpgradeAutoStage   *bool   `json:"upgrade_auto_stage,omitempty"`
	UpgradeIdleSeconds *int    `json:"upgrade_idle_seconds,omitempty"`
	UpgradeWindowStart *string `json:"upgrade_window_start,omitempty"`
	UpgradeWindowEnd   *string `json:"upgrade_window_end,omitempty"`
	UpgradeTimezone    *string `json:"upgrade_timezone,omitempty"`
	DryRun             bool    `json:"dry_run,omitempty"`
}

// RotateTokenResult returns the new one-time 22-char Base62 agent token and 24h grace expiry timestamp.
type RotateTokenResult struct {
	ServerUUID         string `json:"server_uuid"`
	AgentToken         string `json:"agent_token"`
	PreviousGraceUntil string `json:"previous_grace_until"`
	ReplacedGrace      bool   `json:"replaced_grace,omitempty"`
}

// ReorderServersRequest sets explicit server weights atomically.
type ReorderServersRequest struct {
	OrderedUUIDs []string `json:"ordered_uuids"`
}

// DeploymentConfig holds all 25 online deployment & runtime parameters (Spec 4.1).
type DeploymentConfig struct {
	// Install-time parameters (12)
	Platform         string `json:"platform"`           // 1: linux | windows | macos | docker
	IgnoreCert       bool   `json:"ignore_cert"`        // 2
	IPFromNIC        bool   `json:"ip_from_nic"`        // 3
	GitHubProxy      string `json:"github_proxy"`       // 4
	InstallDir       string `json:"install_dir"`        // 5 (default /opt/lite-plus-agent)
	ServiceName      string `json:"service_name"`       // 6 (default lite-plus-agent)
	RunUser          string `json:"run_user"`           // 7 (default lite-agent)
	CFAccessClientID string `json:"cf_access_client_id"`// 8
	CFAccessSecret   string `json:"cf_access_secret"`   // 9
	DisableTuning    bool   `json:"disable_tuning"`     // 10
	EnableSwap       bool   `json:"enable_swap"`        // 11
	CustomPanelURL   string `json:"custom_panel_url"`   // 12

	// Runtime parameters (13)
	ReportIntervalSec  int      `json:"report_interval_sec"`  // 13: 1..3600 (default 10)
	FastIntervalSec    int      `json:"fast_interval_sec"`    // 14: 1..10 (default 2)
	MemIncludeCache    bool     `json:"mem_include_cache"`    // 15
	EnableGPU          bool     `json:"enable_gpu"`           // 16
	NICAllowlist       []string `json:"nic_allowlist"`        // 17
	NICDenylist        []string `json:"nic_denylist"`         // 18
	MountAllowlist     []string `json:"mount_allowlist"`      // 19
	TrafficResetDay    int      `json:"traffic_reset_day"`    // 20: 0..31
	TrafficResetTime   string   `json:"traffic_reset_time"`   // 21: HH:MM:SS (default 00:00:00)
	TrafficResetTZ     string   `json:"traffic_reset_tz"`     // 22: e.g. Asia/Shanghai
	EnablePing         bool     `json:"enable_ping"`          // 23
	EnableTraceroute   bool     `json:"enable_traceroute"`    // 24
	GoMemLimitMB       int      `json:"go_mem_limit_mb"`      // 25: 0 = auto
}

// DeploymentProfile is the persisted server_deployment_profiles view.
type DeploymentProfile struct {
	ServerUUID  string           `json:"server_uuid"`
	Revision    int64            `json:"revision"`
	Platform    string           `json:"platform"`
	Config      DeploymentConfig `json:"config"`
	ApplyStatus string           `json:"apply_status"`
	UpdatedAt   string           `json:"updated_at"`
}

// InstallCommandsResult holds ready-to-run non-root install commands for all 4 platforms
// plus an optional in-place migration/upgrade command for legacy Linux nodes.
type InstallCommandsResult struct {
	ServerUUID     string            `json:"server_uuid"`
	Commands       map[string]string `json:"commands"` // strictly 4 platforms: linux, windows, macos, docker
	UpgradeCommand string            `json:"upgrade_command,omitempty"`
}

// NormalizeBandwidth normalizes strings like "100Mbps" -> "100 Mbps", "1gbps" -> "1 Gbps".
func NormalizeBandwidth(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	m := bandwidthRe.FindStringSubmatch(trimmed)
	if len(m) != 3 {
		return trimmed
	}
	num := m[1]
	unit := strings.ToLower(m[2])
	switch unit {
	case "k", "kb", "kbps":
		return num + " Kbps"
	case "m", "mb", "mbps":
		return num + " Mbps"
	case "g", "gb", "gbps":
		return num + " Gbps"
	case "t", "tb", "tbps":
		return num + " Tbps"
	default:
		return trimmed
	}
}

// NormalizeTags cleans semicolon-separated tags (deduplicated, trimmed).
func NormalizeTags(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	parts := strings.Split(raw, ";")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		t := strings.TrimSpace(p)
		if t == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return strings.Join(out, ";")
}

func defaultDeploymentConfig(resetDay int) DeploymentConfig {
	return DeploymentConfig{
		Platform:          "linux",
		InstallDir:        "/opt/lite-plus-agent",
		ServiceName:       "lite-plus-agent",
		RunUser:           "lite-agent",
		EnableSwap:        true,
		ReportIntervalSec: 10,
		FastIntervalSec:   2,
		TrafficResetDay:   resetDay,
		TrafficResetTime:  "00:00:00",
		TrafficResetTZ:    "Asia/Shanghai",
		EnablePing:        true,
		EnableTraceroute:  true,
	}
}

// CreateServer creates a server with UUIDv4 + 22-char Base62 HMAC token, ssh_whitelist_enabled=false,
// default deployment profile, region auto-insert ordering, and auto-mount onto default_on/apply_to_new targets & alerts.
func (s *Service) CreateServer(ctx context.Context, req CreateServerRequest) (*CreateServerResult, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 100 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "server name must be 1..100 characters").WithField("name")
	}

	sshPort := req.SSHPort
	if sshPort == 0 {
		sshPort = DefaultSSHPort
	}
	if sshPort < 1 || sshPort > 65535 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "ssh_port must be 1..65535").WithField("ssh_port")
	}

	dialStack := strings.TrimSpace(req.DialStack)
	if dialStack == "" {
		dialStack = DefaultDialStack
	}
	if _, ok := validDialStack[dialStack]; !ok {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid dial_stack").
			WithField("dial_stack").
			WithAllowedValues("dual", "ipv4", "ipv6", "prefer_ipv4", "prefer_ipv6")
	}

	trafficType := strings.TrimSpace(req.TrafficLimitType)
	if trafficType == "" {
		trafficType = DefaultTrafficType
	}
	if !IsValidTrafficMode(trafficType) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid traffic_limit_type").
			WithField("traffic_limit_type").
			WithAllowedValues(ValidTrafficModes()...)
	}
	if req.TrafficLimitBytes < 0 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "traffic_limit_bytes must be >= 0").WithField("traffic_limit_bytes")
	}

	resetDay := DefaultResetDay
	if req.TrafficResetDay != nil {
		resetDay = *req.TrafficResetDay
	}
	if resetDay < 0 || resetDay > 31 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "traffic_reset_day must be 0..31").WithField("traffic_reset_day")
	}

	cycleDays := 30
	if req.BillingCycleDays != nil {
		cycleDays = *req.BillingCycleDays
	}
	if cycleDays < 0 || req.BillingPriceMicros < 0 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "billing values must be >= 0")
	}

	var expSQL sql.NullString
	var expPtr *string
	if req.BillingExpiredAt != nil && strings.TrimSpace(*req.BillingExpiredAt) != "" {
		t, err := db.ParseUTC(strings.TrimSpace(*req.BillingExpiredAt))
		if err != nil {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "billing_expired_at must be valid RFC3339 UTC").WithField("billing_expired_at")
		}
		f := db.FormatUTC(t)
		expSQL = sql.NullString{String: f, Valid: true}
		expPtr = &f
	}

	srvUUID, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	rawToken, err := crypto.RandomBase62(AgentTokenLength)
	if err != nil {
		return nil, err
	}
	tokenHash, err := s.keys.HMACToken(crypto.PurposeAgentTokenHMAC, rawToken)
	if err != nil {
		return nil, err
	}

	region := strings.TrimSpace(req.Region)
	regionOverride := strings.TrimSpace(req.RegionOverride)
	effRegion := effectiveRegion(region, regionOverride)
	currency := billing.NormalizeCurrency(req.BillingCurrency)
	bw := NormalizeBandwidth(req.BandwidthText)
	tags := NormalizeTags(req.Tags)

	nowStr := db.FormatUTC(s.now().UTC())

	upgradeMode := strings.ToLower(strings.TrimSpace(req.UpgradeMode))
	if upgradeMode == "" {
		upgradeMode = UpgradeModeManual
	}
	if !IsValidUpgradeMode(upgradeMode) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid upgrade_mode").
			WithField("upgrade_mode").
			WithAllowedValues(ValidUpgradeModes()...)
	}
	upgradeAutoStage := true
	if req.UpgradeAutoStage != nil {
		upgradeAutoStage = *req.UpgradeAutoStage
	}
	upgradeIdleSec := DefaultUpgradeIdleSeconds
	if req.UpgradeIdleSeconds != nil {
		upgradeIdleSec = *req.UpgradeIdleSeconds
	}
	if upgradeIdleSec < 30 || upgradeIdleSec > 3600 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "upgrade_idle_seconds must be 30..3600").WithField("upgrade_idle_seconds")
	}
	upgradeWinStart := strings.TrimSpace(req.UpgradeWindowStart)
	if upgradeWinStart == "" {
		upgradeWinStart = DefaultUpgradeWindowStart
	}
	if !isValidHHMM(upgradeWinStart) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "upgrade_window_start must be HH:MM").WithField("upgrade_window_start")
	}
	upgradeWinEnd := strings.TrimSpace(req.UpgradeWindowEnd)
	if upgradeWinEnd == "" {
		upgradeWinEnd = DefaultUpgradeWindowEnd
	}
	if !isValidHHMM(upgradeWinEnd) {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "upgrade_window_end must be HH:MM").WithField("upgrade_window_end")
	}
	upgradeTZ := strings.TrimSpace(req.UpgradeTimezone)
	if upgradeTZ == "" {
		upgradeTZ = DefaultUpgradeTimezone
	}
	if _, tzErr := time.LoadLocation(upgradeTZ); tzErr != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid upgrade_timezone (must be valid IANA timezone)").WithField("upgrade_timezone")
	}

	weight := 0
	if req.Weight != nil {
		weight = *req.Weight
	} else {
		autoOrder := s.isAutoOrderByRegionEnabled(ctx)
		if req.AutoOrderByRegion != nil {
			autoOrder = *req.AutoOrderByRegion
		}
		weight, err = s.computeInsertWeight(ctx, effRegion, autoOrder)
		if err != nil {
			return nil, err
		}
	}

	ipv4, err := validateServerIPField(req.IPv4, true, "ipv4")
	if err != nil {
		return nil, err
	}
	ipv6, err := validateServerIPField(req.IPv6, false, "ipv6")
	if err != nil {
		return nil, err
	}

	srv := Server{
		UUID:                srvUUID,
		Name:                name,
		Tags:                tags,
		Weight:              weight,
		Region:              region,
		RegionOverride:      regionOverride,
		EffectiveRegion:     effRegion,
		PublicRemark:        strings.TrimSpace(req.PublicRemark),
		PrivateRemark:       strings.TrimSpace(req.PrivateRemark),
		Hidden:              req.Hidden,
		BandwidthText:       bw,
		IPv4:                ipv4,
		IPv6:                ipv6,
		DialStack:           dialStack,
		SSHPort:             sshPort,
		SSHWhitelistEnabled: false, // Hard spec red-line: ALWAYS false on newly created servers!
		TrafficLimitBytes:   req.TrafficLimitBytes,
		TrafficLimitType:    trafficType,
		TrafficResetDay:     resetDay,
		BillingPriceMicros:  req.BillingPriceMicros,
		BillingCurrency:     currency,
		BillingCycleDays:    cycleDays,
		BillingExpiredAt:    expPtr,
		AutoRenewal:         req.AutoRenewal,
		Online:              false,
		PanelVersion:        s.PanelVersion(),
		UpgradeMode:         upgradeMode,
		UpgradeAutoStage:    upgradeAutoStage,
		UpgradeIdleSeconds:  upgradeIdleSec,
		UpgradeWindowStart:  upgradeWinStart,
		UpgradeWindowEnd:    upgradeWinEnd,
		UpgradeTimezone:     upgradeTZ,
		UpgradeStatus:       "idle",
		CreatedAt:           nowStr,
		UpdatedAt:           nowStr,
	}

	if req.DryRun {
		return &CreateServerResult{Server: srv, AgentToken: "(dry-run)"}, nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// If region-based insertion chose an intermediate weight, shift subsequent rows +1.
	if req.Weight == nil {
		if _, err := tx.ExecContext(ctx, `UPDATE servers SET weight = weight + 1 WHERE weight >= ?`, weight); err != nil {
			return nil, err
		}
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO servers (
			uuid, name, token_hash, tags, weight, region, region_override,
			public_remark, private_remark, hidden, bandwidth_text, ipv4, ipv6,
			dial_stack, ssh_port, ssh_whitelist_enabled,
			traffic_limit_bytes, traffic_limit_type, traffic_reset_day,
			billing_price_micros, billing_currency, billing_cycle_days, billing_expired_at,
			auto_renewal, online, capabilities_json,
			upgrade_mode, upgrade_auto_stage, upgrade_idle_seconds,
			upgrade_window_start, upgrade_window_end, upgrade_timezone,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, 0, '{}', ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		srv.UUID, srv.Name, tokenHash, srv.Tags, srv.Weight, srv.Region, srv.RegionOverride,
		srv.PublicRemark, srv.PrivateRemark, boolToInt(srv.Hidden), srv.BandwidthText, srv.IPv4, srv.IPv6,
		srv.DialStack, srv.SSHPort,
		srv.TrafficLimitBytes, srv.TrafficLimitType, srv.TrafficResetDay,
		srv.BillingPriceMicros, srv.BillingCurrency, srv.BillingCycleDays, expSQL,
		boolToInt(srv.AutoRenewal),
		srv.UpgradeMode, boolToInt(srv.UpgradeAutoStage), srv.UpgradeIdleSeconds,
		srv.UpgradeWindowStart, srv.UpgradeWindowEnd, srv.UpgradeTimezone,
		nowStr, nowStr,
	); err != nil {
		return nil, fmt.Errorf("insert server: %w", err)
	}

	// Create default deployment profile (applying requested reset time / timezone if provided).
	depCfg := defaultDeploymentConfig(resetDay)
	if strings.TrimSpace(req.TrafficResetTime) != "" {
		depCfg.TrafficResetTime = strings.TrimSpace(req.TrafficResetTime)
	}
	if strings.TrimSpace(req.TrafficResetTZ) != "" {
		depCfg.TrafficResetTZ = strings.TrimSpace(req.TrafficResetTZ)
	}
	srv.TrafficResetTime = depCfg.TrafficResetTime
	srv.TrafficResetTZ = depCfg.TrafficResetTZ
	depJSON, _ := json.Marshal(depCfg)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO server_deployment_profiles(server_uuid, revision, platform, config_json, apply_status, updated_at)
		VALUES(?, 1, 'linux', ?, 'saved', ?)
	`, srv.UUID, string(depJSON), nowStr); err != nil {
		return nil, fmt.Errorf("insert default deployment profile: %w", err)
	}

	// Create default firewall node policy (all OFF).
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO firewall_node_policies(node_uuid, revision, default_deny_v4, default_deny_v6, block_ping_v4, block_ping_v6, updated_at)
		VALUES(?, 1, 0, 0, 0, 0, ?)
	`, srv.UUID, nowStr); err != nil {
		return nil, fmt.Errorf("insert default firewall policy: %w", err)
	}

	// Auto-mount onto all default_on=1 or apply_to_new=1 monitor targets.
	if _, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO monitor_bindings(target_id, node_uuid, check_cn_reachability, created_at)
		SELECT id, ?, 0, ? FROM monitor_targets WHERE default_on = 1 OR apply_to_new = 1
	`, srv.UUID, nowStr); err != nil {
		return nil, fmt.Errorf("auto-mount monitor targets: %w", err)
	}

	// Auto-mount onto alert_rules whose config_json has apply_to_new=true or default_on=true.
	if err := autoMountAlertRulesTx(ctx, tx, srv.UUID, nowStr); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	s.mu.Lock()
	delete(s.deletedNodes, srv.UUID)
	onSrvChanged := s.onServersChanged
	s.mu.Unlock()
	if onSrvChanged != nil {
		go func() {
			bgCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			onSrvChanged(bgCtx)
		}()
	}

	return &CreateServerResult{
		Server:     srv,
		AgentToken: rawToken,
	}, nil
}

// ListServers lists all servers ordered by (weight ASC, name ASC), with optional tag/region/search filters (NO server groups).
func (s *Service) ListServers(ctx context.Context, search, tag, region string) ([]Server, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT uuid, name, tags, weight, region, region_override,
		       public_remark, private_remark, hidden, bandwidth_text, ipv4, ipv6,
		       dial_stack, ssh_port, ssh_whitelist_enabled,
		       traffic_limit_bytes, traffic_limit_type, traffic_reset_day,
		       billing_price_micros, billing_currency, billing_cycle_days, billing_expired_at,
		       auto_renewal, online, last_seen_at, previous_token_expires_at,
		       capabilities_json,
		       agent_version, upgrade_mode, upgrade_auto_stage, upgrade_idle_seconds,
		       upgrade_window_start, upgrade_window_end, upgrade_timezone,
		       upgrade_status, upgrade_staged_version, upgrade_error,
		       upgrade_rolled_back_version, has_upgrade_backup,
		       created_at, updated_at
		FROM servers
		ORDER BY weight ASC, name ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list servers: %w", err)
	}
	defer rows.Close()

	qSearch := strings.ToLower(strings.TrimSpace(search))
	qTag := strings.TrimSpace(tag)
	qRegion := strings.ToUpper(strings.TrimSpace(region))

	out := make([]Server, 0)
	for rows.Next() {
		srv, err := scanServer(rows)
		if err != nil {
			return nil, err
		}
		if qSearch != "" {
			hay := strings.ToLower(srv.Name + " " + srv.Tags + " " + srv.PublicRemark + " " + srv.PrivateRemark + " " + srv.EffectiveRegion)
			if !strings.Contains(hay, qSearch) {
				continue
			}
		}
		if qTag != "" && !hasTag(srv.Tags, qTag) {
			continue
		}
		if qRegion != "" && strings.ToUpper(srv.EffectiveRegion) != qRegion {
			continue
		}
		out = append(out, srv)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Explicitly close rows before enrichment queries (SQLite uses MaxOpenConns=1).
	_ = rows.Close()
	s.enrichServersWithTelemetry(ctx, out)
	return out, nil
}

// GetServer retrieves a single server by UUID.
func (s *Service) GetServer(ctx context.Context, uuid string) (*Server, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT uuid, name, tags, weight, region, region_override,
		       public_remark, private_remark, hidden, bandwidth_text, ipv4, ipv6,
		       dial_stack, ssh_port, ssh_whitelist_enabled,
		       traffic_limit_bytes, traffic_limit_type, traffic_reset_day,
		       billing_price_micros, billing_currency, billing_cycle_days, billing_expired_at,
		       auto_renewal, online, last_seen_at, previous_token_expires_at,
		       capabilities_json,
		       agent_version, upgrade_mode, upgrade_auto_stage, upgrade_idle_seconds,
		       upgrade_window_start, upgrade_window_end, upgrade_timezone,
		       upgrade_status, upgrade_staged_version, upgrade_error,
		       upgrade_rolled_back_version, has_upgrade_backup,
		       created_at, updated_at
		FROM servers
		WHERE uuid = ?
	`, uuid)
	srv, err := scanServer(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, apierr.NotFound(apierr.CodeNotFound, "server not found")
	}
	if err != nil {
		return nil, err
	}
	one := []Server{srv}
	s.enrichServersWithTelemetry(ctx, one)
	return &one[0], nil
}

// UpdateServer updates a server and synchronizes ssh_port with firewall if changed.
func (s *Service) UpdateServer(ctx context.Context, uuid string, req UpdateServerRequest) (*Server, error) {
	cur, err := s.GetServer(ctx, uuid)
	if err != nil {
		return nil, err
	}

	sshPortChanged := false
	ipChanged := false
	trafficScheduleChanged := false
	if req.Name != nil {
		n := strings.TrimSpace(*req.Name)
		if n == "" || len(n) > 100 {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "server name must be 1..100 characters").WithField("name")
		}
		cur.Name = n
	}
	if req.Tags != nil {
		cur.Tags = NormalizeTags(*req.Tags)
	}
	if req.Weight != nil {
		cur.Weight = *req.Weight
	}
	if req.Region != nil {
		cur.Region = strings.TrimSpace(*req.Region)
	}
	if req.RegionOverride != nil {
		cur.RegionOverride = strings.TrimSpace(*req.RegionOverride)
	}
	cur.EffectiveRegion = effectiveRegion(cur.Region, cur.RegionOverride)
	if req.PublicRemark != nil {
		cur.PublicRemark = strings.TrimSpace(*req.PublicRemark)
	}
	if req.PrivateRemark != nil {
		cur.PrivateRemark = strings.TrimSpace(*req.PrivateRemark)
	}
	if req.Hidden != nil {
		cur.Hidden = *req.Hidden
	}
	if req.BandwidthText != nil {
		cur.BandwidthText = NormalizeBandwidth(*req.BandwidthText)
	}
	if req.IPv4 != nil {
		v, err := validateServerIPField(*req.IPv4, true, "ipv4")
		if err != nil {
			return nil, err
		}
		if v != cur.IPv4 {
			ipChanged = true
			cur.IPv4 = v
		}
	}
	if req.IPv6 != nil {
		v, err := validateServerIPField(*req.IPv6, false, "ipv6")
		if err != nil {
			return nil, err
		}
		if v != cur.IPv6 {
			ipChanged = true
			cur.IPv6 = v
		}
	}
	if req.DialStack != nil {
		ds := strings.TrimSpace(*req.DialStack)
		if _, ok := validDialStack[ds]; !ok {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid dial_stack").WithField("dial_stack")
		}
		cur.DialStack = ds
	}
	if req.SSHPort != nil {
		if *req.SSHPort < 1 || *req.SSHPort > 65535 {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "ssh_port must be 1..65535").WithField("ssh_port")
		}
		if *req.SSHPort != cur.SSHPort {
			sshPortChanged = true
			cur.SSHPort = *req.SSHPort
		}
	}
	if req.TrafficLimitBytes != nil {
		if *req.TrafficLimitBytes < 0 {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "traffic_limit_bytes must be >= 0").WithField("traffic_limit_bytes")
		}
		cur.TrafficLimitBytes = *req.TrafficLimitBytes
	}
	if req.TrafficLimitType != nil {
		if !IsValidTrafficMode(*req.TrafficLimitType) {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid traffic_limit_type").
				WithField("traffic_limit_type").
				WithAllowedValues(ValidTrafficModes()...)
		}
		cur.TrafficLimitType = *req.TrafficLimitType
	}
	if req.TrafficResetDay != nil {
		if *req.TrafficResetDay < 0 || *req.TrafficResetDay > 31 {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "traffic_reset_day must be 0..31").WithField("traffic_reset_day")
		}
		if *req.TrafficResetDay != cur.TrafficResetDay {
			trafficScheduleChanged = true
			cur.TrafficResetDay = *req.TrafficResetDay
		}
	}
	if req.TrafficResetTime != nil || req.TrafficResetTZ != nil {
		trafficScheduleChanged = true
	}
	if req.BillingPriceMicros != nil {
		if *req.BillingPriceMicros < 0 {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "billing_price_micros must be >= 0").WithField("billing_price_micros")
		}
		cur.BillingPriceMicros = *req.BillingPriceMicros
	}
	if req.BillingCurrency != nil {
		cur.BillingCurrency = billing.NormalizeCurrency(*req.BillingCurrency)
	}
	if req.BillingCycleDays != nil {
		if *req.BillingCycleDays < 0 {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "billing_cycle_days must be >= 0").WithField("billing_cycle_days")
		}
		cur.BillingCycleDays = *req.BillingCycleDays
	}
	var expSQL sql.NullString
	if req.BillingExpiredAt != nil {
		trimmed := strings.TrimSpace(*req.BillingExpiredAt)
		if trimmed == "" {
			cur.BillingExpiredAt = nil
		} else {
			t, parseErr := db.ParseUTC(trimmed)
			if parseErr != nil {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid billing_expired_at").WithField("billing_expired_at")
			}
			f := db.FormatUTC(t)
			cur.BillingExpiredAt = &f
		}
	}
	if cur.BillingExpiredAt != nil {
		expSQL = sql.NullString{String: *cur.BillingExpiredAt, Valid: true}
	}
	if req.AutoRenewal != nil {
		cur.AutoRenewal = *req.AutoRenewal
	}
	if req.UpgradeMode != nil {
		m := strings.ToLower(strings.TrimSpace(*req.UpgradeMode))
		if !IsValidUpgradeMode(m) {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid upgrade_mode").
				WithField("upgrade_mode").
				WithAllowedValues(ValidUpgradeModes()...)
		}
		cur.UpgradeMode = m
	}
	if req.UpgradeAutoStage != nil {
		cur.UpgradeAutoStage = *req.UpgradeAutoStage
	}
	if req.UpgradeIdleSeconds != nil {
		if *req.UpgradeIdleSeconds < 30 || *req.UpgradeIdleSeconds > 3600 {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "upgrade_idle_seconds must be 30..3600").WithField("upgrade_idle_seconds")
		}
		cur.UpgradeIdleSeconds = *req.UpgradeIdleSeconds
	}
	if req.UpgradeWindowStart != nil {
		w := strings.TrimSpace(*req.UpgradeWindowStart)
		if !isValidHHMM(w) {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "upgrade_window_start must be HH:MM").WithField("upgrade_window_start")
		}
		cur.UpgradeWindowStart = w
	}
	if req.UpgradeWindowEnd != nil {
		w := strings.TrimSpace(*req.UpgradeWindowEnd)
		if !isValidHHMM(w) {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "upgrade_window_end must be HH:MM").WithField("upgrade_window_end")
		}
		cur.UpgradeWindowEnd = w
	}
	if req.UpgradeTimezone != nil {
		tz := strings.TrimSpace(*req.UpgradeTimezone)
		if tz == "" {
			tz = DefaultUpgradeTimezone
		}
		if _, tzErr := time.LoadLocation(tz); tzErr != nil {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid upgrade_timezone (must be valid IANA timezone)").WithField("upgrade_timezone")
		}
		cur.UpgradeTimezone = tz
	}

	cur.UpdatedAt = db.FormatUTC(s.now().UTC())
	if req.DryRun {
		return cur, nil
	}

	if _, err := s.db.ExecContext(ctx, `
		UPDATE servers SET
			name = ?, tags = ?, weight = ?, region = ?, region_override = ?,
			public_remark = ?, private_remark = ?, hidden = ?, bandwidth_text = ?,
			ipv4 = ?, ipv6 = ?, dial_stack = ?, ssh_port = ?,
			traffic_limit_bytes = ?, traffic_limit_type = ?, traffic_reset_day = ?,
			billing_price_micros = ?, billing_currency = ?, billing_cycle_days = ?, billing_expired_at = ?,
			auto_renewal = ?,
			upgrade_mode = ?, upgrade_auto_stage = ?, upgrade_idle_seconds = ?,
			upgrade_window_start = ?, upgrade_window_end = ?, upgrade_timezone = ?,
			updated_at = ?
		WHERE uuid = ?
	`,
		cur.Name, cur.Tags, cur.Weight, cur.Region, cur.RegionOverride,
		cur.PublicRemark, cur.PrivateRemark, boolToInt(cur.Hidden), cur.BandwidthText,
		cur.IPv4, cur.IPv6, cur.DialStack, cur.SSHPort,
		cur.TrafficLimitBytes, cur.TrafficLimitType, cur.TrafficResetDay,
		cur.BillingPriceMicros, cur.BillingCurrency, cur.BillingCycleDays, expSQL,
		boolToInt(cur.AutoRenewal),
		cur.UpgradeMode, boolToInt(cur.UpgradeAutoStage), cur.UpgradeIdleSeconds,
		cur.UpgradeWindowStart, cur.UpgradeWindowEnd, cur.UpgradeTimezone,
		cur.UpdatedAt, uuid,
	); err != nil {
		return nil, fmt.Errorf("update server: %w", err)
	}

	if sshPortChanged {
		// Sync firewall SSH port rule to agent if connected (non-fatal if offline).
		_, _ = s.PushFirewallApply(ctx, uuid)
	}
	if trafficScheduleChanged {
		// Sync traffic reset schedule into deployment profile and push agent.config.apply.
		if prof, perr := s.GetDeploymentProfile(ctx, uuid); perr == nil {
			prof.Config.TrafficResetDay = cur.TrafficResetDay
			if req.TrafficResetTime != nil && strings.TrimSpace(*req.TrafficResetTime) != "" {
				prof.Config.TrafficResetTime = strings.TrimSpace(*req.TrafficResetTime)
			}
			if req.TrafficResetTZ != nil && strings.TrimSpace(*req.TrafficResetTZ) != "" {
				prof.Config.TrafficResetTZ = strings.TrimSpace(*req.TrafficResetTZ)
			}
			cur.TrafficResetTime = prof.Config.TrafficResetTime
			cur.TrafficResetTZ = prof.Config.TrafficResetTZ
			_, _ = s.UpdateDeploymentProfile(ctx, uuid, prof.Config)
			_, _ = s.ApplyDeploymentProfile(ctx, uuid)
		}
	}
	if ipChanged {
		s.mu.RLock()
		cb := s.onIPChanged
		s.mu.RUnlock()
		if cb != nil {
			cb(ctx, uuid)
		}
	}
	return cur, nil
}

// ReorderServers updates server weight values atomically based on ordered UUID list.
func (s *Service) ReorderServers(ctx context.Context, orderedUUIDs []string) error {
	if len(orderedUUIDs) == 0 {
		return apierr.BadRequest(apierr.CodeValidationFailed, "ordered_uuids must not be empty").WithField("ordered_uuids")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	nowStr := db.FormatUTC(s.now().UTC())
	for idx, u := range orderedUUIDs {
		if _, err := tx.ExecContext(ctx, `UPDATE servers SET weight = ?, updated_at = ? WHERE uuid = ?`, idx+1, nowStr, strings.TrimSpace(u)); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.mu.RLock()
	onSrvChanged := s.onServersChanged
	s.mu.RUnlock()
	if onSrvChanged != nil {
		go func() {
			bgCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			onSrvChanged(bgCtx)
		}()
	}
	return nil
}

// RotateServerToken performs zero-downtime 24h token rotation.
// Disallows a second rotation while an existing previous_token_expires_at grace window is still active.
// Note: ws.Hub.authenticateAgent automatically clears previous_token_hash on first successful auth with the new token.
func (s *Service) RotateServerToken(ctx context.Context, uuid string) (*RotateTokenResult, error) {
	return s.RotateServerTokenWithOptions(ctx, uuid, false)
}

// RotateServerTokenWithOptions performs zero-downtime 24h token rotation inside a transaction.
// When force is true and a grace window is active, the previous grace token is replaced by the
// current primary token (immediately invalidating the earlier grace token) and ReplacedGrace is true.
func (s *Service) RotateServerTokenWithOptions(ctx context.Context, uuid string, force bool) (*RotateTokenResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var curHash, prevHash string
	var prevExp sql.NullString
	err = tx.QueryRowContext(ctx, `
		SELECT token_hash, previous_token_hash, previous_token_expires_at
		FROM servers
		WHERE uuid = ?
	`, uuid).Scan(&curHash, &prevHash, &prevExp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, apierr.NotFound(apierr.CodeNotFound, "server not found")
	}
	if err != nil {
		return nil, err
	}

	now := s.now().UTC()
	graceActive := false
	if prevHash != "" && prevExp.Valid && prevExp.String != "" {
		if expTime, parseErr := db.ParseUTC(prevExp.String); parseErr == nil && expTime.After(now) {
			graceActive = true
		}
	}
	if graceActive && !force {
		return nil, apierr.Conflict(apierr.CodeConflict, "token rotation is already in progress within the 24h grace period").
			WithSuggestion("if the newly issued token was lost before the agent reconnected, retry with force=true to reissue (this invalidates the earlier grace token immediately)")
	}

	newRawToken, err := crypto.RandomBase62(AgentTokenLength)
	if err != nil {
		return nil, err
	}
	newHash, err := s.keys.HMACToken(crypto.PurposeAgentTokenHMAC, newRawToken)
	if err != nil {
		return nil, err
	}

	graceUntil := db.FormatUTC(now.Add(TokenRotationGrace))
	nowStr := db.FormatUTC(now)
	updRes, err := tx.ExecContext(ctx, `
		UPDATE servers
		SET token_hash = ?, previous_token_hash = ?, previous_token_expires_at = ?, updated_at = ?
		WHERE uuid = ? AND token_hash = ?
	`, newHash, curHash, graceUntil, nowStr, uuid, curHash)
	if err != nil {
		return nil, fmt.Errorf("rotate server token: %w", err)
	}
	affected, err := updRes.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("rotate server token rows affected: %w", err)
	}
	if affected != 1 {
		return nil, apierr.Conflict(apierr.CodeConflict, "token rotation conflicted with a concurrent update").
			WithSuggestion("retry the rotation")
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return &RotateTokenResult{
		ServerUUID:         uuid,
		AgentToken:         newRawToken,
		PreviousGraceUntil: graceUntil,
		ReplacedGrace:      graceActive,
	}, nil
}

// DeleteServer executes full cascade server deletion while preserving billing_records
// (server_uuid -> NULL with server_name snapshot preserved for annual reconciliation).
func (s *Service) DeleteServer(ctx context.Context, uuid string) error {
	// 1. Block any further telemetry ingestion for this server immediately.
	s.mu.Lock()
	s.deletedNodes[uuid] = struct{}{}
	delete(s.telemetry, uuid)
	delete(s.trafficTrack, uuid)
	delete(s.offlineAlerts, uuid)
	for k := range s.loadAlerts {
		if strings.HasPrefix(k, uuid+":") {
			delete(s.loadAlerts, k)
		}
	}
	delete(s.trafficAlerts, uuid)
	for k := range s.pingLossAlerts {
		if strings.HasPrefix(k, uuid+":") {
			delete(s.pingLossAlerts, k)
		}
	}
	for k := range s.ewmaMachines {
		if strings.HasPrefix(k, uuid+":") {
			delete(s.ewmaMachines, k)
		}
	}
	for k := range s.reachability {
		if strings.HasPrefix(k, uuid+":") {
			delete(s.reachability, k)
		}
	}
	for k := range s.lastProbeAt {
		if strings.HasPrefix(k, uuid+":") {
			delete(s.lastProbeAt, k)
		}
	}
	delete(s.lastPruneAt, uuid)
	s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Ensure server_name snapshot is populated on billing_records before ON DELETE SET NULL triggers.
	var srvName string
	if err := tx.QueryRowContext(ctx, `SELECT name FROM servers WHERE uuid = ?`, uuid).Scan(&srvName); errors.Is(err, sql.ErrNoRows) {
		return apierr.NotFound(apierr.CodeNotFound, "server not found")
	} else if err != nil {
		return err
	}
	_, _ = tx.ExecContext(ctx, `
		UPDATE billing_records SET server_name = ? WHERE server_uuid = ? AND (server_name = '' OR server_name IS NULL)
	`, srvName, uuid)

	// Strip UUID from multi-server alert_rules config_json.
	if err := removeServerFromAlertRulesTx(ctx, tx, uuid, db.FormatUTC(s.now().UTC())); err != nil {
		return err
	}

	// Delete server row: FK CASCADE removes deployment profiles, traffic ledgers/calibrations,
	// monitor_bindings, return_route_states, firewall_node_policies/rules, ssh entries/grants,
	// protection configs/bans, inbounds/outbounds/routes; FK SET NULL preserves billing_records.
	res, err := tx.ExecContext(ctx, `DELETE FROM servers WHERE uuid = ?`, uuid)
	if err != nil {
		return fmt.Errorf("delete server: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return apierr.NotFound(apierr.CodeNotFound, "server not found")
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.mu.RLock()
	onSrvChanged := s.onServersChanged
	s.mu.RUnlock()
	if onSrvChanged != nil {
		go func() {
			bgCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			onSrvChanged(bgCtx)
		}()
	}
	return nil
}

// GetDeploymentProfile returns the server's 25-parameter deployment profile.
func (s *Service) GetDeploymentProfile(ctx context.Context, uuid string) (*DeploymentProfile, error) {
	srv, err := s.GetServer(ctx, uuid)
	if err != nil {
		return nil, err
	}
	var prof DeploymentProfile
	var cfgJSON string
	err = s.db.QueryRowContext(ctx, `
		SELECT server_uuid, revision, platform, config_json, apply_status, updated_at
		FROM server_deployment_profiles
		WHERE server_uuid = ?
	`, uuid).Scan(&prof.ServerUUID, &prof.Revision, &prof.Platform, &cfgJSON, &prof.ApplyStatus, &prof.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return &DeploymentProfile{
			ServerUUID:  uuid,
			Revision:    1,
			Platform:    "linux",
			Config:      defaultDeploymentConfig(srv.TrafficResetDay),
			ApplyStatus: "saved",
			UpdatedAt:   srv.UpdatedAt,
		}, nil
	}
	if err != nil {
		return nil, err
	}
	prof.Config = defaultDeploymentConfig(srv.TrafficResetDay)
	_ = json.Unmarshal([]byte(cfgJSON), &prof.Config)
	prof.Config.Platform = prof.Platform
	return &prof, nil
}

// UpdateDeploymentProfile validates, bumps revision, and saves the 25-parameter deployment profile.
func (s *Service) UpdateDeploymentProfile(ctx context.Context, uuid string, cfg DeploymentConfig) (*DeploymentProfile, error) {
	if _, err := s.GetServer(ctx, uuid); err != nil {
		return nil, err
	}
	platform := strings.ToLower(strings.TrimSpace(cfg.Platform))
	if platform == "" {
		platform = "linux"
	}
	switch platform {
	case "linux", "windows", "macos", "docker":
	default:
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid platform").
			WithField("platform").
			WithAllowedValues("linux", "windows", "macos", "docker")
	}
	cfg.Platform = platform

	if cfg.ReportIntervalSec == 0 {
		cfg.ReportIntervalSec = 10
	}
	if cfg.ReportIntervalSec < 1 || cfg.ReportIntervalSec > 3600 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "report_interval_sec must be 1..3600").WithField("report_interval_sec")
	}
	if cfg.FastIntervalSec == 0 {
		cfg.FastIntervalSec = 2
	}
	if cfg.FastIntervalSec < 1 || cfg.FastIntervalSec > 60 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "fast_interval_sec must be 1..60").WithField("fast_interval_sec")
	}
	if cfg.TrafficResetDay < 0 || cfg.TrafficResetDay > 31 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "traffic_reset_day must be 0..31").WithField("traffic_reset_day")
	}
	if cfg.InstallDir == "" {
		cfg.InstallDir = "/opt/lite-plus-agent"
	}
	if cfg.ServiceName == "" {
		cfg.ServiceName = "lite-plus-agent"
	}
	if cfg.RunUser == "" {
		cfg.RunUser = "lite-agent"
	}
	if cfg.TrafficResetTime == "" {
		cfg.TrafficResetTime = "00:00:00"
	}
	if cfg.TrafficResetTZ == "" {
		cfg.TrafficResetTZ = "Asia/Shanghai"
	}

	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	nowStr := db.FormatUTC(s.now().UTC())

	var rev int64
	err = s.db.QueryRowContext(ctx, `SELECT revision FROM server_deployment_profiles WHERE server_uuid = ?`, uuid).Scan(&rev)
	if errors.Is(err, sql.ErrNoRows) {
		rev = 1
		_, err = s.db.ExecContext(ctx, `
			INSERT INTO server_deployment_profiles(server_uuid, revision, platform, config_json, apply_status, updated_at)
			VALUES(?, ?, ?, ?, 'saved', ?)
		`, uuid, rev, platform, string(cfgBytes), nowStr)
	} else if err == nil {
		rev++
		_, err = s.db.ExecContext(ctx, `
			UPDATE server_deployment_profiles
			SET revision = ?, platform = ?, config_json = ?, apply_status = 'saved', updated_at = ?
			WHERE server_uuid = ?
		`, rev, platform, string(cfgBytes), nowStr, uuid)
	}
	if err != nil {
		return nil, fmt.Errorf("save deployment profile: %w", err)
	}

	// Keep servers.traffic_reset_day synchronized with deployment profile.
	_, _ = s.db.ExecContext(ctx, `UPDATE servers SET traffic_reset_day = ?, updated_at = ? WHERE uuid = ?`, cfg.TrafficResetDay, nowStr, uuid)

	return &DeploymentProfile{
		ServerUUID:  uuid,
		Revision:    rev,
		Platform:    platform,
		Config:      cfg,
		ApplyStatus: "saved",
		UpdatedAt:   nowStr,
	}, nil
}

// ApplyDeploymentProfile pushes agent.config.apply via WSS Hub and updates apply_status.
func (s *Service) ApplyDeploymentProfile(ctx context.Context, uuid string) (*DeploymentProfile, error) {
	prof, err := s.GetDeploymentProfile(ctx, uuid)
	if err != nil {
		return nil, err
	}
	nowStr := db.FormatUTC(s.now().UTC())
	if s.hub == nil {
		return prof, nil
	}

	payload := wsproto.AgentConfigApplyPayload{
		Revision:          prof.Revision,
		IntervalMode:      s.CurrentIntervalMode(),
		ReportIntervalSec: prof.Config.ReportIntervalSec,
		MemIncludeCache:   prof.Config.MemIncludeCache,
		EnableGPU:         prof.Config.EnableGPU,
		NICAllowlist:      prof.Config.NICAllowlist,
		NICDenylist:       prof.Config.NICDenylist,
		MountAllowlist:    prof.Config.MountAllowlist,
		TrafficResetDay:   prof.Config.TrafficResetDay,
		TrafficResetTime:  prof.Config.TrafficResetTime,
		TrafficResetTZ:    prof.Config.TrafficResetTZ,
	}

	_, _ = s.db.ExecContext(ctx, `UPDATE server_deployment_profiles SET apply_status = 'sent', updated_at = ? WHERE server_uuid = ?`, nowStr, uuid)
	_, rpcErr := s.hub.CallRPC(ctx, uuid, wsproto.TypeAgentConfigApply, payload)
	if rpcErr != nil {
		status := "failed"
		if apiErr, ok := rpcErr.(*apierr.Error); ok && apiErr.Code == apierr.CodeAgentOffline {
			status = "saved"
		}
		_, _ = s.db.ExecContext(ctx, `UPDATE server_deployment_profiles SET apply_status = ?, updated_at = ? WHERE server_uuid = ?`, status, db.FormatUTC(s.now().UTC()), uuid)
		prof.ApplyStatus = status
		return prof, rpcErr
	}

	_, _ = s.db.ExecContext(ctx, `UPDATE server_deployment_profiles SET apply_status = 'applied', updated_at = ? WHERE server_uuid = ?`, db.FormatUTC(s.now().UTC()), uuid)
	prof.ApplyStatus = "applied"
	return prof, nil
}

// GenerateInstallCommands produces 4-platform non-root install commands (linux/windows/macos/docker).
// All generated URLs strictly enforce https:// for script fetching and wss:// for agent WebSocket transport.
func (s *Service) GenerateInstallCommands(ctx context.Context, uuid string, rawTokenPlaceholder string) (*InstallCommandsResult, error) {
	return s.generateInstallCommandsWithHost(ctx, uuid, rawTokenPlaceholder, "")
}

func (s *Service) generateInstallCommandsWithHost(ctx context.Context, uuid string, rawTokenPlaceholder string, reqHost string) (*InstallCommandsResult, error) {
	prof, err := s.GetDeploymentProfile(ctx, uuid)
	if err != nil {
		return nil, err
	}
	rawPanelURL := s.resolveInstallPanelURL(ctx, prof.Config.CustomPanelURL, reqHost)
	httpsBase := enforceHTTPSPanelBase(rawPanelURL)
	wssEndpoint := enforceWSSAgentEndpoint(rawPanelURL)

	token := strings.TrimSpace(rawTokenPlaceholder)
	if token == "" {
		token = "<AGENT_TOKEN>"
	}
	ghPrefix := strings.TrimRight(strings.TrimSpace(prof.Config.GitHubProxy), "/")
	if strings.HasPrefix(strings.ToLower(ghPrefix), "http://") {
		ghPrefix = "https://" + ghPrefix[len("http://"):]
	}
	scriptBase := httpsBase
	if ghPrefix != "" {
		scriptBase = ghPrefix + "/" + strings.TrimLeft(httpsBase, "/")
	}

	var extraFlags []string
	curlFlags := "-fsSL"
	if prof.Config.IgnoreCert {
		extraFlags = append(extraFlags, "--ignore-cert")
		curlFlags = "-fsSLk"
	}
	if prof.Config.IPFromNIC {
		extraFlags = append(extraFlags, "--ip-from-nic")
	}
	if prof.Config.DisableTuning {
		extraFlags = append(extraFlags, "--no-tuning")
	}
	if prof.Config.CFAccessClientID != "" {
		extraFlags = append(extraFlags, "--cf-access-id="+prof.Config.CFAccessClientID)
	}
	flagsStr := ""
	if len(extraFlags) > 0 {
		flagsStr = " " + strings.Join(extraFlags, " ")
	}

	linuxCmd := fmt.Sprintf(
		"curl %s %s/install-agent.sh | sudo bash -s -- --panel %s --token %s --user %s --dir %s --service %s --caps CAP_NET_ADMIN,CAP_NET_RAW,CAP_NET_BIND_SERVICE%s",
		curlFlags, scriptBase, wssEndpoint, token, prof.Config.RunUser, prof.Config.InstallDir, prof.Config.ServiceName, flagsStr,
	)
	macosCmd := fmt.Sprintf(
		"curl %s %s/install-agent-macos.sh | bash -s -- --panel %s --token %s --dir %s%s",
		curlFlags, scriptBase, wssEndpoint, token, prof.Config.InstallDir, flagsStr,
	)
	windowsCmd := fmt.Sprintf(
		"powershell -NoProfile -ExecutionPolicy Bypass -Command \"iwr -useb %s/install-agent.ps1 | iex; Install-LiteAgent -Panel '%s' -Token '%s' -ServiceName '%s'\"",
		scriptBase, wssEndpoint, token, prof.Config.ServiceName,
	)
	dockerExtraEnv := ""
	if prof.Config.IgnoreCert {
		dockerExtraEnv = " -e LITE_AGENT_INSECURE_TLS=true"
	}
	dockerTag := buildinfo.TagVersion(s.PanelVersion())
	if dockerTag == "" {
		dockerTag = "v3.0.0"
	}
	dockerCmd := fmt.Sprintf(
		"docker run -d --name %s --restart unless-stopped --user 10001:10001 --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --cap-add NET_BIND_SERVICE -e LITE_AGENT_ENDPOINT=%s -e LITE_AGENT_TOKEN=%s%s -v %s:/opt/lite-plus-agent ghcr.io/xiaoyonghaoe/lite-plus-next-agent:%s",
		prof.Config.ServiceName, wssEndpoint, token, dockerExtraEnv, prof.Config.InstallDir, dockerTag,
	)
	upgradeCmd := fmt.Sprintf(
		"curl %s %s/install-agent.sh | sudo bash -s -- --upgrade --service %s --dir %s",
		curlFlags, scriptBase, prof.Config.ServiceName, prof.Config.InstallDir,
	)

	return &InstallCommandsResult{
		ServerUUID: uuid,
		Commands: map[string]string{
			"linux":   linuxCmd,
			"macos":   macosCmd,
			"windows": windowsCmd,
			"docker":  dockerCmd,
		},
		UpgradeCommand: upgradeCmd,
	}, nil
}

// resolveInstallPanelURL selects the public panel URL for agent install commands in priority order:
//  1. Per-node deployment profile custom_panel_url
//  2. Explicit LITE_PANEL_URL (panelURLExplicit == true)
//  3. Global custom panel domain from panel_host_override (preferring domain over IP)
//  4. Reverse-proxy / incoming request Host (trusted X-Forwarded-Host / r.Host)
//  5. Service fallback auto-detected TLS endpoint
func (s *Service) resolveInstallPanelURL(ctx context.Context, customNodeURL string, reqHost string) string {
	if v := strings.TrimSpace(customNodeURL); v != "" {
		return v
	}
	if s.panelURLExplicit && s.panelURL != "" {
		return s.panelURL
	}
	if override := s.loadPanelHostOverride(ctx); override != "" {
		if preferred := pickPreferredPanelHost(override); preferred != "" {
			return preferred
		}
	}
	if host := netguard.SanitizePanelHost(reqHost); host != "" {
		return host
	}
	return s.panelURL
}

func (s *Service) loadPanelHostOverride(ctx context.Context) string {
	s.mu.RLock()
	fn := s.panelHostOverrideLookup
	s.mu.RUnlock()
	if fn == nil {
		return ""
	}
	return strings.TrimSpace(fn(ctx))
}

func pickPreferredPanelHost(override string) string {
	var firstIP string
	for _, piece := range strings.Split(override, ",") {
		entry := strings.TrimSpace(piece)
		if entry == "" {
			continue
		}
		hostOnly := netguard.ExtractHostOnly(entry)
		if hostOnly == "" {
			continue
		}
		if _, err := netip.ParseAddr(hostOnly); err == nil {
			if firstIP == "" {
				firstIP = entry
			}
			continue
		}
		return entry
	}
	return firstIP
}

func extractRequestPanelHost(r *http.Request) string {
	if r == nil {
		return ""
	}
	if xfh := auth.TrustedForwardedHost(r); xfh != "" {
		if sanitized := netguard.SanitizePanelHost(xfh); sanitized != "" {
			return sanitized
		}
	}
	return netguard.SanitizePanelHost(r.Host)
}

// enforceHTTPSPanelBase converts any panel URL (http://, https://, ws://, wss://, or schemeless)
// into a clean https://<host[:port][basePath]> URL without trailing /api/agent/ws.
func enforceHTTPSPanelBase(raw string) string {
	u := strings.TrimRight(strings.TrimSpace(raw), "/")
	if u == "" {
		return "https://panel.example.com"
	}
	low := strings.ToLower(u)
	switch {
	case strings.HasPrefix(low, "https://"):
		u = u[len("https://"):]
	case strings.HasPrefix(low, "http://"):
		u = u[len("http://"):]
	case strings.HasPrefix(low, "wss://"):
		u = u[len("wss://"):]
	case strings.HasPrefix(low, "ws://"):
		u = u[len("ws://"):]
	}
	u = strings.TrimSuffix(u, "/api/agent/ws")
	u = strings.TrimRight(u, "/")
	if slash := strings.Index(u, "/"); slash >= 0 {
		u = netguard.FormatURLHost(u[:slash]) + u[slash:]
	} else {
		u = netguard.FormatURLHost(u)
	}
	return "https://" + u
}

// enforceWSSAgentEndpoint converts any panel URL into a strict wss://<host[:port][basePath]>/api/agent/ws endpoint.
func enforceWSSAgentEndpoint(raw string) string {
	base := enforceHTTPSPanelBase(raw)
	return "wss://" + strings.TrimPrefix(base, "https://") + "/api/agent/ws"
}

// --- HTTP Handlers for Servers ---

func (s *Service) handleListServers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	items, err := s.ListServers(r.Context(), q.Get("q"), q.Get("tag"), q.Get("region"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateServer(w http.ResponseWriter, r *http.Request) {
	raw, idemKey, reqHash, handled := s.readBodyAndCheckIdempotency(w, r, "servers.create")
	if handled {
		return
	}
	var req CreateServerRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	if strings.EqualFold(r.URL.Query().Get("dry_run"), "true") {
		req.DryRun = true
	}
	res, err := s.CreateServer(r.Context(), req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if req.DryRun {
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"dry_run": true, "server": res.Server})
		return
	}
	s.recordAudit(r, "servers.create", "server", res.Server.UUID, audit.StatusOK, map[string]any{"name": res.Server.Name})
	s.writeIdempotentJSON(r.Context(), w, "servers.create", idemKey, reqHash, http.StatusCreated, res)
}

func (s *Service) handleGetServer(w http.ResponseWriter, r *http.Request) {
	srv, err := s.GetServer(r.Context(), r.PathValue("uuid"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, srv)
}

func (s *Service) handleUpdateServer(w http.ResponseWriter, r *http.Request) {
	raw, idemKey, reqHash, handled := s.readBodyAndCheckIdempotency(w, r, "servers.update")
	if handled {
		return
	}
	var req UpdateServerRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	// Security boundary: mutating Agent auto-upgrade policy requires an interactive admin session
	// (preventing ai:operate API tokens from switching nodes to immediate auto-restart mode).
	if req.UpgradeMode != nil || req.UpgradeAutoStage != nil || req.UpgradeIdleSeconds != nil ||
		req.UpgradeWindowStart != nil || req.UpgradeWindowEnd != nil || req.UpgradeTimezone != nil {
		if p, ok := auth.PrincipalFromContext(r.Context()); !ok || p.AuthMethod != "session" {
			apierr.WriteError(w, apierr.Forbidden(apierr.CodeAuthSessionOnly, "modifying agent upgrade policy requires an interactive admin session"))
			return
		}
	}
	if strings.EqualFold(r.URL.Query().Get("dry_run"), "true") {
		req.DryRun = true
	}
	uuid := r.PathValue("uuid")
	srv, err := s.UpdateServer(r.Context(), uuid, req)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if req.DryRun {
		apierr.WriteJSON(w, http.StatusOK, map[string]any{"dry_run": true, "server": srv})
		return
	}
	s.recordAudit(r, "servers.update", "server", uuid, audit.StatusOK, map[string]any{"name": srv.Name})
	s.writeIdempotentJSON(r.Context(), w, "servers.update", idemKey, reqHash, http.StatusOK, srv)
}

func (s *Service) handleDeleteServer(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	if err := s.DeleteServer(r.Context(), uuid); err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "servers.delete", "server", uuid, audit.StatusOK, nil)
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Service) handleReorderServers(w http.ResponseWriter, r *http.Request) {
	var req ReorderServersRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	if err := s.ReorderServers(r.Context(), req.OrderedUUIDs); err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "servers.reorder", "server", "", audit.StatusOK, map[string]any{"count": len(req.OrderedUUIDs)})
	apierr.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Service) handleRotateServerToken(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")

	query := r.URL.Query()
	queryHasForce := query.Has("force")
	queryForce := false
	if queryHasForce {
		switch strings.ToLower(strings.TrimSpace(query.Get("force"))) {
		case "true", "1":
			queryForce = true
		case "false", "0", "":
			queryForce = false
		default:
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid force query parameter"))
			return
		}
	}

	var bodyForce *bool
	if r.Body != nil {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				apierr.WriteError(w, apierr.New(http.StatusRequestEntityTooLarge, apierr.CodeInvalidArgument, "request body too large"))
				return
			}
			apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "failed to read request body"))
			return
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			var body struct {
				Force *bool `json:"force"`
			}
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&body); err != nil {
				apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
				return
			}
			if err := dec.Decode(&struct{}{}); err != io.EOF {
				apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "unexpected trailing data in request body"))
				return
			}
			bodyForce = body.Force
		}
	}

	if queryHasForce && bodyForce != nil && queryForce != *bodyForce {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "conflicting force values in query and body"))
		return
	}

	force := queryForce
	if !queryHasForce && bodyForce != nil {
		force = *bodyForce
	}

	res, err := s.RotateServerTokenWithOptions(r.Context(), uuid, force)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "servers.rotate_token", "server", uuid, audit.StatusOK, map[string]any{
		"grace_until":    res.PreviousGraceUntil,
		"force":          force,
		"replaced_grace": res.ReplacedGrace,
	})
	apierr.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleGetDeployment(w http.ResponseWriter, r *http.Request) {
	prof, err := s.GetDeploymentProfile(r.Context(), r.PathValue("uuid"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, prof)
}

func (s *Service) handlePutDeployment(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	var cfg DeploymentConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	prof, err := s.UpdateDeploymentProfile(r.Context(), uuid, cfg)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "servers.deployment.update", "server", uuid, audit.StatusOK, map[string]any{"revision": prof.Revision})
	apierr.WriteJSON(w, http.StatusOK, prof)
}

func (s *Service) handleApplyDeployment(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	prof, err := s.ApplyDeploymentProfile(r.Context(), uuid)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "servers.deployment.apply", "server", uuid, audit.StatusOK, map[string]any{"revision": prof.Revision, "status": prof.ApplyStatus})
	apierr.WriteJSON(w, http.StatusOK, prof)
}

func (s *Service) handleGetInstallCommands(w http.ResponseWriter, r *http.Request) {
	res, err := s.generateInstallCommandsWithHost(r.Context(), r.PathValue("uuid"), r.URL.Query().Get("token"), extractRequestPanelHost(r))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	apierr.WriteJSON(w, http.StatusOK, res)
}

// --- Internal Helpers ---

type serverScanner interface {
	Scan(dest ...any) error
}

func scanServer(sc serverScanner) (Server, error) {
	var srv Server
	var hiddenInt, sshWLInt, autoRenewInt, onlineInt, autoStageInt, hasBackupInt int
	var expSQL, lastSeenSQL, prevExpSQL sql.NullString
	var capsJSON string
	err := sc.Scan(
		&srv.UUID, &srv.Name, &srv.Tags, &srv.Weight, &srv.Region, &srv.RegionOverride,
		&srv.PublicRemark, &srv.PrivateRemark, &hiddenInt, &srv.BandwidthText, &srv.IPv4, &srv.IPv6,
		&srv.DialStack, &srv.SSHPort, &sshWLInt,
		&srv.TrafficLimitBytes, &srv.TrafficLimitType, &srv.TrafficResetDay,
		&srv.BillingPriceMicros, &srv.BillingCurrency, &srv.BillingCycleDays, &expSQL,
		&autoRenewInt, &onlineInt, &lastSeenSQL, &prevExpSQL,
		&capsJSON,
		&srv.AgentVersion, &srv.UpgradeMode, &autoStageInt, &srv.UpgradeIdleSeconds,
		&srv.UpgradeWindowStart, &srv.UpgradeWindowEnd, &srv.UpgradeTimezone,
		&srv.UpgradeStatus, &srv.UpgradeStagedVersion, &srv.UpgradeError,
		&srv.UpgradeRolledBackVersion, &hasBackupInt,
		&srv.CreatedAt, &srv.UpdatedAt,
	)
	if err != nil {
		return Server{}, err
	}
	srv.Hidden = hiddenInt == 1
	srv.SSHWhitelistEnabled = sshWLInt == 1
	srv.AutoRenewal = autoRenewInt == 1
	srv.Online = onlineInt == 1
	srv.UpgradeAutoStage = autoStageInt == 1
	srv.HasUpgradeBackup = hasBackupInt == 1
	if srv.UpgradeMode == "" {
		srv.UpgradeMode = UpgradeModeManual
	}
	if srv.UpgradeStatus == "" {
		srv.UpgradeStatus = "idle"
	}
	srv.EffectiveRegion = effectiveRegion(srv.Region, srv.RegionOverride)
	if expSQL.Valid && expSQL.String != "" {
		v := expSQL.String
		srv.BillingExpiredAt = &v
	}
	if lastSeenSQL.Valid && lastSeenSQL.String != "" {
		v := lastSeenSQL.String
		srv.LastSeenAt = &v
	}
	if prevExpSQL.Valid && prevExpSQL.String != "" {
		v := prevExpSQL.String
		srv.TokenGraceExpiresAt = &v
	}
	if capsJSON != "" {
		_ = json.Unmarshal([]byte(capsJSON), &srv.Capabilities)
	}
	return srv, nil
}

func (s *Service) enrichServersWithTelemetry(ctx context.Context, servers []Server) {
	if len(servers) == 0 {
		return
	}
	// Resolve monitor target names once for any latency samples attached to servers.
	targetNames := make(map[string]string)
	if rows, err := s.db.QueryContext(ctx, `SELECT id, name FROM monitor_targets`); err == nil {
		for rows.Next() {
			var id, name string
			if err := rows.Scan(&id, &name); err == nil {
				targetNames[id] = name
			}
		}
		_ = rows.Close()
	}

	nowUTC := s.now().UTC()
	today := nowUTC.In(BeijingTZ).Format("2006-01-02")

	for i := range servers {
		srv := &servers[i]

		var pendingUp, pendingDown int64
		s.mu.RLock()
		if nt, ok := s.telemetry[srv.UUID]; ok {
			pendingUp = nt.pendingUp
			pendingDown = nt.pendingDown
			if nt.latest != nil {
				m := nt.latest.Metrics
				srv.CPUPct = math.Round(m.CPUUsage*100) / 100
				srv.MemUsedBytes = m.MemUsed
				srv.MemTotalBytes = m.MemTotal
				if m.MemTotal > 0 {
					srv.MemPct = math.Round((float64(m.MemUsed)*100.0/float64(m.MemTotal))*100) / 100
				}
				srv.DiskUsedBytes = m.DiskUsed
				srv.DiskTotalBytes = m.DiskTotal
				if m.DiskTotal > 0 {
					srv.DiskPct = math.Round((float64(m.DiskUsed)*100.0/float64(m.DiskTotal))*100) / 100
				}
				srv.Load1 = math.Round(m.Load1*100) / 100
				srv.Load5 = math.Round(m.Load5*100) / 100
				srv.Load15 = math.Round(m.Load15*100) / 100
				srv.NetUpBPS = m.NetOutRate
				srv.NetDownBPS = m.NetInRate
				srv.NetInTotal = m.NetInTotal
				srv.NetOutTotal = m.NetOutTotal
				srv.OS = m.OS
				srv.Arch = m.Arch
				srv.CPUCores = m.CPUCores
				srv.CPUModel = m.CPUModel
				srv.UptimeSec = m.UptimeSec
				srv.TCPConns = m.TCPConns
				srv.UDPConns = m.UDPConns
				srv.Processes = m.Processes
				if m.AgentVersion != "" {
					srv.AgentVersion = m.AgentVersion
				}
				srv.ActiveProxyConns = m.ActiveProxyConns
				srv.IdleSeconds = m.IdleSeconds
				if m.UpgradeState != "" {
					srv.HasUpgradeBackup = m.HasUpgradeBackup
					// Never let a post-failure/post-rollback idle heartbeat mask an unacknowledged DB rolled_back/failed state.
					if !((srv.UpgradeStatus == "rolled_back" || srv.UpgradeStatus == "failed") && m.UpgradeState == "idle") {
						srv.UpgradeStatus = m.UpgradeState
						srv.UpgradeStagedVersion = m.StagedVersion
						if m.UpgradeError != "" || m.UpgradeState == "idle" {
							srv.UpgradeError = m.UpgradeError
						}
					}
				}
				tsStr := db.FormatUTC(nt.latest.Timestamp)
				if srv.LastSeenAt == nil || tsStr > *srv.LastSeenAt {
					srv.LastSeenAt = &tsStr
				}
			}
			var rttSum float64
			var rttCount int
			for tid, pts := range nt.pingSamples {
				if len(pts) == 0 {
					continue
				}
				last := pts[len(pts)-1]
				srv.Latencies = append(srv.Latencies, ServerLatencySample{
					TargetID:   tid,
					TargetName: targetNames[tid],
					AvgRTTMs:   math.Round(last.rttMs*100) / 100,
					LossPct:    math.Round(last.lossPct*100) / 100,
					UpdatedAt:  db.FormatUTC(last.ts),
				})
				if last.rttMs > 0 {
					rttSum += last.rttMs
					rttCount++
				}
			}
			if rttCount > 0 {
				srv.AvgLatencyMs = math.Round((rttSum/float64(rttCount))*100) / 100
			}
		}
		s.mu.RUnlock()

		// Populate panel version & upgrade availability flag (requires valid SemVer on both sides).
		srv.PanelVersion = s.PanelVersion()
		srv.UpgradeAvailable = buildinfo.IsValidSemVer(srv.AgentVersion) &&
			buildinfo.IsValidSemVer(srv.PanelVersion) &&
			buildinfo.CompareVersions(srv.AgentVersion, srv.PanelVersion) < 0

		// Populate reset time/tz from deployment profile and compute current billing-cycle effective used bytes.
		_, resetTime, resetTZ := s.getServerResetScheduleFull(ctx, srv.UUID)
		srv.TrafficResetTime = resetTime
		srv.TrafficResetTZ = resetTZ
		srv.MonthUsedBytes = s.computeCycleUsedBytesForServer(ctx, srv.UUID, srv.TrafficLimitType, srv.TrafficResetDay, nowUTC, today, pendingUp, pendingDown)
	}
}

func (s *Service) computeCycleUsedBytesForServer(ctx context.Context, serverUUID, limitType string, resetDay int, nowUTC time.Time, today string, pendingUp, pendingDown int64) int64 {
	_, resetTime := s.getServerResetSchedule(ctx, serverUUID)
	cycleKey, startDate, nonMidnight := CurrentCycleWindow(nowUTC, resetDay, resetTime)

	rows, err := s.db.QueryContext(ctx, `
		SELECT biz_date, upload_bytes, download_bytes
		FROM traffic_daily_ledgers
		WHERE server_uuid = ? AND biz_date >= ? AND biz_date <= ?
	`, serverUUID, startDate, today)
	if err != nil {
		return CalculateBilledTraffic(limitType, pendingUp, pendingDown)
	}
	dayMap := make(map[string][2]int64)
	for rows.Next() {
		var d string
		var up, down int64
		if err := rows.Scan(&d, &up, &down); err == nil {
			dayMap[d] = [2]int64{up, down}
		}
	}
	_ = rows.Close()

	if nonMidnight {
		var fUp, fDown int64
		if err := s.db.QueryRowContext(ctx, `
			SELECT upload_bytes, download_bytes
			FROM traffic_cycle_first_days
			WHERE server_uuid = ? AND cycle_key = ?
		`, serverUUID, cycleKey).Scan(&fUp, &fDown); err == nil {
			dayMap[startDate] = [2]int64{fUp, fDown}
		}
	}
	if pendingUp > 0 || pendingDown > 0 {
		cur := dayMap[today]
		cur[0] += pendingUp
		cur[1] += pendingDown
		dayMap[today] = cur
	}

	var billed int64
	for _, pair := range dayMap {
		billed += CalculateBilledTraffic(limitType, pair[0], pair[1])
	}
	var adj int64
	_ = s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(delta_bytes), 0)
		FROM traffic_calibration_adjustments
		WHERE server_uuid = ? AND cycle_key = ?
	`, serverUUID, cycleKey).Scan(&adj)
	effective := billed + adj
	if effective < 0 {
		effective = 0
	}
	return effective
}

func effectiveRegion(region, override string) string {
	if strings.TrimSpace(override) != "" {
		return strings.TrimSpace(override)
	}
	return strings.TrimSpace(region)
}

func hasTag(tags, target string) bool {
	for _, p := range strings.Split(tags, ";") {
		if strings.EqualFold(strings.TrimSpace(p), target) {
			return true
		}
	}
	return false
}

func (s *Service) isAutoOrderByRegionEnabled(ctx context.Context) bool {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = 'auto_order_new_clients_by_region'`).Scan(&val)
	if err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(val), "true") || strings.TrimSpace(val) == "1"
}

func (s *Service) computeInsertWeight(ctx context.Context, effRegion string, autoOrderByRegion bool) (int, error) {
	if autoOrderByRegion && effRegion != "" {
		var maxRegionWeight sql.NullInt64
		err := s.db.QueryRowContext(ctx, `
			SELECT MAX(weight) FROM servers
			WHERE UPPER(CASE WHEN region_override != '' THEN region_override ELSE region END) = UPPER(?)
		`, effRegion).Scan(&maxRegionWeight)
		if err != nil {
			return 0, err
		}
		if maxRegionWeight.Valid {
			return int(maxRegionWeight.Int64) + 1, nil
		}
	}
	var maxWeight sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(weight) FROM servers`).Scan(&maxWeight); err != nil {
		return 0, err
	}
	if !maxWeight.Valid {
		return 1, nil
	}
	return int(maxWeight.Int64) + 1, nil
}

func autoMountAlertRulesTx(ctx context.Context, tx *sql.Tx, serverUUID, nowStr string) error {
	rows, err := tx.QueryContext(ctx, `SELECT id, config_json FROM alert_rules`)
	if err != nil {
		return err
	}
	type ruleRow struct {
		id  string
		cfg map[string]any
	}
	var toUpdate []ruleRow
	for rows.Next() {
		var id, cfgStr string
		if err := rows.Scan(&id, &cfgStr); err != nil {
			_ = rows.Close()
			return err
		}
		var cfg map[string]any
		if err := json.Unmarshal([]byte(cfgStr), &cfg); err != nil || cfg == nil {
			continue
		}
		applyNew, _ := cfg["apply_to_new"].(bool)
		defOn, _ := cfg["default_on"].(bool)
		if !applyNew && !defOn {
			continue
		}
		nodes := extractStringSlice(cfg["node_uuids"])
		found := false
		for _, n := range nodes {
			if n == serverUUID {
				found = true
				break
			}
		}
		if !found {
			nodes = append(nodes, serverUUID)
			cfg["node_uuids"] = nodes
			toUpdate = append(toUpdate, ruleRow{id: id, cfg: cfg})
		}
	}
	_ = rows.Close()

	for _, item := range toUpdate {
		b, _ := json.Marshal(item.cfg)
		if _, err := tx.ExecContext(ctx, `UPDATE alert_rules SET config_json = ?, updated_at = ? WHERE id = ?`, string(b), nowStr, item.id); err != nil {
			return err
		}
	}
	return nil
}

func removeServerFromAlertRulesTx(ctx context.Context, tx *sql.Tx, serverUUID, nowStr string) error {
	rows, err := tx.QueryContext(ctx, `SELECT id, config_json FROM alert_rules`)
	if err != nil {
		return err
	}
	type ruleRow struct {
		id  string
		cfg map[string]any
	}
	var toUpdate []ruleRow
	for rows.Next() {
		var id, cfgStr string
		if err := rows.Scan(&id, &cfgStr); err != nil {
			_ = rows.Close()
			return err
		}
		var cfg map[string]any
		if err := json.Unmarshal([]byte(cfgStr), &cfg); err != nil || cfg == nil {
			continue
		}
		rawNodes, exists := cfg["node_uuids"]
		if !exists {
			continue
		}
		nodes := extractStringSlice(rawNodes)
		filtered := make([]string, 0, len(nodes))
		changed := false
		for _, n := range nodes {
			if n == serverUUID {
				changed = true
				continue
			}
			filtered = append(filtered, n)
		}
		if changed {
			cfg["node_uuids"] = filtered
			toUpdate = append(toUpdate, ruleRow{id: id, cfg: cfg})
		}
	}
	_ = rows.Close()

	for _, item := range toUpdate {
		b, _ := json.Marshal(item.cfg)
		if _, err := tx.ExecContext(ctx, `UPDATE alert_rules SET config_json = ?, updated_at = ? WHERE id = ?`, string(b), nowStr, item.id); err != nil {
			return err
		}
	}
	return nil
}

func extractStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		if ss, ok2 := v.([]string); ok2 {
			return append([]string(nil), ss...)
		}
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, elem := range arr {
		if str, ok := elem.(string); ok && strings.TrimSpace(str) != "" {
			out = append(out, str)
		}
	}
	return out
}

// DetectServerRegions resolves ISO country codes for all servers with known IPv4/IPv6 using GeoData Country.mmdb + fallback.
// It updates `servers.region` while strictly preserving any manual `region_override`.
func (s *Service) DetectServerRegions(ctx context.Context) (int, map[string]string, error) {
	s.mu.RLock()
	lookupFn := s.geoIPLookup
	s.mu.RUnlock()
	if lookupFn == nil {
		return 0, map[string]string{}, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT uuid, ipv4, ipv6, region FROM servers`)
	if err != nil {
		return 0, nil, err
	}
	type srvRow struct {
		uuid, ip4, ip6, region string
	}
	var list []srvRow
	for rows.Next() {
		var r srvRow
		if err := rows.Scan(&r.uuid, &r.ip4, &r.ip6, &r.region); err == nil {
			list = append(list, r)
		}
	}
	_ = rows.Close()

	results := make(map[string]string, len(list))
	updated := 0
	nowStr := db.FormatUTC(s.now().UTC())
	for _, r := range list {
		ip := strings.TrimSpace(r.ip4)
		if ip == "" {
			ip = strings.TrimSpace(r.ip6)
		}
		if ip == "" {
			continue
		}
		iso := lookupFn(ctx, ip)
		if len(iso) != 2 {
			continue
		}
		results[r.uuid] = iso
		if !strings.EqualFold(r.region, iso) {
			if _, err := s.db.ExecContext(ctx, `UPDATE servers SET region = ?, updated_at = ? WHERE uuid = ?`, iso, nowStr, r.uuid); err == nil {
				updated++
			}
		}
	}
	return updated, results, nil
}

func (s *Service) handleDetectServerRegions(w http.ResponseWriter, r *http.Request) {
	updated, results, err := s.DetectServerRegions(r.Context())
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	s.recordAudit(r, "ops.servers.detect_regions", "server", "all", "ok", map[string]any{"updated": updated})
	apierr.WriteJSON(w, http.StatusOK, map[string]any{
		"updated": updated,
		"results": results,
	})
}
