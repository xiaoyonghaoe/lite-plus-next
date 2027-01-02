package wsproto

// Locked WSS message & RPC namespace constants (Spec Section 1.3).
const (
	// Upstream asynchronous events (Agent -> Panel) & ack
	TypeMetricsSystem   = "metrics.system"
	TypeMetricsUsage    = "metrics.usage"
	TypeMetricsUsageAck = "metrics.usage.ack"
	TypeEventNotify     = "event.notify"

	// Proxy & Decoy RPCs (Panel <-> Agent)
	TypeProxyConfigApply   = "proxy.config.apply"
	TypeProxyCertApply     = "proxy.cert.apply"
	TypeProxyCertCSR       = "proxy.cert.csr"
	TypeProxyUserRevoke    = "proxy.user.revoke"
	TypeProxyUserSyncQuota = "proxy.user.sync_quota"
	TypeProxyUserClearIPs  = "proxy.user.clear_ips"

	// Instant Diagnostics RPCs
	TypeProxyOutboundProbe = "proxy.outbound.probe"
	TypeProxyRealityProbe  = "proxy.reality.probe"
	TypeNetPing            = "net.ping"
	TypeNetTraceroute      = "net.traceroute"

	// Host Firewall, SSH Temp & Dynamic Protection RPCs
	TypeFirewallApply           = "firewall.apply"
	TypeFirewallSnapshot        = "firewall.snapshot"
	TypeFirewallSSHTemp         = "firewall.ssh_temp"
	TypeProtectionApply         = "protection.apply"
	TypeProtectionBan           = "protection.ban"
	TypeProtectionGroupSnapshot = "protection.group_snapshot"

	// Agent Runtime Config & Self-Upgrade RPCs
	TypeAgentConfigApply     = "agent.config.apply"
	TypeAgentUpgradeStage    = "agent.upgrade.stage"
	TypeAgentUpgradeApply    = "agent.upgrade.apply"
	TypeAgentUpgradeCancel   = "agent.upgrade.cancel"
	TypeAgentUpgradeRollback = "agent.upgrade.rollback"
)

// Locked adaptive metrics interval modes.
const (
	IntervalModeFast = "fast" // 1-3s when admin console is active
	IntervalModeIdle = "idle" // 10-15s when idle
)

// Locked event.notify kinds.
const (
	EventPublicIPChanged    = "public_ip_changed"
	EventFirewallTampered   = "firewall_tampered"
	EventCertReloaded       = "cert_reloaded"
	EventProtectionHit      = "protection_hit"
	EventAgentUpgradeResult = "agent_upgrade_result"
)

// Locked 8 standardized outbound probe error categories (Spec Section 7.2).
const (
	ProbeErrDNSFailed           = "dns_failed"
	ProbeErrTCPTimeout          = "tcp_timeout"
	ProbeErrTCPRefused          = "tcp_refused"
	ProbeErrTLSHandshakeFailed  = "tls_handshake_failed"
	ProbeErrAuthFailed          = "auth_failed"
	ProbeErrHTTPTimeout         = "http_timeout"
	ProbeErrUnsupportedProtocol = "unsupported_protocol"
	ProbeErrAgentOffline        = "agent_offline"
)

// SystemMetricsPayload carries the 21 built-in Agent probe metrics (metrics.system).
type SystemMetricsPayload struct {
	IntervalMode string        `json:"interval_mode"` // "fast" | "idle"
	CPUUsage     float64       `json:"cpu_usage"`
	CPUCores     int           `json:"cpu_cores"`
	CPUPhysical  int           `json:"cpu_physical"`
	CPUModel     string        `json:"cpu_model,omitempty"`
	Arch         string        `json:"arch,omitempty"`
	OS           string        `json:"os,omitempty"`
	GPUs         []GPUMetric   `json:"gpus,omitempty"`
	MemUsed      uint64        `json:"mem_used"`
	MemTotal     uint64        `json:"mem_total"`
	SwapUsed     uint64        `json:"swap_used"`
	SwapTotal    uint64        `json:"swap_total"`
	Load1        float64       `json:"load1"`
	Load5        float64       `json:"load5"`
	Load15       float64       `json:"load15"`
	DiskUsed     uint64        `json:"disk_used"`
	DiskTotal    uint64        `json:"disk_total"`
	NetInRate    uint64        `json:"net_in_rate"`
	NetOutRate   uint64        `json:"net_out_rate"`
	NetInTotal   uint64        `json:"net_in_total"`
	NetOutTotal  uint64        `json:"net_out_total"`
	TCPConns     int           `json:"tcp_conns"`
	UDPConns     int           `json:"udp_conns"`
	Processes    int           `json:"processes"`
	UptimeSec    uint64        `json:"uptime_sec"`
	PublicIPv4   string        `json:"public_ipv4,omitempty"`
	PublicIPv6   string        `json:"public_ipv6,omitempty"`
	Region       string        `json:"region,omitempty"`
	AgentVersion     string        `json:"agent_version,omitempty"`
	XrayVersion      string        `json:"xray_version,omitempty"`
	SingVersion      string        `json:"sing_box_version,omitempty"`
	ActiveProxyConns *int          `json:"active_proxy_conns,omitempty"`
	IdleSeconds      *int          `json:"idle_seconds,omitempty"`
	UpgradeState     string        `json:"upgrade_state,omitempty"`
	StagedVersion    string        `json:"staged_version,omitempty"`
	UpgradeError     string        `json:"upgrade_error,omitempty"`
	HasUpgradeBackup bool          `json:"has_upgrade_backup,omitempty"`
	Capabilities     *AgentCaps    `json:"capabilities,omitempty"`
}

type GPUMetric struct {
	Name        string  `json:"name"`
	UtilPercent float64 `json:"util_percent"`
	MemUsedMB   uint64  `json:"mem_used_mb"`
	MemTotalMB  uint64  `json:"mem_total_mb"`
	TempC       float64 `json:"temp_c"`
}

type AgentCaps struct {
	RemoteProtocol  int  `json:"remote_protocol"`
	Firewall        bool `json:"firewall"`
	FirewallVersion int  `json:"firewall_version"`
	FirewallGeoIP   bool `json:"firewall_geoip,omitempty"`
	Protection      bool `json:"protection"`
	DualStackListen bool `json:"dual_stack_listen"`
	SelfUpgrade     bool `json:"self_upgrade,omitempty"`
}

// UsageMetricsPayload carries 15s proxy traffic deltas, Top-30 root domains, and active IPs (metrics.usage).
type UsageMetricsPayload struct {
	BatchID    string             `json:"batch_id"`
	WindowFrom int64              `json:"window_from"`
	WindowTo   int64              `json:"window_to"`
	Records    []UsageDeltaRecord `json:"records"`
	TopDomains []DomainUsageEntry `json:"top_domains,omitempty"`
	OnlineIPs  []UserOnlineIP     `json:"online_ips,omitempty"`
}

type UsageDeltaRecord struct {
	UserID           string `json:"user_id"`
	InboundID        string `json:"inbound_id"`
	VirtualInboundID string `json:"virtual_inbound_id,omitempty"`
	UploadBytes      int64  `json:"upload_bytes"`
	DownloadBytes    int64  `json:"download_bytes"`
}

type DomainUsageEntry struct {
	UserID           string `json:"user_id"`
	InboundID        string `json:"inbound_id"`
	VirtualInboundID string `json:"virtual_inbound_id,omitempty"`
	RootDomain       string `json:"root_domain"`
	UploadBytes      int64  `json:"upload_bytes"`
	DownloadBytes    int64  `json:"download_bytes"`
}

type UserOnlineIP struct {
	UserID string `json:"user_id"`
	IP     string `json:"ip"`
	SeenAt int64  `json:"seen_at"`
}

// UsageAckPayload acknowledges persisted batch_id so Agent can prune pending-usage.json.
type UsageAckPayload struct {
	BatchID string `json:"batch_id"`
	OK      bool   `json:"ok"`
}

// EventNotifyPayload reports immediate state mutations from Agent to Panel.
type EventNotifyPayload struct {
	Kind      string         `json:"kind"`
	Message   string         `json:"message,omitempty"`
	PublicIP4 string         `json:"public_ipv4,omitempty"`
	PublicIP6 string         `json:"public_ipv6,omitempty"`
	Meta      map[string]any `json:"meta,omitempty"`
}

// ProxyConfigApplyPayload delivers full proxy + decoy config snapshot with explicit per-user
// plaintext credentials (zero derivation formulas on Agent).
type ProxyConfigApplyPayload struct {
	Revision  int64              `json:"revision"`
	DialStack string             `json:"dial_stack"` // dual | ipv4 | ipv6 | prefer_ipv4 | prefer_ipv6
	StatsOn   bool               `json:"stats_on"`
	Inbounds  []ProxyInboundSpec `json:"inbounds"`
	Outbounds []ProxyOutboundSpec `json:"outbounds"`
	Routes    []ProxyRouteSpec   `json:"routes"`
	GeoAssets []GeoAssetRef      `json:"geo_assets,omitempty"`
	Decoys    []DecoySiteSpec    `json:"decoys,omitempty"`
}

type ProxyInboundSpec struct {
	ID            string                `json:"id"`
	Tag           string                `json:"tag"`
	Core          string                `json:"core"`     // "xray" | "sing-box" | "mtproto"
	Protocol      string                `json:"protocol"` // vless|vmess|trojan|shadowsocks|hysteria2|tuic|anytls|http|socks|mtproto
	Listen        string                `json:"listen"`
	Stack         string                `json:"stack"` // ipv4 | ipv6 | dual
	Port          int                   `json:"port"`
	Transport     string                `json:"transport,omitempty"`
	Security      string                `json:"security,omitempty"` // none | tls | reality
	Flow          string                `json:"flow,omitempty"`
	Settings      map[string]any        `json:"settings,omitempty"`
	Credentials   []ExplicitCredential  `json:"credentials,omitempty"`
}

// ExplicitCredential is pushed directly by Panel; Agent never derives UUIDs or SS-2022 keys.
type ExplicitCredential struct {
	UserID           string `json:"user_id"`
	VirtualInboundID string `json:"virtual_inbound_id,omitempty"`
	AuthUser         string `json:"auth_user"` // e.g. "<user_id>" or "<user_id>@v<virtual_inbound_id>"
	UUID             string `json:"uuid,omitempty"`
	Password         string `json:"password,omitempty"`
	QuotaBytes       int64  `json:"quota_bytes"`
	UsedBytes        int64  `json:"used_bytes"`
	RateLimitBPS     int64  `json:"rate_limit_bps"`
	DeviceLimit      int    `json:"device_limit"`
	ExpiresAt        int64  `json:"expires_at,omitempty"`
}

type ProxyOutboundSpec struct {
	ID             string         `json:"id"`
	Tag            string         `json:"tag"`
	Protocol       string         `json:"protocol"`
	Address        string         `json:"address"`
	Port           int            `json:"port"`
	ViaOutboundTag string         `json:"via_outbound_tag,omitempty"`
	Settings       map[string]any `json:"settings,omitempty"`
}

type ProxyRouteSpec struct {
	ID             string   `json:"id"`
	Priority       int      `json:"priority"`
	InboundTags    []string `json:"inbound_tags,omitempty"`
	AuthUsers      []string `json:"auth_users,omitempty"`
	Domains        []string `json:"domains,omitempty"`
	IPs            []string `json:"ips,omitempty"`
	Ports          string   `json:"ports,omitempty"`
	Network        string   `json:"network,omitempty"`
	Protocols      []string `json:"protocols,omitempty"`
	Sources        []string `json:"sources,omitempty"`
	OutboundTag    string   `json:"outbound_tag"`
	FailoverPolicy string   `json:"failover_policy,omitempty"` // none | failover
	BackupOutbound string   `json:"backup_outbound,omitempty"`
}

type GeoAssetRef struct {
	Kind   string `json:"kind"` // geosite_srs | geoip_srs | geosite_dat | geoip_dat
	Code   string `json:"code,omitempty"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

type DecoySiteSpec struct {
	ID           string `json:"id"`
	Domain       string `json:"domain"`
	CertID       string `json:"cert_id"`
	CertPath     string `json:"cert_path,omitempty"`
	KeyPath      string `json:"key_path,omitempty"`
	Template     string `json:"template"`
	TemplateID   string `json:"template_id,omitempty"`
	BundleURL    string `json:"bundle_url,omitempty"`
	BundleSHA256 string `json:"bundle_sha256,omitempty"`
	EnableHTTP80 bool   `json:"enable_http80"`
	MaxConns     int    `json:"max_conns"`
}

type ProxyCertApplyPayload struct {
	CertID    string `json:"cert_id"`
	Domain    string `json:"domain"`
	CertPEM   string `json:"cert_pem"`
	KeyPEM    string `json:"key_pem,omitempty"` // omitted for node-local acme private keys
	SHA256    string `json:"sha256"`
	ExpiresAt int64  `json:"expires_at"`
}

type ProxyCertCSRRequest struct {
	CertID  string   `json:"cert_id"`
	Domains []string `json:"domains"`
}

type ProxyCertCSRResponse struct {
	CertID string `json:"cert_id"`
	CSRPEM string `json:"csr_pem"`
}

type ProxyUserRevokePayload struct {
	UserID         string `json:"user_id"`
	Reason         string `json:"reason,omitempty"`
	DisconnectOnly bool   `json:"disconnect_only,omitempty"`
}

type ProxyUserSyncQuotaPayload struct {
	UserID       string `json:"user_id"`
	QuotaBytes   int64  `json:"quota_bytes"`
	UsedBytes    int64  `json:"used_bytes"`
	RateLimitBPS int64  `json:"rate_limit_bps"`
	DeviceLimit  int    `json:"device_limit"`
	ExpiresAt    int64  `json:"expires_at,omitempty"`
	Exhausted    bool   `json:"exhausted"`
}

type ProxyUserClearIPsPayload struct {
	UserID string `json:"user_id"`
}

// ProxyOutboundProbeRequest triggers end-to-end 204 + TCP latency measurement on Agent.
type ProxyOutboundProbeRequest struct {
	Outbound   ProxyOutboundSpec   `json:"outbound"`
	Chain      []ProxyOutboundSpec `json:"chain,omitempty"` // ordered upstream via-outbound hops (root first)
	TestURL    string              `json:"test_url,omitempty"`
	TimeoutSec int                 `json:"timeout_sec,omitempty"`
}

type ProxyOutboundProbeResponse struct {
	OK            bool     `json:"ok"`
	TCPRTTMs      *float64 `json:"tcp_rtt_ms"`
	HTTPRTTMs     *float64 `json:"http_rtt_ms"`
	EgressIP      string   `json:"egress_ip,omitempty"`
	ErrorCategory string   `json:"error_category,omitempty"`
	ErrorDetail   string   `json:"error_detail,omitempty"`
}

type ProxyRealityProbeRequest struct {
	Target     string `json:"target"` // host:port
	ServerName string `json:"server_name,omitempty"`
	TimeoutSec int    `json:"timeout_sec,omitempty"`
}

type ProxyRealityProbeResponse struct {
	OK         bool     `json:"ok"`
	RTTMs      float64  `json:"rtt_ms"`
	TLSVersion string   `json:"tls_version,omitempty"`
	ALPN       string   `json:"alpn,omitempty"`
	CertSANs   []string `json:"cert_sans,omitempty"`
	Error      string   `json:"error,omitempty"`
}

type FirewallRuleSpec struct {
	ID         string `json:"id"`
	Action     string `json:"action"`   // allow | deny
	Protocol   string `json:"protocol"` // tcp | udp
	Port       string `json:"port"`
	Source     string `json:"source,omitempty"`
	SourceKind string `json:"source_kind,omitempty"` // "" | any | cidr | geoip | geoip_not
	SourceRef  string `json:"source_ref,omitempty"`  // dynamic geodata geoip code (e.g. "cn", "lan", "telegram")
	Stack      string `json:"stack"`                 // v4 | v6
	Priority   int    `json:"priority"`
	Enabled    bool   `json:"enabled"`
	Origin     string `json:"origin"` // web | imported | inbound | outbound | file | host
	Comment    string `json:"comment,omitempty"`
}

// FirewallPortRedirectSpec describes a NAT PREROUTING REDIRECT rule for UDP port hopping.
type FirewallPortRedirectSpec struct {
	ID          string `json:"id"`
	Protocol    string `json:"protocol"`     // "udp"
	SourcePorts string `json:"source_ports"` // single port or lo-hi range (validated via georule.ValidatePortExpr)
	TargetPort  int    `json:"target_port"`  // local listener port (1..65535)
	Stack       string `json:"stack"`        // "v4" | "v6"
}

type FirewallApplyPayload struct {
	Revision            int64                      `json:"revision"`
	DefaultDenyV4       bool                       `json:"default_deny_v4"`
	DefaultDenyV6       bool                       `json:"default_deny_v6"`
	BlockPingV4         bool                       `json:"block_ping_v4"`
	BlockPingV6         bool                       `json:"block_ping_v6"`
	SSHPort             int                        `json:"ssh_port"`
	SSHWhitelistEnabled bool                       `json:"ssh_whitelist_enabled"`
	SSHWhitelistCIDRs   []string                   `json:"ssh_whitelist_cidrs,omitempty"`
	Rules               []FirewallRuleSpec         `json:"rules"`
	PortRedirects       []FirewallPortRedirectSpec `json:"port_redirects,omitempty"`
	GeoAssets           []GeoAssetRef              `json:"geo_assets,omitempty"`
}

type FirewallSnapshotResponse struct {
	Backend      string             `json:"backend"`
	ConflictMgrs []string           `json:"conflict_managers,omitempty"`
	HostRules    []FirewallRuleSpec `json:"host_rules,omitempty"`
}

type FirewallSSHTempPayload struct {
	Action string `json:"action"` // "open" | "close"
	Scope  string `json:"scope"`  // "my_ip" | "all"
	IP     string `json:"ip,omitempty"`
	TTLSec int    `json:"ttl_sec,omitempty"`
}

type ProtectionPolicySpec struct {
	ID           string   `json:"id"`
	Mode         string   `json:"mode"`     // observe | enforce
	Protocol     string   `json:"protocol"` // tcp | udp
	Port         int      `json:"port"`
	SynRate      int      `json:"syn_rate,omitempty"`
	SynBurst     int      `json:"syn_burst,omitempty"`
	ConnLimit    int      `json:"conn_limit,omitempty"`
	LogSourceID  string   `json:"log_source_id,omitempty"`
	BanDurationS int      `json:"ban_duration_sec,omitempty"`
	GroupID      string   `json:"group_id,omitempty"`
	Paths        []string `json:"paths,omitempty"`
}

type ProtectionApplyPayload struct {
	Revision       int64                  `json:"revision"`
	Enabled        bool                   `json:"enabled"`
	RuntimeEnabled bool                   `json:"runtime_enabled"`
	WhitelistCIDRs []string               `json:"whitelist_cidrs,omitempty"`
	Policies       []ProtectionPolicySpec `json:"policies,omitempty"`
}

type ProtectionBanPayload struct {
	Action      string `json:"action"` // "ban" | "unban"
	IP          string `json:"ip"`
	ReasonType  string `json:"reason_type"` // "local" | "shared" | "manual"
	GroupID     string `json:"group_id,omitempty"`
	DurationSec int    `json:"duration_sec,omitempty"` // < 0 means permanent
	ExpiresAt   int64  `json:"expires_at,omitempty"`
}

type ProtectionGroupSnapshotPayload struct {
	GroupID  string                 `json:"group_id"`
	Revision int64                  `json:"revision"`
	Bans     []ProtectionBanPayload `json:"bans"`
}

type NetPingRequest struct {
	Target     string `json:"target"`
	Mode       string `json:"mode"` // icmp | tcping | httping
	TimeoutSec int    `json:"timeout_sec,omitempty"`
	Count      int    `json:"count,omitempty"`
}

type NetPingResponse struct {
	Target   string  `json:"target"`
	OK       bool    `json:"ok"`
	AvgRTTMs float64 `json:"avg_rtt_ms"`
	MinRTTMs float64 `json:"min_rtt_ms"`
	MaxRTTMs float64 `json:"max_rtt_ms"`
	LossPct  float64 `json:"loss_pct"`
	Error    string  `json:"error,omitempty"`
}

type NetTracerouteRequest struct {
	Target     string `json:"target"`
	IPVersion  int    `json:"ip_version"` // 4 or 6
	MaxHops    int    `json:"max_hops,omitempty"`
	TimeoutMs  int    `json:"timeout_ms,omitempty"`
	Protocol   string `json:"protocol,omitempty"`    // "" | "icmp" | "tcp" | "auto"
	Port       int    `json:"port,omitempty"`        // 0 defaults to 80 (or 443 for https://)
	PacketSize int    `json:"packet_size,omitempty"` // 0 = default small packet; 1400 recommended large packet
}

type TracerouteHop struct {
	TTL         int     `json:"ttl"`
	IP          string  `json:"ip,omitempty"`
	RTTMs       float64 `json:"rtt_ms,omitempty"`
	ASN         string  `json:"asn,omitempty"`
	Org         string  `json:"org,omitempty"`
	ASNSource   string  `json:"asn_source,omitempty"`
	PTR         string  `json:"ptr,omitempty"`
	Backbone    string  `json:"backbone,omitempty"`
	NetworkRole string  `json:"network_role,omitempty"`
}

type NetTracerouteResponse struct {
	Target         string          `json:"target"`
	Reached        bool            `json:"reached"`
	Hops           []TracerouteHop `json:"hops"`
	ProtocolUsed   string          `json:"protocol_used,omitempty"`    // "icmp" | "tcp" | "icmp+tcp"
	PacketSizeUsed int             `json:"packet_size_used,omitempty"` // ICMP bytes (8B header + payload); 0 for pure tcp
	DetectedRoute  string          `json:"detected_route,omitempty"`
	Confidence     string          `json:"confidence,omitempty"`
	Reason         string          `json:"reason,omitempty"`
	TransitPath    []string        `json:"transit_path,omitempty"`
	Error          string          `json:"error,omitempty"`
}

type AgentConfigApplyPayload struct {
	Revision            int64    `json:"revision"`
	IntervalMode        string   `json:"interval_mode,omitempty"` // "fast" | "idle"
	ReportIntervalSec   int      `json:"report_interval_sec"`
	MemIncludeCache     bool     `json:"mem_include_cache"`
	EnableGPU           bool     `json:"enable_gpu"`
	NICAllowlist        []string `json:"nic_allowlist,omitempty"`
	NICDenylist         []string `json:"nic_denylist,omitempty"`
	MountAllowlist      []string `json:"mount_allowlist,omitempty"`
	TrafficResetDay     int      `json:"traffic_reset_day,omitempty"`
	TrafficResetTime    string   `json:"traffic_reset_time,omitempty"`
	TrafficResetTZ      string   `json:"traffic_reset_tz,omitempty"`
}

// AgentUpgradeStagePayload instructs an Agent to download and pre-verify a new binary
// without interrupting running proxy traffic (Phase 1 of zero-disruption two-phase upgrade).
type AgentUpgradeStagePayload struct {
	TargetVersion  string `json:"target_version"`
	DownloadURL    string `json:"download_url"`
	FallbackURL    string `json:"fallback_url,omitempty"`
	SHA256         string `json:"sha256"`
	ExpectedSize   int64  `json:"expected_size,omitempty"`
	Signature      string `json:"signature,omitempty"`       // Optional hex Ed25519 signature over "<sha256> <target_version>"
	AllowDowngrade bool   `json:"allow_downgrade,omitempty"` // Explicit opt-in required to stage an older version
}

// AgentUpgradeApplyPayload instructs an Agent to switch to a staged binary immediately,
// when idle (0 active proxy conns for idle_seconds), or inside a maintenance window.
type AgentUpgradeApplyPayload struct {
	TargetVersion string `json:"target_version"`
	Mode          string `json:"mode"` // "immediate" | "idle" | "window" | "window_idle"
	IdleSeconds   int    `json:"idle_seconds,omitempty"`
	WindowStart   string `json:"window_start,omitempty"` // "HH:MM"
	WindowEnd     string `json:"window_end,omitempty"`   // "HH:MM"
	Timezone      string `json:"timezone,omitempty"`     // e.g. "Asia/Shanghai"
	Force         bool   `json:"force,omitempty"`
}

// AgentUpgradeCancelPayload cancels any pending/armed upgrade watcher and removes staged artifacts.
type AgentUpgradeCancelPayload struct {
	Reason string `json:"reason,omitempty"`
}

// AgentUpgradeRollbackPayload triggers a manual rollback to the preserved lite-agent.bak binary.
type AgentUpgradeRollbackPayload struct {
	Reason string `json:"reason,omitempty"`
}

// AgentUpgradeAckResponse is returned by agent.upgrade.stage / apply / cancel / rollback RPCs.
type AgentUpgradeAckResponse struct {
	OK               bool   `json:"ok"`
	ErrorCode        string `json:"error_code,omitempty"`
	State            string `json:"state"` // idle | staging | staged | waiting_idle | applying | verifying | rolled_back | failed
	CurrentVersion   string `json:"current_version,omitempty"`
	StagedVersion    string `json:"staged_version,omitempty"`
	HasBackup        bool   `json:"has_backup,omitempty"`
	ActiveProxyConns int    `json:"active_proxy_conns,omitempty"`
	IdleSeconds      int    `json:"idle_seconds,omitempty"`
	Detail           string `json:"detail,omitempty"`
}

// GenericAckResponse is returned for mutating RPCs without custom payloads.
type GenericAckResponse struct {
	OK         bool   `json:"ok"`
	RolledBack bool   `json:"rolled_back,omitempty"`
	Detail     string `json:"detail,omitempty"`
}
