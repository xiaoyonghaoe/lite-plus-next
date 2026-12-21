-- Lite-Plus Next v2.0 Authoritative Initial Schema (Pure-Go SQLite, Foreign Keys ON, UTC Timestamps)
-- Product Subtraction Enforcement:
--   ZERO plans, ZERO subscription templates, ZERO forward chains / via_outbound,
--   ZERO one-click provisioning, ZERO temporary traffic, ZERO server groups,
--   ZERO red-ink / daily accrual / BillingPriceVersion, ZERO external theme market / MJPEG.

-- ============================================================================
-- 1. System, Auth & Audit (7 tables)
-- ============================================================================

CREATE TABLE system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE admins (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    password_enabled INTEGER NOT NULL DEFAULT 1 CHECK (password_enabled IN (0, 1)),
    totp_enabled INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0, 1)),
    totp_secret_enc TEXT NOT NULL DEFAULT '',
    totp_last_counter INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE admin_passkeys (
    id TEXT PRIMARY KEY,
    admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    credential_id TEXT NOT NULL UNIQUE,
    credential_json TEXT NOT NULL,
    last_used_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_admin_passkeys_admin ON admin_passkeys(admin_id);

CREATE TABLE admin_sessions (
    id TEXT PRIMARY KEY,
    admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    ip TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    idle_expires_at TEXT NOT NULL,
    step_up_verified_at TEXT
);
CREATE INDEX idx_admin_sessions_admin ON admin_sessions(admin_id);
CREATE INDEX idx_admin_sessions_expires ON admin_sessions(expires_at);

CREATE TABLE api_tokens (
    id TEXT PRIMARY KEY,
    admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scope TEXT NOT NULL CHECK (scope IN ('ai:read', 'ai:operate', 'ai:admin', 'site:api')),
    expires_at TEXT,
    last_used_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_api_tokens_admin ON api_tokens(admin_id);

CREATE TABLE idempotency_keys (
    key TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_idempotency_expires ON idempotency_keys(expires_at);

CREATE TABLE audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('admin', 'ai', 'system', 'cf_edge')),
    actor_id TEXT NOT NULL DEFAULT '',
    token_id TEXT NOT NULL DEFAULT '',
    client_name TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL DEFAULT '',
    resource_id TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('ok', 'denied', 'error')),
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX idx_audit_logs_created ON audit_logs(created_at DESC);
CREATE INDEX idx_audit_logs_actor ON audit_logs(actor_type, created_at DESC);

-- ============================================================================
-- 2. Servers & Traffic Ledgers (5 tables) — NO server groups; SSH tightening default OFF
-- ============================================================================

CREATE TABLE servers (
    uuid TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    previous_token_hash TEXT NOT NULL DEFAULT '',
    previous_token_expires_at TEXT,
    tags TEXT NOT NULL DEFAULT '',
    weight INTEGER NOT NULL DEFAULT 0,
    region TEXT NOT NULL DEFAULT '',
    region_override TEXT NOT NULL DEFAULT '',
    public_remark TEXT NOT NULL DEFAULT '',
    private_remark TEXT NOT NULL DEFAULT '',
    hidden INTEGER NOT NULL DEFAULT 0 CHECK (hidden IN (0, 1)),
    bandwidth_text TEXT NOT NULL DEFAULT '',
    ipv4 TEXT NOT NULL DEFAULT '',
    ipv6 TEXT NOT NULL DEFAULT '',
    dial_stack TEXT NOT NULL DEFAULT 'dual' CHECK (dial_stack IN ('dual', 'ipv4', 'ipv6', 'prefer_ipv4', 'prefer_ipv6')),
    ssh_port INTEGER NOT NULL DEFAULT 22 CHECK (ssh_port BETWEEN 1 AND 65535),
    ssh_whitelist_enabled INTEGER NOT NULL DEFAULT 0 CHECK (ssh_whitelist_enabled IN (0, 1)),
    traffic_limit_bytes INTEGER NOT NULL DEFAULT 0 CHECK (traffic_limit_bytes >= 0),
    traffic_limit_type TEXT NOT NULL DEFAULT 'sum' CHECK (traffic_limit_type IN ('sum', 'max', 'min', 'up', 'down')),
    traffic_reset_day INTEGER NOT NULL DEFAULT 1 CHECK (traffic_reset_day BETWEEN 0 AND 31),
    billing_price_micros INTEGER NOT NULL DEFAULT 0 CHECK (billing_price_micros >= 0),
    billing_currency TEXT NOT NULL DEFAULT 'USD',
    billing_cycle_days INTEGER NOT NULL DEFAULT 30 CHECK (billing_cycle_days >= 0),
    billing_expired_at TEXT,
    auto_renewal INTEGER NOT NULL DEFAULT 0 CHECK (auto_renewal IN (0, 1)),
    online INTEGER NOT NULL DEFAULT 0 CHECK (online IN (0, 1)),
    last_seen_at TEXT,
    capabilities_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_servers_weight ON servers(weight, name);

CREATE TABLE server_deployment_profiles (
    server_uuid TEXT PRIMARY KEY REFERENCES servers(uuid) ON DELETE CASCADE,
    revision INTEGER NOT NULL DEFAULT 1,
    platform TEXT NOT NULL DEFAULT 'linux' CHECK (platform IN ('linux', 'windows', 'macos', 'docker')),
    config_json TEXT NOT NULL DEFAULT '{}',
    apply_status TEXT NOT NULL DEFAULT 'saved' CHECK (apply_status IN ('saved', 'sent', 'applied', 'failed')),
    updated_at TEXT NOT NULL
);

CREATE TABLE traffic_daily_ledgers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    biz_date TEXT NOT NULL,
    upload_bytes INTEGER NOT NULL DEFAULT 0 CHECK (upload_bytes >= 0),
    download_bytes INTEGER NOT NULL DEFAULT 0 CHECK (download_bytes >= 0),
    updated_at TEXT NOT NULL,
    UNIQUE(server_uuid, biz_date)
);

CREATE TABLE traffic_cycle_first_days (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    cycle_key TEXT NOT NULL,
    biz_date TEXT NOT NULL,
    upload_bytes INTEGER NOT NULL DEFAULT 0 CHECK (upload_bytes >= 0),
    download_bytes INTEGER NOT NULL DEFAULT 0 CHECK (download_bytes >= 0),
    sealed INTEGER NOT NULL DEFAULT 0 CHECK (sealed IN (0, 1)),
    updated_at TEXT NOT NULL,
    UNIQUE(server_uuid, cycle_key)
);

CREATE TABLE traffic_calibration_adjustments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    cycle_key TEXT NOT NULL,
    biz_date TEXT NOT NULL,
    delta_bytes INTEGER NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX idx_traffic_calib_server_cycle ON traffic_calibration_adjustments(server_uuid, cycle_key);

-- ============================================================================
-- 3. Proxy NodeMgt: Certs, Decoys, Inbounds, Three-Table Credential Separation,
--    Direct-Quota Users, Simple Single-Hop Outbounds, Routes & Stats (18 tables)
-- ============================================================================

CREATE TABLE certs (
    id TEXT PRIMARY KEY,
    mode TEXT NOT NULL CHECK (mode IN ('root', 'acme', 'file')),
    domain TEXT NOT NULL,
    node_uuid TEXT REFERENCES servers(uuid) ON DELETE CASCADE,
    root_cert_id TEXT REFERENCES certs(id) ON DELETE RESTRICT,
    share_domain TEXT NOT NULL DEFAULT '',
    cf_credential_id TEXT,
    cert_path TEXT NOT NULL DEFAULT '',
    key_path TEXT NOT NULL DEFAULT '',
    cert_pem TEXT NOT NULL DEFAULT '',
    key_pem_enc TEXT NOT NULL DEFAULT '',
    fingerprint_sha256 TEXT NOT NULL DEFAULT '',
    issuer TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'issued', 'failed')),
    auto_renew INTEGER NOT NULL DEFAULT 1 CHECK (auto_renew IN (0, 1)),
    expires_at TEXT,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_certs_node ON certs(node_uuid);
CREATE INDEX idx_certs_root ON certs(root_cert_id);

CREATE TABLE decoy_sites (
    id TEXT PRIMARY KEY,
    node_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    cert_id TEXT REFERENCES certs(id) ON DELETE RESTRICT,
    cf_credential_id TEXT,
    template TEXT NOT NULL DEFAULT 'corporate',
    custom_bundle_path TEXT NOT NULL DEFAULT '',
    enable_http80 INTEGER NOT NULL DEFAULT 0 CHECK (enable_http80 IN (0, 1)),
    max_conns INTEGER NOT NULL DEFAULT 128 CHECK (max_conns > 0),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(node_uuid, domain)
);

CREATE TABLE inbounds (
    id TEXT PRIMARY KEY,
    node_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    sort_index INTEGER NOT NULL DEFAULT 0,
    protocol TEXT NOT NULL CHECK (protocol IN ('vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'tuic', 'anytls', 'http', 'socks')),
    core TEXT NOT NULL CHECK (core IN ('xray', 'sing-box')),
    listen TEXT NOT NULL DEFAULT '0.0.0.0',
    stack TEXT NOT NULL DEFAULT 'ipv4' CHECK (stack IN ('ipv4', 'ipv6', 'dual')),
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    transport TEXT NOT NULL DEFAULT 'tcp',
    security TEXT NOT NULL DEFAULT 'none' CHECK (security IN ('none', 'tls', 'reality')),
    cert_id TEXT REFERENCES certs(id) ON DELETE RESTRICT,
    flow TEXT NOT NULL DEFAULT '',
    share_strategy TEXT NOT NULL DEFAULT 'node' CHECK (share_strategy IN ('node', 'listen', 'other', 'none')),
    public_host TEXT NOT NULL DEFAULT '',
    public_port INTEGER NOT NULL DEFAULT 0 CHECK (public_port BETWEEN 0 AND 65535),
    firewall_allow INTEGER NOT NULL DEFAULT 0 CHECK (firewall_allow IN (0, 1)),
    firewall_allow_nodes_json TEXT NOT NULL DEFAULT '[]',
    max_conns_per_ip INTEGER NOT NULL DEFAULT 50 CHECK (max_conns_per_ip >= 0),
    settings_json TEXT NOT NULL DEFAULT '{}',
    secrets_enc TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_inbounds_node ON inbounds(node_uuid, sort_index);

-- Three-table grant/credential separation (Spec Section 7.7)
CREATE TABLE virtual_inbounds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    inbound_id TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),
    created_at TEXT NOT NULL,
    UNIQUE(inbound_id, name)
);
CREATE INDEX idx_virtual_inbounds_inbound ON virtual_inbounds(inbound_id);

-- Direct-quota proxy users (NO plans table)
CREATE TABLE proxy_users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'expired')),
    quota_bytes INTEGER NOT NULL DEFAULT 0 CHECK (quota_bytes >= 0),
    used_bytes INTEGER NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
    traffic_reset_day INTEGER NOT NULL DEFAULT 0 CHECK (traffic_reset_day BETWEEN 0 AND 31),
    traffic_reset_cycle_key TEXT NOT NULL DEFAULT '',
    expires_at TEXT,
    rate_limit_bps INTEGER NOT NULL DEFAULT 0 CHECK (rate_limit_bps >= 0),
    device_limit INTEGER NOT NULL DEFAULT 0 CHECK (device_limit >= 0),
    ips_cleared_at TEXT,
    remark TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE user_grants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL REFERENCES proxy_users(id) ON DELETE CASCADE,
    inbound_id TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    virtual_inbound_id INTEGER REFERENCES virtual_inbounds(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_user_grants_phys ON user_grants(user_id, inbound_id) WHERE virtual_inbound_id IS NULL;
CREATE UNIQUE INDEX idx_user_grants_virt ON user_grants(user_id, inbound_id, virtual_inbound_id) WHERE virtual_inbound_id IS NOT NULL;
CREATE INDEX idx_user_grants_inbound ON user_grants(inbound_id);

CREATE TABLE user_inbound_credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL REFERENCES proxy_users(id) ON DELETE CASCADE,
    inbound_id TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    virtual_inbound_id INTEGER REFERENCES virtual_inbounds(id) ON DELETE CASCADE,
    uuid TEXT NOT NULL DEFAULT '',
    secret_enc TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    rotated_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_user_creds_phys ON user_inbound_credentials(user_id, inbound_id) WHERE virtual_inbound_id IS NULL;
CREATE UNIQUE INDEX idx_user_creds_virt ON user_inbound_credentials(user_id, inbound_id, virtual_inbound_id) WHERE virtual_inbound_id IS NOT NULL;
CREATE INDEX idx_user_creds_inbound ON user_inbound_credentials(inbound_id);

CREATE TABLE user_subscriptions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES proxy_users(id) ON DELETE CASCADE,
    token_sha256 TEXT NOT NULL UNIQUE,
    token_enc TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at TEXT NOT NULL,
    rotated_at TEXT NOT NULL
);
CREATE INDEX idx_user_subs_user ON user_subscriptions(user_id);

CREATE TABLE user_extra_links (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES proxy_users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('link', 'subscription')),
    url TEXT NOT NULL,
    remark TEXT NOT NULL DEFAULT '',
    name_prefix TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    expires_at TEXT,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_user_extra_links_user ON user_extra_links(user_id);

CREATE TABLE user_online_ips (
    user_id TEXT NOT NULL REFERENCES proxy_users(id) ON DELETE CASCADE,
    node_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    PRIMARY KEY(user_id, node_uuid, ip)
);

CREATE TABLE quota_ledgers (
    dedup_key TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES proxy_users(id) ON DELETE CASCADE,
    node_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    batch_id TEXT NOT NULL,
    upload_bytes INTEGER NOT NULL DEFAULT 0 CHECK (upload_bytes >= 0),
    download_bytes INTEGER NOT NULL DEFAULT 0 CHECK (download_bytes >= 0),
    created_at TEXT NOT NULL
);
CREATE INDEX idx_quota_ledgers_user ON quota_ledgers(user_id, created_at DESC);

CREATE TABLE traffic_stats_buckets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    granularity TEXT NOT NULL CHECK (granularity IN ('5m', '30m', '1d')),
    bucket_start TEXT NOT NULL,
    node_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    inbound_id TEXT NOT NULL DEFAULT '',
    virtual_inbound_id INTEGER,
    user_id TEXT NOT NULL DEFAULT '',
    upload_bytes INTEGER NOT NULL DEFAULT 0 CHECK (upload_bytes >= 0),
    download_bytes INTEGER NOT NULL DEFAULT 0 CHECK (download_bytes >= 0)
);
CREATE INDEX idx_traffic_stats_lookup ON traffic_stats_buckets(granularity, bucket_start, node_uuid);

CREATE TABLE domain_stats_buckets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    granularity TEXT NOT NULL CHECK (granularity IN ('5m', '30m', '1d')),
    bucket_start TEXT NOT NULL,
    node_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    inbound_id TEXT NOT NULL DEFAULT '',
    virtual_inbound_id INTEGER,
    user_id TEXT NOT NULL DEFAULT '',
    root_domain TEXT NOT NULL,
    upload_bytes INTEGER NOT NULL DEFAULT 0 CHECK (upload_bytes >= 0),
    download_bytes INTEGER NOT NULL DEFAULT 0 CHECK (download_bytes >= 0)
);
CREATE INDEX idx_domain_stats_lookup ON domain_stats_buckets(granularity, bucket_start, node_uuid, root_domain);

-- Simple single-hop outbounds (NO via_outbound, NO forward chains)
CREATE TABLE outbounds (
    id TEXT PRIMARY KEY,
    tag TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('freedom', 'vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'tuic', 'anytls', 'http', 'socks')),
    address TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 0 CHECK (port BETWEEN 0 AND 65535),
    source_inbound_id TEXT REFERENCES inbounds(id) ON DELETE SET NULL,
    settings_json TEXT NOT NULL DEFAULT '{}',
    secrets_enc TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE outbound_nodes (
    outbound_id TEXT NOT NULL REFERENCES outbounds(id) ON DELETE CASCADE,
    node_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    PRIMARY KEY(outbound_id, node_uuid)
);

CREATE TABLE routes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    priority INTEGER NOT NULL DEFAULT 100,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    domains_json TEXT NOT NULL DEFAULT '[]',
    ips_json TEXT NOT NULL DEFAULT '[]',
    ports TEXT NOT NULL DEFAULT '',
    network TEXT NOT NULL DEFAULT '',
    protocols_json TEXT NOT NULL DEFAULT '[]',
    sources_json TEXT NOT NULL DEFAULT '[]',
    target_outbound_tag TEXT NOT NULL,
    failover_policy TEXT NOT NULL DEFAULT 'none' CHECK (failover_policy IN ('none', 'failover')),
    backup_outbound_tag TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_routes_priority ON routes(priority ASC, created_at ASC);

CREATE TABLE route_nodes (
    route_id TEXT NOT NULL REFERENCES routes(id) ON DELETE CASCADE,
    node_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    PRIMARY KEY(route_id, node_uuid)
);

CREATE TABLE route_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    route_id TEXT NOT NULL REFERENCES routes(id) ON DELETE CASCADE,
    inbound_id TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    virtual_inbound_id INTEGER REFERENCES virtual_inbounds(id) ON DELETE CASCADE
);
CREATE INDEX idx_route_sources_route ON route_sources(route_id);

-- ============================================================================
-- 4. Host Firewall, SSH Whitelist & Dynamic Protection (7 tables)
-- ============================================================================

CREATE TABLE firewall_node_policies (
    node_uuid TEXT PRIMARY KEY REFERENCES servers(uuid) ON DELETE CASCADE,
    revision INTEGER NOT NULL DEFAULT 1,
    default_deny_v4 INTEGER NOT NULL DEFAULT 0 CHECK (default_deny_v4 IN (0, 1)),
    default_deny_v6 INTEGER NOT NULL DEFAULT 0 CHECK (default_deny_v6 IN (0, 1)),
    block_ping_v4 INTEGER NOT NULL DEFAULT 0 CHECK (block_ping_v4 IN (0, 1)),
    block_ping_v6 INTEGER NOT NULL DEFAULT 0 CHECK (block_ping_v6 IN (0, 1)),
    updated_at TEXT NOT NULL
);

CREATE TABLE firewall_rules (
    id TEXT PRIMARY KEY,
    node_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    origin TEXT NOT NULL CHECK (origin IN ('web', 'imported', 'inbound', 'file', 'host')),
    inbound_id TEXT REFERENCES inbounds(id) ON DELETE CASCADE,
    action TEXT NOT NULL CHECK (action IN ('allow', 'deny')),
    protocol TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp')),
    port TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    stack TEXT NOT NULL CHECK (stack IN ('v4', 'v6')),
    priority INTEGER NOT NULL DEFAULT 100 CHECK (priority BETWEEN 1 AND 9999),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    comment TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_firewall_rules_node ON firewall_rules(node_uuid, priority);

CREATE TABLE ssh_whitelist_entries (
    id TEXT PRIMARY KEY,
    scope TEXT NOT NULL CHECK (scope IN ('global', 'node')),
    node_uuid TEXT REFERENCES servers(uuid) ON DELETE CASCADE,
    cidr TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE ssh_temp_grants (
    id TEXT PRIMARY KEY,
    node_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    scope TEXT NOT NULL CHECK (scope IN ('my_ip', 'all')),
    client_ip TEXT NOT NULL DEFAULT '',
    ttl_sec INTEGER NOT NULL CHECK (ttl_sec > 0),
    source TEXT NOT NULL CHECK (source IN ('panel', 'cf_2fa')),
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_ssh_temp_grants_node ON ssh_temp_grants(node_uuid, expires_at);

CREATE TABLE protection_groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    revision INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE protection_node_configs (
    node_uuid TEXT PRIMARY KEY REFERENCES servers(uuid) ON DELETE CASCADE,
    revision INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    runtime_enabled INTEGER NOT NULL DEFAULT 0 CHECK (runtime_enabled IN (0, 1)),
    whitelist_json TEXT NOT NULL DEFAULT '[]',
    policies_json TEXT NOT NULL DEFAULT '[]',
    log_sources_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL
);

CREATE TABLE protection_bans (
    id TEXT PRIMARY KEY,
    node_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    group_id TEXT REFERENCES protection_groups(id) ON DELETE SET NULL,
    ip TEXT NOT NULL,
    reason_type TEXT NOT NULL CHECK (reason_type IN ('local', 'shared', 'manual')),
    detail TEXT NOT NULL DEFAULT '',
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_protection_bans_node ON protection_bans(node_uuid, expires_at);

-- ============================================================================
-- 5. Monitor, Return Route, Alerts & Telegram Single-Channel 4-Event Notify (6 tables)
-- ============================================================================

CREATE TABLE monitor_targets (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('latency', 'return_route')),
    name TEXT NOT NULL,
    target TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'tcping' CHECK (mode IN ('icmp', 'tcping', 'httping', 'traceroute')),
    ip_version INTEGER NOT NULL DEFAULT 4 CHECK (ip_version IN (4, 6)),
    isp TEXT NOT NULL DEFAULT '',
    expected_route TEXT NOT NULL DEFAULT '',
    default_on INTEGER NOT NULL DEFAULT 0 CHECK (default_on IN (0, 1)),
    apply_to_new INTEGER NOT NULL DEFAULT 0 CHECK (apply_to_new IN (0, 1)),
    interval_sec INTEGER NOT NULL DEFAULT 60 CHECK (interval_sec > 0),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE monitor_bindings (
    target_id TEXT NOT NULL REFERENCES monitor_targets(id) ON DELETE CASCADE,
    node_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    check_cn_reachability INTEGER NOT NULL DEFAULT 0 CHECK (check_cn_reachability IN (0, 1)),
    created_at TEXT NOT NULL,
    PRIMARY KEY(target_id, node_uuid)
);

CREATE TABLE return_route_states (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    target_id TEXT NOT NULL REFERENCES monitor_targets(id) ON DELETE CASCADE,
    current_route TEXT NOT NULL DEFAULT '',
    expected_route TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'normal' CHECK (state IN ('normal', 'switched', 'observing', 'suspected_blocked')),
    consecutive_mismatch INTEGER NOT NULL DEFAULT 0,
    consecutive_recovery INTEGER NOT NULL DEFAULT 0,
    notified_anomaly INTEGER NOT NULL DEFAULT 0 CHECK (notified_anomaly IN (0, 1)),
    last_checked_at TEXT,
    updated_at TEXT NOT NULL,
    UNIQUE(node_uuid, target_id)
);

CREATE TABLE alert_rules (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('offline', 'load', 'latency', 'return_route', 'traffic')),
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    config_json TEXT NOT NULL DEFAULT '{}',
    silence_mode TEXT NOT NULL DEFAULT 'off' CHECK (silence_mode IN ('off', '24h', '3d', '7d', 'forever')),
    silence_until TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE alert_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL CHECK (kind IN ('offline', 'load', 'latency', 'return_route', 'traffic', 'login', 'renewal')),
    node_uuid TEXT REFERENCES servers(uuid) ON DELETE CASCADE,
    severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical', 'recovery')),
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_alert_events_created ON alert_events(created_at DESC);

CREATE TABLE notify_telegram_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    bot_token_enc TEXT NOT NULL DEFAULT '',
    chat_id TEXT NOT NULL DEFAULT '',
    message_thread_id TEXT NOT NULL DEFAULT '',
    api_base_url TEXT NOT NULL DEFAULT 'https://api.telegram.org',
    event_login INTEGER NOT NULL DEFAULT 1 CHECK (event_login IN (0, 1)),
    event_node_online_offline INTEGER NOT NULL DEFAULT 1 CHECK (event_node_online_offline IN (0, 1)),
    event_renewal_expiry INTEGER NOT NULL DEFAULT 1 CHECK (event_renewal_expiry IN (0, 1)),
    event_return_route INTEGER NOT NULL DEFAULT 1 CHECK (event_return_route IN (0, 1)),
    silence_mode TEXT NOT NULL DEFAULT 'off' CHECK (silence_mode IN ('off', '24h', '3d', '7d', 'forever')),
    silence_until TEXT,
    updated_at TEXT NOT NULL
);

-- ============================================================================
-- 6. Cash-Basis Billing Cost Center (3 tables) — NO red-ink / daily accrual / BillingPriceVersion
-- ============================================================================

CREATE TABLE billing_records (
    id TEXT PRIMARY KEY,
    server_uuid TEXT REFERENCES servers(uuid) ON DELETE SET NULL,
    server_name TEXT NOT NULL DEFAULT '',
    paid_date TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('renewal', 'ip_change', 'traffic_reset', 'one_time')),
    amount_micros INTEGER NOT NULL CHECK (amount_micros >= 0),
    currency TEXT NOT NULL DEFAULT 'USD',
    fx_rate_usd TEXT NOT NULL DEFAULT '1',
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_billing_records_paid_date ON billing_records(paid_date DESC);

CREATE TABLE fx_rate_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    base_currency TEXT NOT NULL DEFAULT 'USD',
    rates_json TEXT NOT NULL,
    fetched_at TEXT NOT NULL
);

CREATE TABLE renewal_plan_selections (
    target_month TEXT NOT NULL,
    server_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    selected INTEGER NOT NULL DEFAULT 1 CHECK (selected IN (0, 1)),
    updated_at TEXT NOT NULL,
    PRIMARY KEY(target_month, server_uuid)
);

-- ============================================================================
-- 7. Cloudflare Credentials Pool & Isolated Edge KV Config (2 tables)
-- ============================================================================

CREATE TABLE cf_credentials (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    root_domain TEXT NOT NULL,
    zone_id TEXT NOT NULL,
    account_id TEXT NOT NULL DEFAULT '',
    token_enc TEXT NOT NULL,
    token_masked TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'unknown',
    last_verified_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE cf_edge_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    sub_mode TEXT NOT NULL DEFAULT 'panel' CHECK (sub_mode IN ('panel', 'cf_kv')),
    sub_base_url TEXT NOT NULL DEFAULT '',
    sub_path TEXT NOT NULL DEFAULT 's',
    public_kv_account_id TEXT NOT NULL DEFAULT '',
    public_kv_namespace_id TEXT NOT NULL DEFAULT '',
    public_kv_token_enc TEXT NOT NULL DEFAULT '',
    probe_push_interval_min INTEGER NOT NULL DEFAULT 3 CHECK (probe_push_interval_min BETWEEN 1 AND 10),
    probe_admin_uuid TEXT NOT NULL DEFAULT '',
    ssh_kv_account_id TEXT NOT NULL DEFAULT '',
    ssh_kv_namespace_id TEXT NOT NULL DEFAULT '',
    ssh_kv_token_enc TEXT NOT NULL DEFAULT '',
    ssh_totp_secret_enc TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
