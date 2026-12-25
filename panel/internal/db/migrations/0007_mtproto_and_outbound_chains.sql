-- no_foreign_keys
-- Migration 0007:
-- 1. Allow 'mtproto' in inbounds.protocol and inbounds.core (via safe table rebuild with FK checks suspended).
-- 2. Add outbounds.via_outbound_id for multi-hop chained dialing (DAG, ON DELETE RESTRICT).

CREATE TABLE inbounds_new (
    id TEXT PRIMARY KEY,
    node_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    sort_index INTEGER NOT NULL DEFAULT 0,
    protocol TEXT NOT NULL CHECK (protocol IN ('vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'tuic', 'anytls', 'http', 'socks', 'mtproto')),
    core TEXT NOT NULL CHECK (core IN ('xray', 'sing-box', 'mtproto')),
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

INSERT INTO inbounds_new (
    id, node_uuid, name, enabled, sort_index, protocol, core, listen, stack, port,
    transport, security, cert_id, flow, share_strategy, public_host, public_port,
    firewall_allow, firewall_allow_nodes_json, max_conns_per_ip, settings_json, secrets_enc,
    created_at, updated_at
)
SELECT
    id, node_uuid, name, enabled, sort_index, protocol, core, listen, stack, port,
    transport, security, cert_id, flow, share_strategy, public_host, public_port,
    firewall_allow, firewall_allow_nodes_json, max_conns_per_ip, settings_json, secrets_enc,
    created_at, updated_at
FROM inbounds;

DROP TABLE inbounds;
ALTER TABLE inbounds_new RENAME TO inbounds;
CREATE INDEX idx_inbounds_node ON inbounds(node_uuid, sort_index);

ALTER TABLE outbounds ADD COLUMN via_outbound_id TEXT REFERENCES outbounds(id) ON DELETE RESTRICT;
CREATE INDEX idx_outbounds_via ON outbounds(via_outbound_id);
