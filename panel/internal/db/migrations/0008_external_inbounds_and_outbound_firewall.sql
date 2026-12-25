-- no_foreign_keys
-- Migration 0008:
-- 1. Support external (unmanaged, subscription-only) inbounds in `inbounds` table
--    (source_type = 'managed' | 'external', nullable node_uuid, core = 'external').
-- 2. Separate inbound public firewall flag (`firewall_public`) and external-inbound whitelist
--    (`firewall_allow_external_inbounds_json`) from outbound-driven firewall allowlists.
-- 3. Add `outbounds.firewall_auto_allow` for automatic landing-inbound firewall whitelist linkage.
-- 4. Extend `firewall_rules` with `origin = 'outbound'`, `outbound_id`, and `source_inbound_id`.

CREATE TABLE inbounds_new (
    id TEXT PRIMARY KEY,
    source_type TEXT NOT NULL DEFAULT 'managed' CHECK (source_type IN ('managed', 'external')),
    node_uuid TEXT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    sort_index INTEGER NOT NULL DEFAULT 0,
    protocol TEXT NOT NULL CHECK (protocol IN ('vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'tuic', 'anytls', 'http', 'socks', 'mtproto')),
    core TEXT NOT NULL CHECK (core IN ('xray', 'sing-box', 'mtproto', 'external')),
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
    firewall_public INTEGER NOT NULL DEFAULT 0 CHECK (firewall_public IN (0, 1)),
    firewall_allow_nodes_json TEXT NOT NULL DEFAULT '[]',
    firewall_allow_external_inbounds_json TEXT NOT NULL DEFAULT '[]',
    max_conns_per_ip INTEGER NOT NULL DEFAULT 50 CHECK (max_conns_per_ip >= 0),
    settings_json TEXT NOT NULL DEFAULT '{}',
    secrets_enc TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (
        (source_type = 'managed' AND node_uuid IS NOT NULL AND node_uuid != '') OR
        (source_type = 'external' AND node_uuid IS NULL)
    )
);

INSERT INTO inbounds_new (
    id, source_type, node_uuid, name, enabled, sort_index, protocol, core, listen, stack, port,
    transport, security, cert_id, flow, share_strategy, public_host, public_port,
    firewall_allow, firewall_public, firewall_allow_nodes_json, firewall_allow_external_inbounds_json,
    max_conns_per_ip, settings_json, secrets_enc, created_at, updated_at
)
SELECT
    id,
    'managed',
    node_uuid,
    name,
    enabled,
    sort_index,
    protocol,
    core,
    listen,
    stack,
    port,
    transport,
    security,
    cert_id,
    flow,
    share_strategy,
    public_host,
    public_port,
    firewall_allow,
    CASE
        WHEN firewall_allow = 1 AND (TRIM(firewall_allow_nodes_json) = '' OR TRIM(firewall_allow_nodes_json) = '[]') THEN 1
        ELSE 0
    END,
    firewall_allow_nodes_json,
    '[]',
    max_conns_per_ip,
    settings_json,
    secrets_enc,
    created_at,
    updated_at
FROM inbounds;

DROP TABLE inbounds;
ALTER TABLE inbounds_new RENAME TO inbounds;
CREATE INDEX idx_inbounds_node ON inbounds(node_uuid, sort_index);
CREATE INDEX idx_inbounds_source_sort ON inbounds(source_type, sort_index);

ALTER TABLE outbounds ADD COLUMN firewall_auto_allow INTEGER NOT NULL DEFAULT 0 CHECK (firewall_auto_allow IN (0, 1));

-- Auto-preserve existing relay-to-landing whitelist linkage by marking matching imported outbounds as firewall_auto_allow = 1.
UPDATE outbounds
SET firewall_auto_allow = 1
WHERE enabled = 1
  AND source_inbound_id IS NOT NULL
  AND source_inbound_id != ''
  AND EXISTS (
      SELECT 1
      FROM inbounds i
      JOIN outbound_nodes onode ON onode.outbound_id = outbounds.id
      WHERE i.id = outbounds.source_inbound_id
        AND i.firewall_allow = 1
        AND TRIM(i.firewall_allow_nodes_json) != ''
        AND TRIM(i.firewall_allow_nodes_json) != '[]'
        AND instr(i.firewall_allow_nodes_json, '"' || onode.node_uuid || '"') > 0
  );

CREATE TABLE firewall_rules_new (
    id TEXT PRIMARY KEY,
    node_uuid TEXT NOT NULL REFERENCES servers(uuid) ON DELETE CASCADE,
    origin TEXT NOT NULL CHECK (origin IN ('web', 'imported', 'inbound', 'outbound', 'file', 'host')),
    inbound_id TEXT REFERENCES inbounds(id) ON DELETE CASCADE,
    outbound_id TEXT REFERENCES outbounds(id) ON DELETE CASCADE,
    source_inbound_id TEXT REFERENCES inbounds(id) ON DELETE CASCADE,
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

INSERT INTO firewall_rules_new (
    id, node_uuid, origin, inbound_id, outbound_id, source_inbound_id,
    action, protocol, port, source, stack, priority, enabled, comment, created_at, updated_at
)
SELECT
    id, node_uuid, origin, inbound_id, NULL, NULL,
    action, protocol, port, source, stack, priority, enabled, comment, created_at, updated_at
FROM firewall_rules;

DROP TABLE firewall_rules;
ALTER TABLE firewall_rules_new RENAME TO firewall_rules;
CREATE INDEX idx_firewall_rules_node ON firewall_rules(node_uuid, priority);
CREATE INDEX idx_firewall_rules_inbound ON firewall_rules(inbound_id);
CREATE INDEX idx_firewall_rules_outbound ON firewall_rules(outbound_id);
