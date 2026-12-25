-- Migration 0009:
-- 1. Dynamic GeoData-driven firewall rules on inbounds (`firewall_geo_rules_json`) and `firewall_rules` (`source_kind`, `source_ref`).
-- 2. Virtual Route Groups (`route_groups` + 1:1 `route_group_bindings` + `routes.group_id`) for infinite canvas routing orchestration.
-- 3. Infinite canvas layout persistence (`topology_canvas_layouts`).

ALTER TABLE inbounds ADD COLUMN firewall_geo_rules_json TEXT NOT NULL DEFAULT '[]';

ALTER TABLE firewall_rules ADD COLUMN source_kind TEXT NOT NULL DEFAULT 'cidr' CHECK (source_kind IN ('any', 'cidr', 'geoip', 'geoip_not'));
ALTER TABLE firewall_rules ADD COLUMN source_ref TEXT NOT NULL DEFAULT '';
UPDATE firewall_rules SET source_kind = 'any' WHERE TRIM(source) = '';

CREATE TABLE route_groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    inherit_global_base INTEGER NOT NULL DEFAULT 1 CHECK (inherit_global_base IN (0, 1)),
    final_outbound_tag TEXT NOT NULL DEFAULT 'direct',
    is_global_base INTEGER NOT NULL DEFAULT 0 CHECK (is_global_base IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE route_group_bindings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES route_groups(id) ON DELETE CASCADE,
    inbound_id TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    virtual_inbound_id INTEGER REFERENCES virtual_inbounds(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_route_group_bindings_phys ON route_group_bindings(inbound_id) WHERE virtual_inbound_id IS NULL;
CREATE UNIQUE INDEX idx_route_group_bindings_virt ON route_group_bindings(inbound_id, virtual_inbound_id) WHERE virtual_inbound_id IS NOT NULL;
CREATE INDEX idx_route_group_bindings_group ON route_group_bindings(group_id);

ALTER TABLE routes ADD COLUMN group_id TEXT NULL REFERENCES route_groups(id) ON DELETE CASCADE;
CREATE INDEX idx_routes_group ON routes(group_id, priority ASC);

CREATE TABLE topology_canvas_layouts (
    view_key TEXT PRIMARY KEY DEFAULT 'default',
    viewport_json TEXT NOT NULL DEFAULT '{}',
    positions_json TEXT NOT NULL DEFAULT '{}',
    ui_prefs_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);
