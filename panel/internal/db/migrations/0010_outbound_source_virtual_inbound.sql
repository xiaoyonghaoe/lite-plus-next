-- Migration 0010:
-- Support linking outbounds directly to a specific virtual inbound on a managed landing server
-- so upstream relays / RouteGroups can route traffic into a virtual inbound's dedicated downstream route.

ALTER TABLE outbounds ADD COLUMN source_virtual_inbound_id INTEGER REFERENCES virtual_inbounds(id) ON DELETE SET NULL;
CREATE INDEX idx_outbounds_source_virtual_inbound ON outbounds(source_inbound_id, source_virtual_inbound_id);
