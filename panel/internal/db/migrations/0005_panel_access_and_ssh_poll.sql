-- Panel public access lockdown, system-managed admin proxy access routes, and configurable SSH 2FA KV polling.

CREATE TABLE IF NOT EXISTS panel_access_config (
    id                      INTEGER PRIMARY KEY CHECK (id = 1),
    block_public_panel      INTEGER NOT NULL DEFAULT 0 CHECK (block_public_panel IN (0, 1)),
    admin_proxy_only        INTEGER NOT NULL DEFAULT 0 CHECK (admin_proxy_only IN (0, 1)),
    admin_proxy_user_ids_json TEXT NOT NULL DEFAULT '[]',
    panel_host_override     TEXT NOT NULL DEFAULT '',
    updated_at              TEXT NOT NULL
);

ALTER TABLE routes ADD COLUMN system_managed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE routes ADD COLUMN system_kind    TEXT NOT NULL DEFAULT '';
ALTER TABLE routes ADD COLUMN user_ids_json  TEXT NOT NULL DEFAULT '[]';

ALTER TABLE cf_edge_config ADD COLUMN ssh_poll_interval_sec INTEGER NOT NULL DEFAULT 15;
ALTER TABLE cf_edge_config ADD COLUMN ssh_poll_max_daily    INTEGER NOT NULL DEFAULT 0;
