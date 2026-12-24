-- Migration 0006: Add probe_enabled / sub_enabled switches and ssh_totp_synced_at
-- so public probe push and subscription distribution can be toggled independently,
-- and SSH 2FA shares the administrator's TOTP 2FA secret cleanly.

ALTER TABLE cf_edge_config ADD COLUMN probe_enabled INTEGER NOT NULL DEFAULT 1;
ALTER TABLE cf_edge_config ADD COLUMN sub_enabled INTEGER NOT NULL DEFAULT 1;
ALTER TABLE cf_edge_config ADD COLUMN ssh_totp_synced_at TEXT NOT NULL DEFAULT '';
