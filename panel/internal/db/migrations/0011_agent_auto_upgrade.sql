-- Migration 0011:
-- Panel-driven non-root Agent auto-upgrade policy, version tracking, and live state persistence.
-- Default upgrade_mode is 'manual' (click-to-upgrade) with upgrade_auto_stage=1 (silent pre-download).

ALTER TABLE servers ADD COLUMN agent_version TEXT NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN upgrade_mode TEXT NOT NULL DEFAULT 'manual'
    CHECK (upgrade_mode IN ('manual','idle','window','window_idle','immediate'));
ALTER TABLE servers ADD COLUMN upgrade_auto_stage INTEGER NOT NULL DEFAULT 1
    CHECK (upgrade_auto_stage IN (0,1));
ALTER TABLE servers ADD COLUMN upgrade_idle_seconds INTEGER NOT NULL DEFAULT 180;
ALTER TABLE servers ADD COLUMN upgrade_window_start TEXT NOT NULL DEFAULT '03:00';
ALTER TABLE servers ADD COLUMN upgrade_window_end TEXT NOT NULL DEFAULT '05:00';
ALTER TABLE servers ADD COLUMN upgrade_timezone TEXT NOT NULL DEFAULT 'Asia/Shanghai';
ALTER TABLE servers ADD COLUMN upgrade_status TEXT NOT NULL DEFAULT 'idle';
ALTER TABLE servers ADD COLUMN upgrade_staged_version TEXT NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN upgrade_error TEXT NOT NULL DEFAULT '';
