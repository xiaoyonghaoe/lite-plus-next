-- Add per-node alert silence rules and Telegram inline keyboard callback toggle.
ALTER TABLE notify_telegram_config
    ADD COLUMN enable_inline_actions INTEGER NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS notify_node_silences (
    node_uuid   TEXT NOT NULL,
    scope       TEXT NOT NULL CHECK (scope IN ('all', 'latency')),
    until_at    TEXT,
    reason      TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL DEFAULT 'admin',
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (node_uuid, scope),
    FOREIGN KEY (node_uuid) REFERENCES servers(uuid) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_notify_node_silences_until
    ON notify_node_silences(until_at);
