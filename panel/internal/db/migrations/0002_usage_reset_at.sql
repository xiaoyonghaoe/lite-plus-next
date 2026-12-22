-- Migration 0002: Track user traffic reset cutoff timestamp so Subscription-Userinfo
-- and landing page immediately zero upload/download after reset-usage or monthly reset.
ALTER TABLE proxy_users ADD COLUMN usage_reset_at TEXT;
