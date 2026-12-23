-- Enforce single-administrator invariant at the database engine level (prevents concurrent /install race).
CREATE TRIGGER IF NOT EXISTS trg_admins_single_row
BEFORE INSERT ON admins
WHEN (SELECT COUNT(1) FROM admins) >= 1
BEGIN
    SELECT RAISE(ABORT, 'only one admin account is allowed');
END;
