package db

import (
	"fmt"
	"time"
)

// NowUTC returns the current time truncated to UTC.
func NowUTC() time.Time {
	return time.Now().UTC()
}

// FormatUTC formats t in canonical RFC3339Nano UTC for SQLite TEXT columns.
func FormatUTC(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

// ParseUTC parses a canonical UTC timestamp stored in SQLite (RFC3339Nano or RFC3339).
func ParseUTC(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, fmt.Errorf("empty utc timestamp")
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse utc timestamp %q: %w", raw, err)
	}
	return t.UTC(), nil
}
