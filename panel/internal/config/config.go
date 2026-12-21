package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config holds runtime configuration for lite-panel.
type Config struct {
	ListenAddr         string
	DataDir            string
	DBPath             string
	MasterKeyFile      string
	MasterKeyHex       string
	RPID               string
	RPDisplayName      string
	RPOrigins          []string
	CookieSecure       bool
	SessionTTL         time.Duration
	SessionIdleTTL     time.Duration
	StepUpTTL          time.Duration
	CORSAllowedOrigins []string
	StaticWebDir       string
}

// LoadFromEnv loads panel configuration from environment variables with safe defaults.
func LoadFromEnv() Config {
	dataDir := envOr("LITE_DATA_DIR", "./data")
	dbPath := envOr("LITE_DB_PATH", filepath.Join(dataDir, "panel.db"))
	masterKeyFile := envOr("LITE_MASTER_KEY_FILE", filepath.Join(dataDir, "master.key"))

	rpID := envOr("LITE_RP_ID", "localhost")
	rpOrigins := splitCSV(envOr("LITE_RP_ORIGINS", "http://localhost:5173,http://localhost:8080,https://localhost:37888"))
	corsOrigins := splitCSV(os.Getenv("LITE_CORS_ALLOWED_ORIGINS"))

	return Config{
		ListenAddr:         envOr("LITE_LISTEN_ADDR", "127.0.0.1:8080"),
		DataDir:            dataDir,
		DBPath:             dbPath,
		MasterKeyFile:      masterKeyFile,
		MasterKeyHex:       strings.TrimSpace(os.Getenv("LITE_MASTER_KEY_HEX")),
		RPID:               rpID,
		RPDisplayName:      envOr("LITE_RP_DISPLAY_NAME", "Lite-Plus Next"),
		RPOrigins:          rpOrigins,
		CookieSecure:       envBool("LITE_COOKIE_SECURE", false),
		SessionTTL:         envDuration("LITE_SESSION_TTL", 24*time.Hour),
		SessionIdleTTL:     envDuration("LITE_SESSION_IDLE_TTL", 4*time.Hour),
		StepUpTTL:          envDuration("LITE_STEP_UP_TTL", 10*time.Minute),
		CORSAllowedOrigins: corsOrigins,
		StaticWebDir:       strings.TrimSpace(os.Getenv("LITE_STATIC_WEB_DIR")),
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func envDuration(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
