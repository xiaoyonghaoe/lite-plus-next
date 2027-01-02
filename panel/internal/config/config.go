package config

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	RandomHighPortMin = 20000
	RandomHighPortMax = 59999
	panelPortFilename = "panel.port"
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
	TrustedProxies     []string
	StaticWebDir       string
	ASNMMDBPath        string

	// Built-in HTTPS / TLS settings (zero plain HTTP in production).
	TLSEnabled       bool
	TLSDomain        string
	TLSPublicIP      string
	TLSCertFile      string
	TLSKeyFile       string
	HTTPRedirectAddr string
	RandomPort       bool
}

// LoadFromEnv loads panel configuration from environment variables with safe defaults.
// When LITE_LISTEN_ADDR is unset (and TLS or LITE_RANDOM_PORT is enabled) or specifies port :0,
// a cryptographically random high TCP port in 20000..59999 is generated, verified bindable,
// and persisted to <DATA_DIR>/panel.port (0600) so restarts reuse the exact same port.
func LoadFromEnv() Config {
	rawListenAddr := strings.TrimSpace(os.Getenv("LITE_LISTEN_ADDR"))
	dataDir := envOr("LITE_DATA_DIR", "./data")
	dbPath := envOr("LITE_DB_PATH", filepath.Join(dataDir, "panel.db"))
	masterKeyFile := envOr("LITE_MASTER_KEY_FILE", filepath.Join(dataDir, "master.key"))

	randomPort := envBool("LITE_RANDOM_PORT", false)
	tlsEnvRaw := strings.TrimSpace(os.Getenv("LITE_TLS_ENABLED"))

	listenAddr := rawListenAddr
	if listenAddr == "" {
		if randomPort || strings.EqualFold(tlsEnvRaw, "true") || tlsEnvRaw == "1" {
			listenAddr = ":0"
		} else {
			listenAddr = "127.0.0.1:8080"
		}
	}

	// TLS defaults to false ONLY when LITE_LISTEN_ADDR is loopback for local dev/tests;
	// non-loopback production binds default to HTTPS, and LITE_TLS_ENABLED=true always enforces HTTPS.
	defaultTLSEnabled := !IsLoopbackListenAddr(listenAddr)
	tlsEnabled := envBool("LITE_TLS_ENABLED", defaultTLSEnabled)
	tlsDomain := normalizeDomain(os.Getenv("LITE_TLS_DOMAIN"))
	tlsPublicIP := strings.TrimSpace(os.Getenv("LITE_TLS_PUBLIC_IP"))
	tlsCertFile := strings.TrimSpace(os.Getenv("LITE_TLS_CERT_FILE"))
	tlsKeyFile := strings.TrimSpace(os.Getenv("LITE_TLS_KEY_FILE"))
	httpRedirectAddr := strings.TrimSpace(os.Getenv("LITE_HTTP_REDIRECT_ADDR"))

	explicitRPID := strings.TrimSpace(os.Getenv("LITE_RP_ID"))
	rpID := explicitRPID
	if rpID == "" {
		if tlsEnabled && tlsDomain != "" {
			rpID = tlsDomain
		} else {
			rpID = "localhost"
		}
	}

	rpOrigins := splitCSV(envOr("LITE_RP_ORIGINS", "http://localhost:5173,http://localhost:8080,https://localhost:37888"))
	corsOrigins := splitCSV(os.Getenv("LITE_CORS_ALLOWED_ORIGINS"))
	trustedProxies := splitCSV(os.Getenv("LITE_TRUSTED_PROXIES"))

	cfg := Config{
		ListenAddr:         listenAddr,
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
		TrustedProxies:     trustedProxies,
		StaticWebDir:       strings.TrimSpace(os.Getenv("LITE_STATIC_WEB_DIR")),
		ASNMMDBPath:        envOr("LITE_ASN_MMDB_PATH", ""),
		TLSEnabled:         tlsEnabled,
		TLSDomain:          tlsDomain,
		TLSPublicIP:        tlsPublicIP,
		TLSCertFile:        tlsCertFile,
		TLSKeyFile:         tlsKeyFile,
		HTTPRedirectAddr:   httpRedirectAddr,
		RandomPort:         randomPort,
	}

	if shouldResolveRandomPort(rawListenAddr, listenAddr, tlsEnabled, randomPort) {
		_, _ = cfg.EnsurePersistedRandomPort()
	}
	cfg.ApplyTLSDefaults(explicitRPID != "")
	return cfg
}

func shouldResolveRandomPort(rawListenAddr, listenAddr string, tlsEnabled, randomPort bool) bool {
	if randomPort {
		return true
	}
	if ExtractListenPort(listenAddr) == "0" {
		return true
	}
	if rawListenAddr == "" && tlsEnabled {
		return true
	}
	return false
}

// EnsurePersistedRandomPort resolves a persisted high TCP port in 20000..59999 from <DataDir>/panel.port,
// or generates a new cryptographically random bindable port and writes it atomically with 0600 permissions.
// Updates c.ListenAddr and refreshes TLS RPOrigins accordingly.
func (c *Config) EnsurePersistedRandomPort() (int, error) {
	dataDir := strings.TrimSpace(c.DataDir)
	if dataDir == "" {
		dataDir = "./data"
	}
	bindHost := extractListenHost(c.ListenAddr)
	portPath := filepath.Join(dataDir, panelPortFilename)

	if raw, err := os.ReadFile(portPath); err == nil {
		if p, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && p >= RandomHighPortMin && p <= RandomHighPortMax {
			c.ListenAddr = net.JoinHostPort(bindHost, strconv.Itoa(p))
			return p, nil
		}
	}

	port, err := pickBindableRandomHighPort(bindHost)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return 0, fmt.Errorf("create data dir for panel.port: %w", err)
	}
	if err := os.WriteFile(portPath, []byte(strconv.Itoa(port)+"\n"), 0o600); err != nil {
		return 0, fmt.Errorf("persist panel.port: %w", err)
	}
	_ = os.Chmod(portPath, 0o600)

	c.ListenAddr = net.JoinHostPort(bindHost, strconv.Itoa(port))
	return port, nil
}

func pickBindableRandomHighPort(bindHost string) (int, error) {
	span := big.NewInt(int64(RandomHighPortMax - RandomHighPortMin + 1))
	for attempt := 0; attempt < 64; attempt++ {
		n, err := rand.Int(rand.Reader, span)
		if err != nil {
			return 0, fmt.Errorf("generate random high port: %w", err)
		}
		candidate := RandomHighPortMin + int(n.Int64())
		addr := net.JoinHostPort(bindHost, strconv.Itoa(candidate))
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		_ = ln.Close()
		return candidate, nil
	}
	return 0, fmt.Errorf("failed to find an available TCP port in %d..%d", RandomHighPortMin, RandomHighPortMax)
}

// StartupURL returns the human-facing panel URL (https:// when TLS is enabled, http:// for local loopback).
func (c Config) StartupURL() string {
	scheme := "http"
	if c.TLSEnabled {
		scheme = "https"
	}
	host := ""
	if c.TLSEnabled {
		if c.TLSDomain != "" {
			host = c.TLSDomain
		} else if c.TLSPublicIP != "" {
			host = c.TLSPublicIP
		}
	}
	if host == "" {
		h := extractListenHost(c.ListenAddr)
		if h == "" || h == "0.0.0.0" || h == "::" {
			host = "127.0.0.1"
		} else {
			host = h
		}
	}
	hostFormatted := formatURLHost(host)
	port := ExtractListenPort(c.ListenAddr)
	if port == "" || (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		return scheme + "://" + hostFormatted
	}
	return scheme + "://" + hostFormatted + ":" + port
}

func extractListenHost(listenAddr string) string {
	trimmed := strings.TrimSpace(listenAddr)
	if trimmed == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(trimmed)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.Trim(host, "[]"))
}

// ApplyTLSDefaults enforces CookieSecure=true when TLSEnabled is true, derives RPID from TLSDomain
// when not explicitly configured, and appends HTTPS RPOrigins for TLSDomain and TLSPublicIP.
func (c *Config) ApplyTLSDefaults(explicitRPID bool) {
	c.TLSDomain = normalizeDomain(c.TLSDomain)
	c.TLSPublicIP = strings.TrimSpace(c.TLSPublicIP)
	if !c.TLSEnabled {
		return
	}
	c.CookieSecure = true
	if !explicitRPID && c.TLSDomain != "" && (c.RPID == "" || c.RPID == "localhost") {
		c.RPID = c.TLSDomain
	}

	port := ExtractListenPort(c.ListenAddr)
	if port != "" && port != "0" {
		c.RPOrigins = appendUniqueOrigin(c.RPOrigins, "https://localhost:"+port)
		c.RPOrigins = appendUniqueOrigin(c.RPOrigins, "https://127.0.0.1:"+port)
		if listenHost := extractListenHost(c.ListenAddr); listenHost != "" && listenHost != "0.0.0.0" && listenHost != "::" {
			c.RPOrigins = appendUniqueOrigin(c.RPOrigins, "https://"+formatURLHost(listenHost)+":"+port)
		}
	}
	if port == "" || port == "443" {
		c.RPOrigins = appendUniqueOrigin(c.RPOrigins, "https://localhost")
		c.RPOrigins = appendUniqueOrigin(c.RPOrigins, "https://127.0.0.1")
	}
	if c.TLSDomain != "" {
		if port != "" && port != "0" {
			c.RPOrigins = appendUniqueOrigin(c.RPOrigins, "https://"+c.TLSDomain+":"+port)
		}
		c.RPOrigins = appendUniqueOrigin(c.RPOrigins, "https://"+c.TLSDomain)
	}
	if c.TLSPublicIP != "" {
		ipHost := formatURLHost(c.TLSPublicIP)
		if port != "" && port != "0" {
			c.RPOrigins = appendUniqueOrigin(c.RPOrigins, "https://"+ipHost+":"+port)
		}
		if port == "" || port == "443" {
			c.RPOrigins = appendUniqueOrigin(c.RPOrigins, "https://"+ipHost)
		}
	}
}

// IsLoopbackListenAddr reports whether listenAddr binds strictly to a loopback interface
// (e.g. 127.0.0.1:8080, [::1]:8080, localhost:8080). Wildcard binds like :8080 or 0.0.0.0:8080 return false.
func IsLoopbackListenAddr(listenAddr string) bool {
	trimmed := strings.TrimSpace(listenAddr)
	if trimmed == "" {
		return true
	}
	host, _, err := net.SplitHostPort(trimmed)
	if err != nil {
		host = trimmed
	}
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// ExtractListenPort extracts the TCP port component from a listen address (e.g. ":37888" -> "37888").
func ExtractListenPort(listenAddr string) string {
	trimmed := strings.TrimSpace(listenAddr)
	if trimmed == "" {
		return ""
	}
	_, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(port)
}

func normalizeDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	if idx := strings.IndexByte(d, '/'); idx >= 0 {
		d = d[:idx]
	}
	d = strings.TrimSuffix(d, ".")
	return strings.TrimSpace(d)
}

func formatURLHost(host string) string {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if strings.Contains(h, ":") {
		return "[" + h + "]"
	}
	return h
}

func appendUniqueOrigin(list []string, origin string) []string {
	for _, existing := range list {
		if existing == origin {
			return list
		}
	}
	return append(list, origin)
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
