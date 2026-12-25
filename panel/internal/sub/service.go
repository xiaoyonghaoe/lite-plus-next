package sub

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/cf"
	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

// UserSubContext contains everything needed to render or sync a user's subscription.
type UserSubContext struct {
	UserID        string
	Username      string
	Status        string
	QuotaBytes    int64
	UsedBytes     int64
	UploadBytes   int64
	DownloadBytes int64
	ExpiresAt     *time.Time
	SubID         string
	RawToken      string
	SubBaseURL    string
	SubPath       string
	Nodes         []SubNode
}

// Service implements Milestone 4 Zero-Template Unified Subscription Engine.
type Service struct {
	db      *sql.DB
	keys    *crypto.KeyRing
	cfSvc   *cf.Service
	fetcher *UpstreamFetcher
	now     func() time.Time

	// CF KV debounced sync state
	kvMu              sync.Mutex
	kvPending         map[string]*kvDirtyState // userID -> state
	kvLastPush        map[string]*kvPushRecord // userID -> last pushed hash/usage/time
	kvDebounceDelay   time.Duration
	kvUsageThreshold  int64
	kvUsageMaxStale   time.Duration
	kvSweepInterval   time.Duration
}

// NewService creates a sub.Service with default SSRF-hardened UpstreamFetcher and KV throttle parameters.
func NewService(sqlDB *sql.DB, keys *crypto.KeyRing, cfSvc *cf.Service) *Service {
	return &Service{
		db:               sqlDB,
		keys:             keys,
		cfSvc:            cfSvc,
		fetcher:          NewUpstreamFetcher(),
		now:              db.NowUTC,
		kvPending:        make(map[string]*kvDirtyState),
		kvLastPush:       make(map[string]*kvPushRecord),
		kvDebounceDelay:  2 * time.Second,
		kvUsageThreshold: 10 * 1024 * 1024, // 10 MiB
		kvUsageMaxStale:  60 * time.Minute,
		kvSweepInterval:  2 * time.Minute,
	}
}

// SetFetcher overrides the upstream extra-links fetcher (useful for SSRF/cache tests).
func (s *Service) SetFetcher(f *UpstreamFetcher) {
	if f != nil {
		s.fetcher = f
	}
}

// SetClock overrides the clock (useful for deterministic expiry & KV throttle tests).
func (s *Service) SetClock(fn func() time.Time) {
	if fn != nil {
		s.now = fn
	}
}

// LookupByRawToken resolves a raw subscription token by SHA256(token), enforces active + expiry gate
// (lazily marking expired users as status='expired'), and hydrates UserSubContext.
// Returns (nil, nil) when access must return HTTP 404.
func (s *Service) LookupByRawToken(ctx context.Context, rawToken string) (*UserSubContext, error) {
	tok := strings.TrimSpace(rawToken)
	if tok == "" {
		return nil, nil
	}
	sum := sha256.Sum256([]byte(tok))
	tokHash := hex.EncodeToString(sum[:])

	var subID, userID string
	var subEnabled int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, enabled FROM user_subscriptions WHERE token_sha256 = ?
	`, tokHash).Scan(&subID, &userID, &subEnabled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if subEnabled != 1 {
		return nil, nil
	}

	uCtx, err := s.LoadUserSubContext(ctx, userID, subID, tok)
	if err != nil {
		return nil, err
	}
	if uCtx == nil {
		return nil, nil
	}

	now := s.now()
	if uCtx.ExpiresAt != nil && !uCtx.ExpiresAt.After(now) {
		// Lazy expiry status update per Spec Section 2.8.C.
		if uCtx.Status == "active" {
			_, _ = s.db.ExecContext(ctx, `
				UPDATE proxy_users SET status = 'expired', updated_at = ? WHERE id = ? AND status = 'active'
			`, db.FormatUTC(now), userID)
		}
		return nil, nil
	}
	if uCtx.Status != "active" {
		return nil, nil
	}
	return uCtx, nil
}

// LoadUserSubContext builds full subscription node list (granted inbounds/virtual inbounds + extra links)
// and real upload/download split for userID.
func (s *Service) LoadUserSubContext(ctx context.Context, userID, subID, rawToken string) (*UserSubContext, error) {
	var username, status string
	var quotaBytes, usedBytes int64
	var expAt, usageResetAt sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT username, status, quota_bytes, used_bytes, expires_at, usage_reset_at FROM proxy_users WHERE id = ?
	`, userID).Scan(&username, &status, &quotaBytes, &usedBytes, &expAt, &usageResetAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var expPtr *time.Time
	if expAt.Valid && expAt.String != "" {
		if t, perr := db.ParseUTC(expAt.String); perr == nil {
			expPtr = &t
		}
	}

	// If token was not passed (e.g. during background KV sync), decrypt from user_subscriptions.
	if rawToken == "" {
		var sID, enc string
		if qerr := s.db.QueryRowContext(ctx, `
			SELECT id, token_enc FROM user_subscriptions WHERE user_id = ? AND enabled = 1 ORDER BY created_at ASC LIMIT 1
		`, userID).Scan(&sID, &enc); qerr == nil {
			subID = sID
			if raw, derr := s.keys.Decrypt(crypto.PurposeUserCreds, enc, []byte("user_subscriptions:token:"+sID)); derr == nil {
				rawToken = string(raw)
			}
		}
	}

	// Compute real upload / download split from quota_ledgers after usage_reset_at;
	// after a reset (usage_reset_at set and used_bytes == 0), immediately report upload=0, download=0.
	var upBytes, downBytes int64
	resetCutoff := ""
	if usageResetAt.Valid {
		resetCutoff = strings.TrimSpace(usageResetAt.String)
	}
	if resetCutoff == "" || usedBytes > 0 {
		var ledgerUp, ledgerDown sql.NullInt64
		if resetCutoff != "" {
			_ = s.db.QueryRowContext(ctx, `
				SELECT COALESCE(SUM(upload_bytes), 0), COALESCE(SUM(download_bytes), 0)
				FROM quota_ledgers WHERE user_id = ? AND created_at > ?
			`, userID, resetCutoff).Scan(&ledgerUp, &ledgerDown)
		} else {
			_ = s.db.QueryRowContext(ctx, `
				SELECT COALESCE(SUM(upload_bytes), 0), COALESCE(SUM(download_bytes), 0)
				FROM quota_ledgers WHERE user_id = ?
			`, userID).Scan(&ledgerUp, &ledgerDown)
		}
		upBytes = ledgerUp.Int64
		downBytes = ledgerDown.Int64
		if upBytes+downBytes == 0 && usedBytes > 0 {
			downBytes = usedBytes
		}
	}

	// Load edge config for sub_base_url & sub_path.
	subBaseURL := ""
	subPath := "s"
	if s.cfSvc != nil {
		if ecfg, eerr := s.cfSvc.GetEdgeConfig(ctx); eerr == nil && ecfg != nil {
			subBaseURL = strings.TrimRight(ecfg.SubBaseURL, "/")
			if ecfg.SubPath != "" {
				subPath = strings.Trim(ecfg.SubPath, "/")
			}
		}
	}

	nodes, err := s.collectUserNodes(ctx, userID)
	if err != nil {
		return nil, err
	}

	return &UserSubContext{
		UserID:        userID,
		Username:      username,
		Status:        status,
		QuotaBytes:    quotaBytes,
		UsedBytes:     usedBytes,
		UploadBytes:   upBytes,
		DownloadBytes: downBytes,
		ExpiresAt:     expPtr,
		SubID:         subID,
		RawToken:      rawToken,
		SubBaseURL:    subBaseURL,
		SubPath:       subPath,
		Nodes:         nodes,
	}, nil
}

// collectUserNodes compiles all enabled granted physical/virtual/external inbounds plus active extra links.
func (s *Service) collectUserNodes(ctx context.Context, userID string) ([]SubNode, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT g.inbound_id, g.virtual_inbound_id,
		       i.source_type, i.name, i.protocol, i.listen, i.port, i.transport, i.security, i.flow,
		       i.share_strategy, i.public_host, i.public_port, i.settings_json, i.secrets_enc,
		       COALESCE(sv.ipv4, ''), COALESCE(sv.ipv6, ''),
		       COALESCE(ct.share_domain, ''), COALESCE(ct.domain, ''),
		       COALESCE(v.name, ''),
		       COALESCE(c.uuid, ''), COALESCE(c.secret_enc, '')
		FROM user_grants g
		JOIN inbounds i ON i.id = g.inbound_id
		LEFT JOIN servers sv ON sv.uuid = i.node_uuid
		LEFT JOIN certs ct ON ct.id = i.cert_id
		LEFT JOIN virtual_inbounds v ON v.id = g.virtual_inbound_id
		LEFT JOIN user_inbound_credentials c
		  ON c.user_id = g.user_id
		 AND c.inbound_id = g.inbound_id
		 AND ((g.virtual_inbound_id IS NULL AND c.virtual_inbound_id IS NULL)
		      OR g.virtual_inbound_id = c.virtual_inbound_id)
		WHERE g.user_id = ? AND i.enabled = 1 AND (i.source_type = 'external' OR c.enabled = 1)
		ORDER BY i.sort_index ASC, g.id ASC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	nodes := make([]SubNode, 0)
	for rows.Next() {
		var inboundID, sourceType, inbName, protocol, listen, transport, security, flow string
		var shareStrategy, publicHost, settingsJSON, inbSecEnc string
		var ipv4, ipv6, certShareDomain, certDomain, virtName string
		var credUUID, credSecEnc string
		var port, publicPort int
		var vid sql.NullInt64

		if err := rows.Scan(
			&inboundID, &vid,
			&sourceType, &inbName, &protocol, &listen, &port, &transport, &security, &flow,
			&shareStrategy, &publicHost, &publicPort, &settingsJSON, &inbSecEnc,
			&ipv4, &ipv6,
			&certShareDomain, &certDomain,
			&virtName,
			&credUUID, &credSecEnc,
		); err != nil {
			return nil, err
		}

		// Respect share_strategy == "none" (MTProto is kept here so landing page shows per-user tg://proxy,
		// while proxy subscription targets still filter out mtproto via nodeIncompatibleReason).
		if shareStrategy == "none" {
			continue
		}

		var st struct {
			TLSDomain        string `json:"tls_domain"`
			SNI              string `json:"sni"`
			ALPN             string `json:"alpn"`
			Fingerprint      string `json:"fingerprint"`
			RealityPublicKey string `json:"reality_public_key"`
			RealityShortID   string `json:"reality_short_id"`
			SpiderX          string `json:"spider_x"`
			WSPath           string `json:"ws_path"`
			WSHost           string `json:"ws_host"`
			GRPCService      string `json:"grpc_service"`
			HTTPPath         string `json:"http_path"`
			HTTPHost         string `json:"http_host"`
			HTTPMode         string `json:"http_mode"`
			SSMethod         string `json:"ss_method"`
			AnyTLSKeepalive  string `json:"anytls_keepalive"`
			ObfsType         string `json:"obfs_type"`
			ObfsPassword     string `json:"obfs_password"`
			CongestionCtrl   string `json:"congestion_control"`
			MTProtoDomain    string `json:"mtproto_domain"`
			VLESSEncryption  string `json:"vless_encryption"`
			XHTTPExtra       string `json:"xhttp_extra"`
			Insecure         bool   `json:"insecure"`
		}
		_ = json.Unmarshal([]byte(settingsJSON), &st)

		outPort := port
		if publicPort > 0 {
			outPort = publicPort
		}

		var serverHost, nodeUUID, password, staticUser string
		if sourceType == "external" {
			serverHost = strings.TrimSpace(publicHost)
			if serverHost == "" {
				continue
			}
			if inbSecEnc != "" {
				if rawSec, derr := s.keys.Decrypt(crypto.PurposeDBSecrets, inbSecEnc, []byte("inbounds:secrets:"+inboundID)); derr == nil {
					var extSec struct {
						ExternalUUID     string `json:"external_uuid"`
						ExternalPassword string `json:"external_password"`
						ExternalUsername string `json:"external_username"`
					}
					if json.Unmarshal(rawSec, &extSec) == nil {
						nodeUUID = extSec.ExternalUUID
						password = extSec.ExternalPassword
						staticUser = extSec.ExternalUsername
					}
				}
			}
		} else {
			// Resolve share host according to share_strategy: node / listen / other.
			serverHost = resolveShareHost(shareStrategy, publicHost, listen, st.TLSDomain, certShareDomain, certDomain, ipv4, ipv6)
			if serverHost == "" {
				continue
			}
			// Decrypt user's independent credential (zero derivation!).
			vKey := "phys"
			if vid.Valid {
				vKey = fmt.Sprintf("v%d", vid.Int64)
			}
			aad := []byte("user_inbound_credentials:" + userID + ":" + inboundID + ":" + vKey)
			plainBytes, err := s.keys.Decrypt(crypto.PurposeUserCreds, credSecEnc, aad)
			if err != nil {
				continue
			}
			plainSecret := string(plainBytes)
			nodeUUID = credUUID
			password = plainSecret

			// For SS-2022 EIH multi-user, client password is "<server_key>:<user_key>".
			if inbSecEnc != "" {
				if rawSec, derr := s.keys.Decrypt(crypto.PurposeDBSecrets, inbSecEnc, []byte("inbounds:secrets:"+inboundID)); derr == nil {
					var inbSec struct {
						SSServerKey   string `json:"ss_server_key"`
						MTProtoSecret string `json:"mtproto_secret"`
						Accounts      []struct {
							User string `json:"user"`
							Pass string `json:"pass"`
						} `json:"accounts"`
					}
					if json.Unmarshal(rawSec, &inbSec) == nil {
						if protocol == "shadowsocks" && strings.HasPrefix(st.SSMethod, "2022-blake3-") && inbSec.SSServerKey != "" {
							password = inbSec.SSServerKey + ":" + plainSecret
						}
						if protocol == "mtproto" && password == "" && inbSec.MTProtoSecret != "" {
							password = inbSec.MTProtoSecret
						}
						if (protocol == "http" || protocol == "socks") && len(inbSec.Accounts) > 0 {
							staticUser = inbSec.Accounts[0].User
							password = inbSec.Accounts[0].Pass
						}
					}
				}
			}
			if (protocol == "vless" || protocol == "vmess") && nodeUUID == "" {
				nodeUUID = plainSecret
			}
		}

		if protocol == "mtproto" {
			transport = "tcp"
			security = "faketls"
		}

		// Display name: "<inbound_name>" or "<inbound_name> [<virtual_name>]".
		displayName := inbName
		if virtName != "" {
			displayName = fmt.Sprintf("%s [%s]", inbName, virtName)
		}

		// Strip fingerprint for hysteria2 / tuic / plain TLS per Spec 2.1.B.
		fp := st.Fingerprint
		if security != "reality" || protocol == "hysteria2" || protocol == "tuic" {
			fp = ""
		}

		sniVal := defaultStr(st.SNI, st.TLSDomain)
		if protocol == "mtproto" && sniVal == "" {
			sniVal = defaultStr(st.MTProtoDomain, "www.cloudflare.com")
		}

		node := SubNode{
			Name:             displayName,
			Protocol:         protocol,
			Server:           serverHost,
			Port:             outPort,
			UUID:             nodeUUID,
			Password:         password,
			Username:         staticUser,
			Method:           st.SSMethod,
			Transport:        transport,
			Security:         security,
			Flow:             flow,
			SNI:              sniVal,
			ALPN:             st.ALPN,
			Fingerprint:      fp,
			RealityPublicKey: st.RealityPublicKey,
			RealityShortID:   st.RealityShortID,
			SpiderX:          st.SpiderX,
			WSPath:           st.WSPath,
			WSHost:           st.WSHost,
			GRPCService:      st.GRPCService,
			HTTPPath:         st.HTTPPath,
			HTTPHost:         st.HTTPHost,
			HTTPMode:         st.HTTPMode,
			AnyTLSKeepalive:  st.AnyTLSKeepalive,
			ObfsType:         st.ObfsType,
			ObfsPassword:     st.ObfsPassword,
			CongestionCtrl:   st.CongestionCtrl,
			VLESSEncryption:  st.VLESSEncryption,
			XHTTPExtra:       st.XHTTPExtra,
			Insecure:         st.Insecure,
		}
		nodes = append(nodes, node)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Aggregate enabled, non-expired extra links & remote subscriptions.
	extraNodes := s.collectExtraLinkNodes(ctx, userID)
	nodes = append(nodes, extraNodes...)
	return nodes, nil
}

func resolveShareHost(strategy, publicHost, listen, tlsDomain, certShareDomain, certDomain, ipv4, ipv6 string) string {
	switch strategy {
	case "other":
		return strings.TrimSpace(publicHost)
	case "listen":
		l := strings.TrimSpace(listen)
		if l != "" && l != "0.0.0.0" && l != "::" && l != "0.0.0.0,::" {
			return l
		}
		if ipv4 != "" {
			return ipv4
		}
		return ipv6
	default: // "node"
		if tlsDomain != "" {
			return tlsDomain
		}
		if certShareDomain != "" {
			return certShareDomain
		}
		if d := strings.TrimPrefix(certDomain, "*."); d != "" && !strings.HasPrefix(certDomain, "*.") {
			return d
		}
		if ipv4 != "" {
			return ipv4
		}
		return ipv6
	}
}

func (s *Service) collectExtraLinkNodes(ctx context.Context, userID string) []SubNode {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, kind, url, remark, name_prefix, expires_at
		FROM user_extra_links
		WHERE user_id = ? AND enabled = 1
		ORDER BY created_at ASC
	`, userID)
	if err != nil {
		return nil
	}
	type linkRow struct {
		id, kind, url, remark, prefix string
		expAt                         sql.NullString
	}
	var links []linkRow
	for rows.Next() {
		var l linkRow
		if rows.Scan(&l.id, &l.kind, &l.url, &l.remark, &l.prefix, &l.expAt) == nil {
			links = append(links, l)
		}
	}
	_ = rows.Close()

	now := s.now()
	var out []SubNode
	for _, l := range links {
		if l.expAt.Valid && l.expAt.String != "" {
			if t, perr := db.ParseUTC(l.expAt.String); perr == nil && !t.After(now) {
				continue
			}
		}
		switch l.kind {
		case "link":
			if n, ok := parseExtraURI(l.url, l.remark, ""); ok {
				out = append(out, n)
			}
		case "subscription":
			body, usedStale, ferr := s.fetcher.Fetch(ctx, l.url)
			if ferr != nil {
				_, _ = s.db.ExecContext(ctx, `UPDATE user_extra_links SET last_error = ?, updated_at = ? WHERE id = ?`,
					ferr.Error(), db.FormatUTC(now), l.id)
				if !usedStale || len(body) == 0 {
					continue
				}
			} else {
				_, _ = s.db.ExecContext(ctx, `UPDATE user_extra_links SET last_error = '', updated_at = ? WHERE id = ?`,
					db.FormatUTC(now), l.id)
			}
			parsed := parseUpstreamSubscriptionBody(body, l.prefix)
			out = append(out, parsed...)
		}
	}
	return out
}

func parseUpstreamSubscriptionBody(body []byte, namePrefix string) []SubNode {
	text := strings.TrimSpace(string(body))
	if text == "" {
		return nil
	}
	// If it doesn't contain "://" directly, try base64 decoding.
	if !strings.Contains(text, "://") {
		if dec := decodeBase64Any(text); dec != "" {
			text = dec
		}
	}
	var nodes []SubNode
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if n, ok := parseExtraURI(line, "", namePrefix); ok {
			nodes = append(nodes, n)
		}
	}
	return nodes
}

func parseExtraURI(raw, remarkOverride, prefix string) (SubNode, bool) {
	s := strings.TrimSpace(raw)
	idx := strings.Index(s, "://")
	if idx <= 0 {
		return SubNode{}, false
	}
	scheme := strings.ToLower(s[:idx])
	switch scheme {
	case "vmess":
		dec := decodeBase64Any(s[idx+3:])
		if dec == "" {
			return SubNode{}, false
		}
		var m map[string]any
		if json.Unmarshal([]byte(dec), &m) != nil {
			return SubNode{}, false
		}
		str := func(k string) string {
			if v, ok := m[k]; ok && v != nil {
				return strings.TrimSpace(fmt.Sprintf("%v", v))
			}
			return ""
		}
		port, _ := strconv.Atoi(str("port"))
		name := str("ps")
		if remarkOverride != "" {
			name = remarkOverride
		}
		name = prefix + defaultStr(name, "vmess")
		return SubNode{
			Name:      name,
			Protocol:  "vmess",
			Server:    str("add"),
			Port:      port,
			UUID:      str("id"),
			Transport: defaultStr(str("net"), "tcp"),
			Security:  defaultStr(str("tls"), "none"),
			SNI:       str("sni"),
			WSPath:    str("path"),
			WSHost:    str("host"),
			RawURI:    s,
		}, true

	case "ss":
		u, err := url.Parse(s)
		if err != nil {
			return SubNode{}, false
		}
		name := u.Fragment
		if remarkOverride != "" {
			name = remarkOverride
		}
		name = prefix + defaultStr(name, "ss")
		method, pass := "", ""
		if u.User != nil {
			ui := u.User.String()
			if !strings.Contains(ui, ":") {
				if dec := decodeBase64Any(ui); dec != "" {
					ui = dec
				}
			}
			parts := strings.SplitN(ui, ":", 2)
			if len(parts) == 2 {
				method, pass = parts[0], parts[1]
			}
		}
		port, _ := strconv.Atoi(u.Port())
		return SubNode{
			Name:     name,
			Protocol: "shadowsocks",
			Server:   u.Hostname(),
			Port:     port,
			Method:   method,
			Password: pass,
			RawURI:   s,
		}, true

	case "vless", "trojan", "hysteria2", "hy2", "tuic", "anytls", "http", "https", "socks", "socks5":
		u, err := url.Parse(s)
		if err != nil {
			return SubNode{}, false
		}
		proto := scheme
		if proto == "hy2" {
			proto = "hysteria2"
		} else if proto == "https" {
			proto = "http"
		} else if proto == "socks5" {
			proto = "socks"
		}
		name := u.Fragment
		if remarkOverride != "" {
			name = remarkOverride
		}
		name = prefix + defaultStr(name, proto)
		port, _ := strconv.Atoi(u.Port())
		if port == 0 {
			port = 443
		}
		q := u.Query()
		tr := strings.ToLower(defaultStr(q.Get("type"), "tcp"))
		n := SubNode{
			Name:             name,
			Protocol:         proto,
			Server:           u.Hostname(),
			Port:             port,
			Transport:        tr,
			Security:         q.Get("security"),
			Flow:             q.Get("flow"),
			SNI:              q.Get("sni"),
			ALPN:             q.Get("alpn"),
			Fingerprint:      q.Get("fp"),
			RealityPublicKey: q.Get("pbk"),
			RealityShortID:   q.Get("sid"),
			SpiderX:          q.Get("spx"),
			GRPCService:      q.Get("serviceName"),
			ObfsType:         q.Get("obfs"),
			ObfsPassword:     q.Get("obfs-password"),
			CongestionCtrl:   q.Get("congestion_control"),
			AnyTLSKeepalive:  q.Get("keepalive"),
			RawURI:           s,
		}
		if tr == "httpupgrade" || tr == "xhttp" || tr == "splithttp" {
			n.HTTPPath = q.Get("path")
			n.HTTPHost = q.Get("host")
			n.HTTPMode = q.Get("mode")
		} else {
			n.WSPath = q.Get("path")
			n.WSHost = q.Get("host")
		}
		if n.Security == "" && (scheme == "https" || proto == "trojan" || proto == "hysteria2" || proto == "tuic" || proto == "anytls") {
			n.Security = "tls"
		}
		if u.User != nil {
			usr := u.User.Username()
			pwd, _ := u.User.Password()
			switch proto {
			case "vless":
				n.UUID = usr
			case "tuic":
				n.UUID = usr
				n.Password = pwd
			case "http", "socks":
				n.Username = usr
				n.Password = pwd
			default:
				n.Password = usr
			}
		}
		return n, true
	}
	return SubNode{}, false
}

func decodeBase64Any(s string) string {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b)
		}
	}
	return ""
}

// BuildUserinfoHeader formats the standard Subscription-Userinfo header with real upload/download split.
func (u *UserSubContext) BuildUserinfoHeader() string {
	var exp int64
	if u.ExpiresAt != nil {
		exp = u.ExpiresAt.Unix()
	}
	return fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d",
		u.UploadBytes, u.DownloadBytes, u.QuotaBytes, exp)
}

// UniversalURL constructs the canonical <sub_base_url>/<sub_path>/<token> URL.
func (u *UserSubContext) UniversalURL(fallbackOrigin string) string {
	base := u.SubBaseURL
	if base == "" {
		base = strings.TrimRight(fallbackOrigin, "/")
	}
	pathSeg := strings.Trim(u.SubPath, "/")
	if pathSeg == "" {
		pathSeg = "s"
	}
	if base == "" {
		return "/" + pathSeg + "/" + u.RawToken
	}
	return base + "/" + pathSeg + "/" + u.RawToken
}
