package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/netguard"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

type resolvedProbeTarget struct {
	DisplayTarget string
	ResolvedIP    string
	Port          int
	IsIPv6        bool
	IPVersion     int    // 4 or 6
	Scheme        string // "" | "http" | "https"
	RawURL        string
	IsLiteralIP   bool
}

// SetProbeResolver overrides the DNS resolver used when validating external monitor probe targets.
// Passing nil restores net.DefaultResolver. Intended for deterministic unit testing.
func (s *Service) SetProbeResolver(r netguard.Resolver) {
	s.mu.Lock()
	s.probeResolver = r
	s.mu.Unlock()
}

func (s *Service) getProbeResolver() netguard.Resolver {
	s.mu.RLock()
	r := s.probeResolver
	s.mu.RUnlock()
	return r
}

func parseStrictPort(raw string) (int, error) {
	if raw == "" {
		return 0, errors.New("empty port")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, errors.New("port must contain only digits")
		}
	}
	p, err := strconv.Atoi(raw)
	if err != nil || p < 1 || p > 65535 {
		return 0, errors.New("port must be 1..65535")
	}
	return p, nil
}

func hasControlOrWhitespace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func validateExternalProbeTarget(ctx context.Context, raw string, ipVersion int, resolver netguard.Resolver) (resolvedProbeTarget, error) {
	if ipVersion != 0 && ipVersion != 4 && ipVersion != 6 {
		return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "ip_version must be 4 or 6").WithField("ip_version")
	}

	s := strings.TrimSpace(raw)
	if s == "" {
		return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "target is required").WithField("target")
	}
	if hasControlOrWhitespace(s) {
		return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "target must not contain whitespace or control characters").WithField("target")
	}

	var (
		host    string
		port    int
		scheme  string
		rawURL  string
		portStr string
	)

	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "invalid target URL").WithField("target")
		}
		if u.Opaque != "" {
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "opaque URL target is not allowed").WithField("target")
		}
		scheme = strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "only http and https URL schemes are allowed").
				WithField("target").
				WithAllowedValues("http", "https")
		}
		if u.User != nil || strings.Contains(u.Host, "@") {
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "target userinfo is not allowed").WithField("target")
		}
		host = u.Hostname()
		if host == "" {
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "target host is required").WithField("target")
		}
		if strings.Contains(host, "@") {
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "target userinfo is not allowed").WithField("target")
		}
		if strings.Contains(host, "%") {
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeSSRFBlocked, "zone-scoped target is not allowed").WithField("target")
		}
		portStr = u.Port()
		if portStr == "" {
			if scheme == "https" {
				port = 443
			} else {
				port = 80
			}
		} else {
			p, err := parseStrictPort(portStr)
			if err != nil {
				return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "port must be 1..65535").WithField("target")
			}
			port = p
		}
		rawURL = u.String()
	} else {
		authority := s
		if idx := strings.IndexAny(authority, "/?#"); idx >= 0 {
			authority = authority[:idx]
		}
		if authority == "" {
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "target host is required").WithField("target")
		}
		if strings.Contains(authority, "@") {
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "target userinfo is not allowed").WithField("target")
		}
		if strings.Contains(authority, "%") {
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeSSRFBlocked, "zone-scoped target is not allowed").WithField("target")
		}
		if h, p, err := net.SplitHostPort(authority); err == nil {
			host = h
			portStr = p
			if portStr == "" {
				return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "port must be 1..65535").WithField("target")
			}
		} else if strings.HasPrefix(authority, "[") && strings.HasSuffix(authority, "]") {
			host = authority[1 : len(authority)-1]
		} else if strings.ContainsAny(authority, "[]") {
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "invalid bracketed host syntax").WithField("target")
		} else {
			host = authority
		}
		if strings.ContainsAny(host, "[]") {
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "invalid host syntax").WithField("target")
		}
		if portStr != "" {
			p, err := parseStrictPort(portStr)
			if err != nil {
				return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "port must be 1..65535").WithField("target")
			}
			port = p
		}
		if host == "" {
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "target host is required").WithField("target")
		}
	}

	isLiteralIP := net.ParseIP(host) != nil
	var allowed []netip.Addr
	if isLiteralIP {
		addr, err := netip.ParseAddr(host)
		if err != nil || addr.Zone() != "" {
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeSSRFBlocked, "invalid or zone-scoped target IP").WithField("target")
		}
		addr = addr.Unmap()
		if err := netguard.CheckAddr(addr); err != nil {
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeSSRFBlocked, fmt.Sprintf("target IP %s is not allowed: non-public address", addr)).WithField("target")
		}
		allowed = []netip.Addr{addr}
	} else {
		var err error
		allowed, err = netguard.ResolveAllowedIPs(ctx, host, resolver)
		if err != nil {
			msg := err.Error()
			if strings.Contains(msg, "non-public address") || strings.Contains(msg, "zone-scoped") {
				return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeSSRFBlocked, "target resolves to a non-public or restricted IP address").WithField("target")
			}
			return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "failed to resolve target hostname").WithField("target")
		}
	}

	var chosen netip.Addr
	switch ipVersion {
	case 4:
		for _, a := range allowed {
			if a.Is4() {
				chosen = a
				break
			}
		}
	case 6:
		for _, a := range allowed {
			if a.Is6() {
				chosen = a
				break
			}
		}
	default:
		for _, a := range allowed {
			if a.Is4() {
				chosen = a
				break
			}
		}
		if !chosen.IsValid() {
			for _, a := range allowed {
				if a.Is6() {
					chosen = a
					break
				}
			}
		}
	}

	if !chosen.IsValid() {
		return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("target has no allowed IPv%d address", ipVersion)).WithField("ip_version")
	}

	actualVer := 4
	if chosen.Is6() {
		actualVer = 6
	}
	return resolvedProbeTarget{
		DisplayTarget: s,
		ResolvedIP:    chosen.String(),
		Port:          port,
		IsIPv6:        chosen.Is6(),
		IPVersion:     actualVer,
		Scheme:        scheme,
		RawURL:        rawURL,
		IsLiteralIP:   isLiteralIP,
	}, nil
}

func validateHTTPingTarget(ctx context.Context, raw string, ipVersion int, resolver netguard.Resolver) (resolvedProbeTarget, error) {
	res, err := validateExternalProbeTarget(ctx, raw, ipVersion, resolver)
	if err != nil {
		return resolvedProbeTarget{}, err
	}
	if !res.IsLiteralIP {
		return resolvedProbeTarget{}, apierr.BadRequest(apierr.CodeValidationFailed, "httping 不支持域名目标（防止裸 IP 破坏 Host/SNI 或 DNS rebinding）").
			WithField("target").
			WithSuggestion("请改用 tcping / icmp，或直接填写公网 IP URL")
	}
	return res, nil
}

func validateRegisteredNodeIP(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, "invalid node IP address")
	}
	addr = addr.Unmap()
	if err := netguard.CheckAddr(addr); err != nil {
		return "", apierr.BadRequest(apierr.CodeSSRFBlocked, "node IP must be a public routable address")
	}
	return addr.String(), nil
}

func validateServerIPField(raw string, wantV4 bool, field string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return "", apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid %s address", field)).WithField(field)
	}
	if wantV4 {
		if !addr.Is4() {
			return "", apierr.BadRequest(apierr.CodeValidationFailed, "ipv4 must be a valid IPv4 address").WithField(field)
		}
	} else {
		if !addr.Is6() || addr.Is4In6() {
			return "", apierr.BadRequest(apierr.CodeValidationFailed, "ipv6 must be a valid IPv6 address").WithField(field)
		}
	}
	return addr.String(), nil
}

func sanitizeReportedIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return ""
	}
	return addr.Unmap().String()
}

func formatPingTargetForAgent(mode string, res resolvedProbeTarget) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "tcping", "tcp":
		port := res.Port
		if port <= 0 {
			port = 80
		}
		return net.JoinHostPort(res.ResolvedIP, strconv.Itoa(port))
	case "icmp":
		return res.ResolvedIP
	case "httping", "http":
		if res.RawURL != "" {
			return res.RawURL
		}
		scheme := res.Scheme
		if scheme == "" {
			scheme = "http"
		}
		if res.Port > 0 {
			return scheme + "://" + net.JoinHostPort(res.ResolvedIP, strconv.Itoa(res.Port))
		}
		if res.IsIPv6 {
			return scheme + "://[" + res.ResolvedIP + "]"
		}
		return scheme + "://" + res.ResolvedIP
	default:
		return res.ResolvedIP
	}
}

func apiErrCode(err error) string {
	if err == nil {
		return ""
	}
	if ae, ok := err.(*apierr.Error); ok {
		return ae.Code
	}
	return apierr.CodeInternalError
}

func (s *Service) handleTopologyInboundPortCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeUUID  string `json:"node_uuid"`
		InboundID string `json:"inbound_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeInvalidArgument, "invalid JSON request body"))
		return
	}
	req.NodeUUID = strings.TrimSpace(req.NodeUUID)
	req.InboundID = strings.TrimSpace(req.InboundID)
	if req.NodeUUID == "" || req.InboundID == "" {
		apierr.WriteError(w, apierr.BadRequest(apierr.CodeValidationFailed, "node_uuid and inbound_id are required"))
		return
	}
	var port int
	var protocol string
	err := s.db.QueryRowContext(r.Context(), `
		SELECT port, protocol FROM inbounds
		WHERE id = ? AND node_uuid = ? AND source_type = 'managed'
	`, req.InboundID, req.NodeUUID).Scan(&port, &protocol)
	if errors.Is(err, sql.ErrNoRows) {
		apierr.WriteError(w, apierr.NotFound(apierr.CodeNotFound, "managed inbound not found for node"))
		return
	}
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if s.hub == nil {
		apierr.WriteError(w, apierr.New(http.StatusServiceUnavailable, apierr.CodeAgentOffline, "WSS hub unavailable"))
		return
	}
	frame, err := s.hub.CallRPC(r.Context(), req.NodeUUID, wsproto.TypeNetPing, wsproto.NetPingRequest{
		Target:     fmt.Sprintf("127.0.0.1:%d", port),
		Mode:       "tcping",
		TimeoutSec: 3,
		Count:      2,
	})
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	var resp wsproto.NetPingResponse
	if err := frame.DecodePayload(&resp); err != nil {
		apierr.WriteError(w, apierr.New(http.StatusBadGateway, apierr.CodeInternalError, "invalid ping RPC response payload"))
		return
	}
	apierr.WriteJSON(w, http.StatusOK, resp)
}
