package georule

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// DomainRuleKind classifies a parsed domain route matcher.
type DomainRuleKind string

const (
	DomainKindGeosite DomainRuleKind = "geosite"
	DomainKindFull    DomainRuleKind = "full"
	DomainKindKeyword DomainRuleKind = "keyword"
	DomainKindRegexp  DomainRuleKind = "regexp"
	DomainKindDomain  DomainRuleKind = "domain"
)

// DomainRule is a normalized domain routing rule.
type DomainRule struct {
	Kind  DomainRuleKind `json:"kind"`
	Value string         `json:"value"`
	Raw   string         `json:"raw"`
}

// IPRuleKind classifies a parsed IP route matcher.
type IPRuleKind string

const (
	IPKindGeoIPPrivate IPRuleKind = "geoip_private"
	IPKindGeoIP        IPRuleKind = "geoip"
	IPKindCIDR         IPRuleKind = "cidr"
	IPKindIP           IPRuleKind = "ip"
)

// IPRule is a normalized IP routing rule.
type IPRule struct {
	Kind  IPRuleKind `json:"kind"`
	Value string     `json:"value"`
	Raw   string     `json:"raw"`
}

// PortRange represents an inclusive TCP/UDP port interval [Start, End].
type PortRange struct {
	Start uint16 `json:"start"`
	End   uint16 `json:"end"`
}

// CatalogEntry describes a built-in geo-rules ruleset for UI quick-insert and validation hints.
type CatalogEntry struct {
	Type        string `json:"type"` // "geosite" or "geoip"
	Code        string `json:"code"`
	Category    string `json:"category"`
	Description string `json:"description"`
}

var geoCodePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9!_-]{0,63}$`)
var domainPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)

// BuiltinGeosites lists the authoritative geo-rules geosite catalog from the spec.
var BuiltinGeosites = []CatalogEntry{
	{Type: "geosite", Code: "netbird", Category: "network", Description: "NetBird mesh VPN"},
	{Type: "geosite", Code: "lan", Category: "local", Description: "Local area network hostnames"},
	{Type: "geosite", Code: "wechat", Category: "cn", Description: "WeChat / Weixin"},
	{Type: "geosite", Code: "tencent", Category: "cn", Description: "Tencent services"},
	{Type: "geosite", Code: "advertising", Category: "block", Description: "Advertising & trackers"},
	{Type: "geosite", Code: "openai", Category: "ai", Description: "OpenAI / ChatGPT"},
	{Type: "geosite", Code: "claude", Category: "ai", Description: "Anthropic Claude"},
	{Type: "geosite", Code: "gemini", Category: "ai", Description: "Google Gemini"},
	{Type: "geosite", Code: "copilot", Category: "ai", Description: "GitHub / Microsoft Copilot"},
	{Type: "geosite", Code: "ai", Category: "ai", Description: "Aggregated AI services"},
	{Type: "geosite", Code: "youtube", Category: "media", Description: "YouTube"},
	{Type: "geosite", Code: "disney", Category: "media", Description: "Disney+"},
	{Type: "geosite", Code: "netflix", Category: "media", Description: "Netflix"},
	{Type: "geosite", Code: "emby", Category: "media", Description: "Emby media servers"},
	{Type: "geosite", Code: "crypto", Category: "finance", Description: "Crypto exchanges & web3"},
	{Type: "geosite", Code: "binance", Category: "finance", Description: "Binance"},
	{Type: "geosite", Code: "okx", Category: "finance", Description: "OKX"},
	{Type: "geosite", Code: "apple", Category: "tech", Description: "Apple services"},
	{Type: "geosite", Code: "google", Category: "tech", Description: "Google services"},
	{Type: "geosite", Code: "microsoft", Category: "tech", Description: "Microsoft services"},
	{Type: "geosite", Code: "telegram", Category: "social", Description: "Telegram"},
	{Type: "geosite", Code: "cn", Category: "cn", Description: "Mainland China domains"},
	{Type: "geosite", Code: "geolocation-!cn", Category: "global", Description: "Non-CN global domains"},
}

// BuiltinGeoIPs lists the authoritative 4 built-in geo-rules geoip sets.
var BuiltinGeoIPs = []CatalogEntry{
	{Type: "geoip", Code: "private", Category: "local", Description: "RFC1918 / loopback / link-local private IPs"},
	{Type: "geoip", Code: "lan", Category: "local", Description: "LAN / private IP ranges"},
	{Type: "geoip", Code: "telegram", Category: "social", Description: "Telegram DC IP ranges"},
	{Type: "geoip", Code: "cn", Category: "cn", Description: "Mainland China IP ranges"},
}

// ParseDomainRule validates and classifies a domain routing entry:
// geosite:<code>, full:<domain>, keyword:<kw>, regexp:<re>, domain:<suffix>, or bare domain suffix.
func ParseDomainRule(raw string) (DomainRule, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return DomainRule{}, fmt.Errorf("domain rule cannot be empty")
	}

	if idx := strings.IndexByte(s, ':'); idx > 0 {
		prefix := strings.ToLower(strings.TrimSpace(s[:idx]))
		val := strings.TrimSpace(s[idx+1:])
		switch prefix {
		case "geosite":
			code := strings.ToLower(val)
			if !geoCodePattern.MatchString(code) {
				return DomainRule{}, fmt.Errorf("invalid geosite code %q", val)
			}
			return DomainRule{Kind: DomainKindGeosite, Value: code, Raw: "geosite:" + code}, nil
		case "full":
			d := strings.ToLower(strings.TrimSuffix(val, "."))
			if !isValidDomain(d) {
				return DomainRule{}, fmt.Errorf("invalid full domain %q", val)
			}
			return DomainRule{Kind: DomainKindFull, Value: d, Raw: "full:" + d}, nil
		case "keyword":
			if val == "" || strings.ContainsAny(val, " \t\r\n") {
				return DomainRule{}, fmt.Errorf("invalid keyword rule %q", val)
			}
			return DomainRule{Kind: DomainKindKeyword, Value: strings.ToLower(val), Raw: "keyword:" + strings.ToLower(val)}, nil
		case "regexp":
			if val == "" {
				return DomainRule{}, fmt.Errorf("regexp rule cannot be empty")
			}
			if _, err := regexp.Compile(val); err != nil {
				return DomainRule{}, fmt.Errorf("invalid regexp %q: %w", val, err)
			}
			return DomainRule{Kind: DomainKindRegexp, Value: val, Raw: "regexp:" + val}, nil
		case "domain":
			d := strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(val, "."), "."))
			if !isValidDomain(d) {
				return DomainRule{}, fmt.Errorf("invalid domain suffix %q", val)
			}
			return DomainRule{Kind: DomainKindDomain, Value: d, Raw: "domain:" + d}, nil
		default:
			return DomainRule{}, fmt.Errorf("unsupported domain rule prefix %q", prefix)
		}
	}

	d := strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(s, "."), "."))
	if !isValidDomain(d) {
		return DomainRule{}, fmt.Errorf("invalid bare domain %q", raw)
	}
	return DomainRule{Kind: DomainKindDomain, Value: d, Raw: "domain:" + d}, nil
}

func isValidDomain(d string) bool {
	if len(d) == 0 || len(d) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return false
	}
	return domainPattern.MatchString(d)
}

// ParseIPRule validates and classifies an IP routing entry:
// geoip:private, geoip:<code>, CIDR, or exact IPv4/IPv6 address.
func ParseIPRule(raw string) (IPRule, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return IPRule{}, fmt.Errorf("ip rule cannot be empty")
	}

	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "geoip:") {
		code := strings.TrimSpace(strings.TrimPrefix(lower, "geoip:"))
		if !geoCodePattern.MatchString(code) {
			return IPRule{}, fmt.Errorf("invalid geoip code %q", code)
		}
		if code == "private" {
			return IPRule{Kind: IPKindGeoIPPrivate, Value: "private", Raw: "geoip:private"}, nil
		}
		return IPRule{Kind: IPKindGeoIP, Value: code, Raw: "geoip:" + code}, nil
	}

	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return IPRule{}, fmt.Errorf("invalid CIDR %q: %w", s, err)
		}
		norm := pfx.Masked().String()
		return IPRule{Kind: IPKindCIDR, Value: norm, Raw: norm}, nil
	}

	addr, err := netip.ParseAddr(s)
	if err != nil {
		return IPRule{}, fmt.Errorf("invalid IP address %q: %w", s, err)
	}
	norm := addr.Unmap().String()
	return IPRule{Kind: IPKindIP, Value: norm, Raw: norm}, nil
}

// ParsePorts parses a comma-separated list of single ports ("443") or port ranges ("8000-8080").
func ParsePorts(csv string) ([]PortRange, error) {
	s := strings.TrimSpace(csv)
	if s == "" {
		return nil, nil
	}
	parts := strings.Split(s, ",")
	out := make([]PortRange, 0, len(parts))
	for _, part := range parts {
		p := strings.TrimSpace(part)
		if p == "" {
			return nil, fmt.Errorf("empty port entry in %q", csv)
		}
		if strings.Contains(p, "-") {
			bounds := strings.Split(p, "-")
			if len(bounds) != 2 {
				return nil, fmt.Errorf("invalid port range %q", p)
			}
			lo, err := parsePortNumber(bounds[0])
			if err != nil {
				return nil, err
			}
			hi, err := parsePortNumber(bounds[1])
			if err != nil {
				return nil, err
			}
			if lo > hi {
				return nil, fmt.Errorf("port range start %d exceeds end %d", lo, hi)
			}
			out = append(out, PortRange{Start: lo, End: hi})
		} else {
			port, err := parsePortNumber(p)
			if err != nil {
				return nil, err
			}
			out = append(out, PortRange{Start: port, End: port})
		}
	}
	return out, nil
}

func parsePortNumber(raw string) (uint16, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port number %q (must be 1..65535)", raw)
	}
	return uint16(n), nil
}

// ParseNetwork validates and normalizes route network values: "tcp", "udp", or "tcp,udp".
func ParseNetwork(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", nil
	}
	parts := strings.Split(s, ",")
	var hasTCP, hasUDP bool
	for _, p := range parts {
		switch strings.TrimSpace(p) {
		case "tcp":
			hasTCP = true
		case "udp":
			hasUDP = true
		default:
			return "", fmt.Errorf("unsupported network %q (allowed: tcp, udp, tcp,udp)", raw)
		}
	}
	switch {
	case hasTCP && hasUDP:
		return "tcp,udp", nil
	case hasTCP:
		return "tcp", nil
	case hasUDP:
		return "udp", nil
	default:
		return "", fmt.Errorf("unsupported network %q", raw)
	}
}

var allowedSniffProtocols = map[string]struct{}{
	"http":       {},
	"tls":        {},
	"quic":       {},
	"bittorrent": {},
}

// ParseProtocols validates a comma-separated list of sniffed protocols (http, tls, quic, bittorrent).
func ParseProtocols(csv string) ([]string, error) {
	s := strings.TrimSpace(csv)
	if s == "" {
		return nil, nil
	}
	parts := strings.Split(s, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		v := strings.ToLower(strings.TrimSpace(p))
		if _, ok := allowedSniffProtocols[v]; !ok {
			return nil, fmt.Errorf("unsupported protocol %q (allowed: http, tls, quic, bittorrent)", v)
		}
		if _, dup := seen[v]; !dup {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out, nil
}
