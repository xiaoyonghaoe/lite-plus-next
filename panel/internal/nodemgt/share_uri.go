package nodemgt

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

// ParseShareURI parses a standard proxy share link (vless://, vmess://, trojan://, ss://,
// hysteria2://, hy2://, tuic://, anytls://, http://, https://, socks://, socks5://)
// into a single-hop OutboundInput draft.
func ParseShareURI(raw string) (*OutboundInput, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "share uri cannot be empty")
	}
	idx := strings.Index(s, "://")
	if idx <= 0 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid share uri: missing scheme")
	}
	scheme := strings.ToLower(s[:idx])

	switch scheme {
	case "vmess":
		return parseVMessURI(s[idx+3:])
	case "ss":
		return parseSSURI(s)
	case "vless", "trojan", "hysteria2", "hy2", "tuic", "anytls", "http", "https", "socks", "socks5":
		return parseURLBasedURI(scheme, s)
	default:
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("unsupported share uri scheme %q", scheme))
	}
}

func parseVMessURI(b64Part string) (*OutboundInput, error) {
	raw := decodeBase64Flex(strings.TrimSpace(b64Part))
	if raw == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid base64 vmess payload")
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid vmess json: "+err.Error())
	}
	str := func(k string) string {
		if v, ok := m[k]; ok && v != nil {
			return strings.TrimSpace(fmt.Sprintf("%v", v))
		}
		return ""
	}
	port, _ := strconv.Atoi(str("port"))
	tag := str("ps")
	if tag == "" {
		tag = "vmess-node"
	}
	settings := map[string]any{
		"transport": defaultIfEmpty(str("net"), "tcp"),
		"security":  defaultIfEmpty(str("tls"), "none"),
	}
	if sni := str("sni"); sni != "" {
		settings["sni"] = sni
	}
	if path := str("path"); path != "" {
		settings["ws_path"] = path
	}
	if host := str("host"); host != "" {
		settings["ws_host"] = host
	}
	return &OutboundInput{
		Tag:      tag,
		Protocol: "vmess",
		Address:  str("add"),
		Port:     port,
		Settings: settings,
		Secrets:  map[string]any{"uuid": str("id")},
	}, nil
}

func parseSSURI(raw string) (*OutboundInput, error) {
	// Handles SIP002 ss://base64(method:pass)@host:port#tag and legacy ss://base64(method:pass@host:port)#tag
	rest := strings.TrimPrefix(raw, "ss://")
	tag := "ss-node"
	if hashIdx := strings.IndexByte(rest, '#'); hashIdx >= 0 {
		if decoded, err := url.QueryUnescape(rest[hashIdx+1:]); err == nil && decoded != "" {
			tag = decoded
		}
		rest = rest[:hashIdx]
	}
	if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
		rest = rest[:qIdx]
	}

	var method, password, host string
	var port int
	if atIdx := strings.LastIndexByte(rest, '@'); atIdx >= 0 {
		userInfo := rest[:atIdx]
		hostPort := rest[atIdx+1:]
		if !strings.Contains(userInfo, ":") {
			if dec := decodeBase64Flex(userInfo); dec != "" {
				userInfo = dec
			}
		} else if unesc, err := url.QueryUnescape(userInfo); err == nil {
			userInfo = unesc
		}
		parts := strings.SplitN(userInfo, ":", 2)
		if len(parts) != 2 {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid shadowsocks userinfo")
		}
		method, password = parts[0], parts[1]
		u, err := url.Parse("ss://" + hostPort)
		if err != nil {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid shadowsocks host:port")
		}
		host = u.Hostname()
		port, _ = strconv.Atoi(u.Port())
	} else {
		dec := decodeBase64Flex(rest)
		atIdx = strings.LastIndexByte(dec, '@')
		if atIdx < 0 {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid legacy shadowsocks uri")
		}
		parts := strings.SplitN(dec[:atIdx], ":", 2)
		if len(parts) != 2 {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid legacy shadowsocks method:password")
		}
		method, password = parts[0], parts[1]
		u, err := url.Parse("ss://" + dec[atIdx+1:])
		if err != nil {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid legacy shadowsocks host:port")
		}
		host = u.Hostname()
		port, _ = strconv.Atoi(u.Port())
	}

	return &OutboundInput{
		Tag:      tag,
		Protocol: "shadowsocks",
		Address:  host,
		Port:     port,
		Settings: map[string]any{"method": method, "ss_method": method},
		Secrets:  map[string]any{"password": password},
	}, nil
}

func parseURLBasedURI(scheme, raw string) (*OutboundInput, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid share uri: "+err.Error())
	}
	host := u.Hostname()
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		switch scheme {
		case "http":
			port = 80
		case "https":
			port = 443
		case "socks", "socks5":
			port = 1080
		default:
			port = 443
		}
	}

	proto := scheme
	switch scheme {
	case "hy2":
		proto = "hysteria2"
	case "https":
		proto = "http"
	case "socks5":
		proto = "socks"
	}

	tag := strings.TrimSpace(u.Fragment)
	if tag == "" {
		tag = proto + "-" + host
	}

	q := u.Query()
	settings := map[string]any{}
	secrets := map[string]any{}

	if u.User != nil {
		user := u.User.Username()
		pass, hasPass := u.User.Password()
		switch proto {
		case "vless":
			secrets["uuid"] = user
		case "trojan", "hysteria2", "anytls":
			secrets["password"] = user
		case "tuic":
			secrets["uuid"] = user
			secrets["password"] = pass
		case "http", "socks":
			secrets["username"] = user
			if hasPass {
				secrets["password"] = pass
			}
		}
	}

	if v := q.Get("type"); v != "" {
		settings["transport"] = v
	}
	if v := q.Get("security"); v != "" {
		settings["security"] = v
	} else if scheme == "https" || proto == "trojan" || proto == "hysteria2" || proto == "tuic" || proto == "anytls" {
		settings["security"] = "tls"
	}
	if v := q.Get("sni"); v != "" {
		settings["sni"] = v
	}
	if v := q.Get("flow"); v != "" {
		settings["flow"] = v
	}
	if v := q.Get("fp"); v != "" {
		settings["fingerprint"] = v
	}
	if v := q.Get("pbk"); v != "" {
		settings["reality_public_key"] = v
	}
	if v := q.Get("sid"); v != "" {
		settings["reality_short_id"] = v
	}
	if v := q.Get("path"); v != "" {
		tr := strings.ToLower(q.Get("type"))
		if tr == "httpupgrade" || tr == "xhttp" || tr == "splithttp" {
			settings["http_path"] = v
		} else {
			settings["ws_path"] = v
		}
	}
	if v := q.Get("host"); v != "" {
		tr := strings.ToLower(q.Get("type"))
		if tr == "httpupgrade" || tr == "xhttp" || tr == "splithttp" {
			settings["http_host"] = v
		} else {
			settings["ws_host"] = v
		}
	}
	if v := q.Get("mode"); v != "" {
		settings["http_mode"] = v
	}
	if v := q.Get("serviceName"); v != "" {
		settings["grpc_service"] = v
	}
	if v := q.Get("alpn"); v != "" {
		settings["alpn"] = v
	}
	if v := q.Get("insecure"); v == "1" || strings.EqualFold(v, "true") {
		settings["insecure"] = true
	} else if v := q.Get("allowInsecure"); v == "1" || strings.EqualFold(v, "true") {
		settings["insecure"] = true
	}
	if v := q.Get("obfs"); v != "" {
		settings["obfs_type"] = v
	}
	if v := q.Get("obfs-password"); v != "" {
		settings["obfs_password"] = v
	}
	if v := q.Get("congestion_control"); v != "" {
		settings["congestion_control"] = v
	}

	return &OutboundInput{
		Tag:      tag,
		Protocol: proto,
		Address:  host,
		Port:     port,
		Settings: settings,
		Secrets:  secrets,
	}, nil
}

func decodeBase64Flex(s string) string {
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

func defaultIfEmpty(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}
