package nodemgt

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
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
	// Support Shadowrocket-style Base64 authority links, e.g.:
	//   vless://<base64(encryption:uuid@host:port)>?obfs=xhttp&tls=1&peer=...&pbk=...&remarks=...
	//   trojan://<base64(password@host:port)>?peer=...&remarks=...
	normalizedRaw := raw
	var shadowrocketEnc string
	if idx := strings.Index(raw, "://"); idx > 0 {
		rest := raw[idx+3:]
		endAuth := len(rest)
		for i, ch := range rest {
			if ch == '?' || ch == '#' || ch == '/' {
				endAuth = i
				break
			}
		}
		auth := rest[:endAuth]
		suffix := rest[endAuth:]
		if auth != "" && !strings.Contains(auth, "@") && !strings.Contains(auth, ":") {
			if dec := strings.TrimSpace(decodeBase64Flex(auth)); strings.Contains(dec, "@") {
				atIdx := strings.LastIndexByte(dec, '@')
				left := dec[:atIdx]
				right := dec[atIdx+1:]
				if scheme == "vless" {
					// Shadowrocket encodes "<encryption>:<uuid>@<host>:<port>" (e.g. "none:<uuid>" or "mlkem768x25519plus...:<uuid>").
					if colonIdx := strings.LastIndexByte(left, ':'); colonIdx >= 0 {
						encVal := strings.TrimSpace(left[:colonIdx])
						uuidVal := strings.TrimSpace(left[colonIdx+1:])
						if uuidVal != "" {
							left = uuidVal
							if encVal != "" && !strings.EqualFold(encVal, "none") && !strings.EqualFold(encVal, "auto") {
								shadowrocketEnc = encVal
							}
						}
					}
					normalizedRaw = scheme + "://" + url.User(left).String() + "@" + right + suffix
				} else if colonIdx := strings.IndexByte(left, ':'); colonIdx >= 0 {
					normalizedRaw = scheme + "://" + url.UserPassword(left[:colonIdx], left[colonIdx+1:]).String() + "@" + right + suffix
				} else {
					normalizedRaw = scheme + "://" + url.User(left).String() + "@" + right + suffix
				}
			}
		}
	}

	u, err := url.Parse(normalizedRaw)
	if err != nil {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid share uri: "+err.Error())
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid share uri: missing server host")
	}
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

	q := u.Query()
	tag := strings.TrimSpace(u.Fragment)
	if tag == "" {
		tag = strings.TrimSpace(q.Get("remarks"))
	}
	if tag == "" {
		tag = strings.TrimSpace(q.Get("ps"))
	}
	if tag == "" {
		tag = proto + "-" + host
	}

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

	if shadowrocketEnc != "" {
		settings["vless_encryption"] = shadowrocketEnc
	} else if enc := strings.TrimSpace(q.Get("encryption")); enc != "" && !strings.EqualFold(enc, "none") {
		settings["vless_encryption"] = enc
	}

	// Transport: prefer standard `type`, fall back to Shadowrocket `obfs` (for non-hysteria2 protocols).
	tr := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if tr == "" && proto != "hysteria2" {
		switch strings.ToLower(strings.TrimSpace(q.Get("obfs"))) {
		case "websocket", "ws":
			tr = "ws"
		case "xhttp", "splithttp":
			tr = "xhttp"
		case "httpupgrade":
			tr = "httpupgrade"
		case "grpc":
			tr = "grpc"
		case "none", "tcp":
			tr = "tcp"
		}
	}
	if tr == "splithttp" {
		tr = "xhttp"
	}
	if tr != "" {
		settings["transport"] = tr
	}

	// Security: prefer standard `security`; infer `reality` when `pbk` is present, or `tls` on Shadowrocket `tls=1`.
	if v := strings.ToLower(strings.TrimSpace(q.Get("security"))); v != "" {
		settings["security"] = v
	} else if strings.TrimSpace(q.Get("pbk")) != "" {
		settings["security"] = "reality"
	} else if tlsFlag := strings.TrimSpace(q.Get("tls")); tlsFlag == "1" || strings.EqualFold(tlsFlag, "true") {
		settings["security"] = "tls"
	} else if scheme == "https" || proto == "trojan" || proto == "hysteria2" || proto == "tuic" || proto == "anytls" {
		settings["security"] = "tls"
	}

	if v := strings.TrimSpace(q.Get("sni")); v != "" {
		settings["sni"] = v
	} else if v := strings.TrimSpace(q.Get("peer")); v != "" {
		settings["sni"] = v
	}
	if v := strings.TrimSpace(q.Get("flow")); v != "" {
		settings["flow"] = v
	}
	if v := strings.TrimSpace(q.Get("fp")); v != "" {
		settings["fingerprint"] = v
	} else if v := strings.TrimSpace(q.Get("fingerprint")); v != "" {
		settings["fingerprint"] = v
	}
	if v := strings.TrimSpace(q.Get("pbk")); v != "" {
		settings["reality_public_key"] = v
	}
	if v := strings.TrimSpace(q.Get("sid")); v != "" {
		settings["reality_short_id"] = v
	}
	if v := strings.TrimSpace(q.Get("spx")); v != "" {
		settings["spider_x"] = v
	}
	if v := strings.TrimSpace(q.Get("keepalive")); v != "" {
		settings["anytls_keepalive"] = v
	}
	if v := strings.TrimSpace(q.Get("path")); v != "" {
		if tr == "httpupgrade" || tr == "xhttp" {
			settings["http_path"] = v
		} else {
			settings["ws_path"] = v
		}
	}
	if v := strings.TrimSpace(q.Get("host")); v != "" {
		if tr == "httpupgrade" || tr == "xhttp" {
			settings["http_host"] = v
		} else {
			settings["ws_host"] = v
		}
	}
	if v := strings.TrimSpace(q.Get("obfsParam")); v != "" {
		if strings.HasPrefix(v, "{") {
			var obj map[string]any
			if json.Unmarshal([]byte(v), &obj) == nil {
				for _, hk := range []string{"Host", "host"} {
					if hv, ok := obj[hk].(string); ok && strings.TrimSpace(hv) != "" {
						if tr == "httpupgrade" || tr == "xhttp" {
							if _, exists := settings["http_host"]; !exists {
								settings["http_host"] = strings.TrimSpace(hv)
							}
						} else if _, exists := settings["ws_host"]; !exists {
							settings["ws_host"] = strings.TrimSpace(hv)
						}
					}
				}
			}
			if tr == "xhttp" {
				settings["xhttp_extra"] = v
			}
		} else {
			if tr == "httpupgrade" || tr == "xhttp" {
				if _, exists := settings["http_host"]; !exists {
					settings["http_host"] = v
				}
			} else if _, exists := settings["ws_host"]; !exists {
				settings["ws_host"] = v
			}
		}
	}
	if v := strings.TrimSpace(q.Get("extra")); v != "" {
		settings["xhttp_extra"] = v
	}
	if v := strings.TrimSpace(q.Get("mode")); v != "" {
		settings["http_mode"] = v
	}
	if v := strings.TrimSpace(q.Get("serviceName")); v != "" {
		settings["grpc_service"] = v
	}
	if v := strings.TrimSpace(q.Get("alpn")); v != "" {
		settings["alpn"] = v
	}
	if v := q.Get("insecure"); v == "1" || strings.EqualFold(v, "true") {
		settings["insecure"] = true
	} else if v := q.Get("allowInsecure"); v == "1" || strings.EqualFold(v, "true") {
		settings["insecure"] = true
	}
	if proto == "hysteria2" {
		if v := strings.TrimSpace(q.Get("obfs")); v != "" {
			settings["obfs_type"] = v
		}
		if v := strings.TrimSpace(q.Get("obfs-password")); v != "" {
			settings["obfs_password"] = v
		}
	}
	if v := strings.TrimSpace(q.Get("congestion_control")); v != "" {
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

// ParseShareURIForInbound parses a standard proxy share link into an external InboundInput draft
// (subscription-only unmanaged inbound). When the parsed server host is itself a usable IP, it is
// also suggested in Settings.EgressIPs for convenient landing-node firewall whitelist linkage.
func ParseShareURIForInbound(raw string) (*InboundInput, error) {
	ob, err := ParseShareURI(raw)
	if err != nil {
		return nil, err
	}
	strSetting := func(k string) string {
		if ob.Settings == nil {
			return ""
		}
		if v, ok := ob.Settings[k]; ok && v != nil {
			return strings.TrimSpace(fmt.Sprintf("%v", v))
		}
		return ""
	}
	boolSetting := func(k string) bool {
		if ob.Settings == nil {
			return false
		}
		if v, ok := ob.Settings[k].(bool); ok {
			return v
		}
		return false
	}
	strSecret := func(k string) string {
		if ob.Secrets == nil {
			return ""
		}
		if v, ok := ob.Secrets[k]; ok && v != nil {
			return strings.TrimSpace(fmt.Sprintf("%v", v))
		}
		return ""
	}

	flow := strSetting("flow")
	transport := strings.ToLower(strSetting("transport"))
	if transport == "" {
		switch ob.Protocol {
		case "hysteria2", "tuic":
			transport = "quic"
		default:
			transport = "tcp"
		}
	}
	security := strings.ToLower(strSetting("security"))
	if security == "" {
		switch ob.Protocol {
		case "trojan", "hysteria2", "tuic", "anytls":
			security = "tls"
		default:
			security = "none"
		}
	}

	st := InboundSettings{
		SNI:               strSetting("sni"),
		ALPN:              strSetting("alpn"),
		Fingerprint:       strSetting("fingerprint"),
		RealityPublicKey:  strSetting("reality_public_key"),
		RealityShortID:    strSetting("reality_short_id"),
		SpiderX:           strSetting("spider_x"),
		WSPath:            strSetting("ws_path"),
		WSHost:            strSetting("ws_host"),
		GRPCService:       strSetting("grpc_service"),
		HTTPPath:          strSetting("http_path"),
		HTTPHost:          strSetting("http_host"),
		HTTPMode:          strSetting("http_mode"),
		SSMethod:          defaultIfEmpty(strSetting("ss_method"), strSetting("method")),
		AnyTLSKeepalive:   strSetting("anytls_keepalive"),
		ObfsType:          strSetting("obfs_type"),
		ObfsPassword:      strSetting("obfs_password"),
		CongestionControl: strSetting("congestion_control"),
		VLESSEncryption:   strSetting("vless_encryption"),
		XHTTPExtra:        strSetting("xhttp_extra"),
		Insecure:          boolSetting("insecure"),
	}
	if addr, aerr := netip.ParseAddr(strings.TrimSpace(ob.Address)); aerr == nil {
		addr = addr.Unmap()
		if !addr.IsLoopback() && !addr.IsUnspecified() && !addr.IsLinkLocalUnicast() && !addr.IsMulticast() {
			st.EgressIPs = []string{addr.String()}
		}
	}

	enabled := true
	return &InboundInput{
		SourceType:       InboundSourceExternal,
		Name:             ob.Tag,
		Enabled:          &enabled,
		Protocol:         ob.Protocol,
		Core:             "external",
		Port:             ob.Port,
		Transport:        transport,
		Security:         security,
		Flow:             &flow,
		ShareStrategy:    "other",
		PublicHost:       ob.Address,
		Settings:         st,
		ExternalUUID:     strSecret("uuid"),
		ExternalPassword: strSecret("password"),
		ExternalUsername: strSecret("username"),
	}, nil
}
