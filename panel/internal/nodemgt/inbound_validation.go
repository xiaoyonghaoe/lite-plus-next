package nodemgt

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

// Allowed 10 inbound protocols (wireguard explicitly excluded).
var allowedInboundProtocols = []string{
	"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "http", "socks", "mtproto",
}

var allowedInboundProtocolSet = map[string]struct{}{
	"vless":       {},
	"vmess":       {},
	"trojan":      {},
	"shadowsocks": {},
	"hysteria2":   {},
	"tuic":        {},
	"anytls":      {},
	"http":        {},
	"socks":       {},
	"mtproto":     {},
}

var singBoxOnlyProtocols = map[string]struct{}{
	"hysteria2": {},
	"tuic":      {},
	"anytls":    {},
}

var allowedShareStrategies = []string{"node", "listen", "other", "none"}

// InboundSettings holds protocol/transport/security/sniffing configuration serialized in settings_json.
type InboundSettings struct {
	// Transport specifics
	TCPHeader   string `json:"tcp_header,omitempty"`   // none | http
	TCPHost     string `json:"tcp_host,omitempty"`
	HTTPPath    string `json:"http_path,omitempty"`
	HTTPHost    string `json:"http_host,omitempty"`
	HTTPMode    string `json:"http_mode,omitempty"`    // xhttp: auto|packet-up|stream-up|stream-one
	WSPath      string `json:"ws_path,omitempty"`
	WSHost      string `json:"ws_host,omitempty"`
	GRPCService string `json:"grpc_service,omitempty"`
	GRPCMulti   bool   `json:"grpc_multi,omitempty"`

	// Security / TLS / REALITY
	TLSDomain        string `json:"tls_domain,omitempty"`
	SNI              string `json:"sni,omitempty"`
	ALPN             string `json:"alpn,omitempty"`
	Fingerprint      string `json:"fingerprint,omitempty"`       // REALITY only
	RealityDest      string `json:"reality_dest,omitempty"`      // 127.0.0.1:8443 or host:443
	RealityPublicKey string `json:"reality_public_key,omitempty"`
	RealityShortID   string `json:"reality_short_id,omitempty"`
	SpiderX          string `json:"spider_x,omitempty"`

	// Dual-loopback fallback / masquerade
	Fallback   string `json:"fallback,omitempty"`   // 127.0.0.1:8080 for trojan+tls / xray vless+tls
	Masquerade string `json:"masquerade,omitempty"` // http://127.0.0.1:8080 for hysteria2

	// Protocol-specific fields
	Decryption        string `json:"decryption,omitempty"` // VLESS fixed "none"
	SSMethod          string `json:"ss_method,omitempty"`
	SSNetwork         string `json:"ss_network,omitempty"` // tcp,udp | tcp | udp
	UDPFragment       bool   `json:"udp_fragment,omitempty"`
	AnyTLSKeepalive   string `json:"anytls_keepalive,omitempty"`
	PaddingScheme     string `json:"padding_scheme,omitempty"`
	UpMbps            int    `json:"up_mbps,omitempty"`
	DownMbps          int    `json:"down_mbps,omitempty"`
	ObfsType          string `json:"obfs_type,omitempty"`
	ObfsPassword      string `json:"obfs_password,omitempty"`
	CongestionControl string `json:"congestion_control,omitempty"`
	ZeroRTTHandshake  bool   `json:"zero_rtt_handshake,omitempty"`
	Heartbeat         string `json:"heartbeat,omitempty"`
	AllowTransparent  bool   `json:"allow_transparent,omitempty"` // xray http only
	UDP               bool   `json:"udp,omitempty"`               // socks5 udp associate

	// MTProto Fake-TLS (embedded mtg-multi)
	MTProtoDomain      string `json:"mtproto_domain,omitempty"`       // Fake-TLS SNI camouflage domain
	MTProtoAdTag       string `json:"mtproto_ad_tag,omitempty"`       // optional 32-hex @MTProxybot ad tag
	MTProtoOutboundTag string `json:"mtproto_outbound_tag,omitempty"` // optional proxy outbound tag (empty = direct)

	// Sniffing
	Sniffing     *bool    `json:"sniffing,omitempty"`
	DestOverride []string `json:"dest_override,omitempty"`
	RouteOnly    *bool    `json:"route_only,omitempty"`

	// External / unified egress metadata
	VLESSEncryption string   `json:"vless_encryption,omitempty"` // optional VLESS encryption (e.g. mlkem768x25519plus...) for external nodes
	XHTTPExtra      string   `json:"xhttp_extra,omitempty"`      // optional XHTTP extra JSON (e.g. xPaddingBytes / Shadowrocket obfsParam)
	Insecure        bool     `json:"insecure,omitempty"`         // skip TLS cert verification (external self-signed nodes)
	EgressIPs       []string `json:"egress_ips,omitempty"`       // egress IPv4/IPv6/CIDR for landing firewall whitelist linkage
	ExternalRemark  string   `json:"external_remark,omitempty"`  // optional operator remark for external inbound
}

// InboundSecrets holds sensitive inbound-level secrets stored encrypted in secrets_enc.
type InboundSecrets struct {
	RealityPrivateKey string          `json:"reality_private_key,omitempty"`
	SSServerKey       string          `json:"ss_server_key,omitempty"`
	MTProtoSecret     string          `json:"mtproto_secret,omitempty"` // default Fake-TLS ee... secret
	Accounts          []StaticAccount `json:"accounts,omitempty"`
	// Fixed connection credentials for external (unmanaged, subscription-only) inbounds.
	ExternalUUID     string `json:"external_uuid,omitempty"`
	ExternalPassword string `json:"external_password,omitempty"`
	ExternalUsername string `json:"external_username,omitempty"`
}

// StaticAccount is a username/password pair for http or socks inbounds.
type StaticAccount struct {
	User string `json:"user"`
	Pass string `json:"pass"`
}

// NormalizeListen normalizes wildcard listen addresses according to stack (ipv4 | ipv6 | dual).
func NormalizeListen(listen, stack string) string {
	l := strings.TrimSpace(listen)
	isWildcard := l == "" || l == "*" || l == "0.0.0.0" || l == "::" || l == "0.0.0.0,::" || l == "::,0.0.0.0"
	if !isWildcard {
		return l
	}
	switch stack {
	case "ipv6":
		return "::"
	case "dual":
		return "0.0.0.0,::"
	default:
		return "0.0.0.0"
	}
}

// ExpandInboundL4Protos returns the L4 transport protocols ("tcp", "udp") used by an inbound.
func ExpandInboundL4Protos(protocol, transport, ssNetwork string) []string {
	switch protocol {
	case "hysteria2", "tuic":
		return []string{"udp"}
	case "shadowsocks":
		net := strings.ToLower(strings.TrimSpace(ssNetwork))
		if net == "" {
			net = "tcp,udp"
		}
		switch net {
		case "tcp":
			return []string{"tcp"}
		case "udp":
			return []string{"udp"}
		default:
			return []string{"tcp", "udp"}
		}
	default:
		if strings.EqualFold(transport, "quic") {
			return []string{"udp"}
		}
		return []string{"tcp"}
	}
}

// InboundUsesTCP reports whether an inbound listens on TCP.
func InboundUsesTCP(protocol, transport, ssNetwork string) bool {
	for _, p := range ExpandInboundL4Protos(protocol, transport, ssNetwork) {
		if p == "tcp" {
			return true
		}
	}
	return false
}

// ExpandStacks expands "ipv4" -> ["v4"], "ipv6" -> ["v6"], "dual" -> ["v4","v6"].
func ExpandStacks(stack string) []string {
	switch stack {
	case "ipv6":
		return []string{"v6"}
	case "dual":
		return []string{"v4", "v6"}
	default:
		return []string{"v4"}
	}
}

// validateAndNormalizeInbound enforces every single Section 2.1 matrix rule and returns warnings if any.
func (s *Service) validateAndNormalizeInbound(ctx context.Context, in *InboundInput, existing *Inbound, srv *serverRecord) ([]string, error) {
	var warnings []string

	// Name
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "inbound name is required").WithField("name")
	}

	// Protocol (9 allowed, reject wireguard etc.)
	in.Protocol = strings.ToLower(strings.TrimSpace(in.Protocol))
	if in.Protocol == "" {
		in.Protocol = "vless"
	}
	if _, ok := allowedInboundProtocolSet[in.Protocol]; !ok {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("unsupported protocol %q", in.Protocol)).
			WithField("protocol").
			WithAllowedValues(allowedInboundProtocols...).
			WithSuggestion("use one of the 9 supported protocols; wireguard is explicitly not supported")
	}

	// Core defaults & locks
	in.Core = strings.ToLower(strings.TrimSpace(in.Core))
	if in.Core == "" {
		if in.Protocol == "mtproto" {
			in.Core = "mtproto"
		} else if _, isSB := singBoxOnlyProtocols[in.Protocol]; isSB {
			in.Core = "sing-box"
		} else {
			in.Core = "xray"
		}
	}
	if in.Core != "xray" && in.Core != "sing-box" && in.Core != "mtproto" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("unsupported core %q", in.Core)).
			WithField("core").WithAllowedValues("xray", "sing-box", "mtproto")
	}
	if in.Protocol == "mtproto" && in.Core != "mtproto" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "protocol \"mtproto\" is locked to mtproto core").
			WithField("core").WithAllowedValues("mtproto").
			WithSuggestion("set core to 'mtproto'")
	}
	if in.Protocol != "mtproto" && in.Core == "mtproto" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("core \"mtproto\" is only valid for protocol \"mtproto\", not %q", in.Protocol)).
			WithField("core").WithAllowedValues("xray", "sing-box")
	}
	if _, isSB := singBoxOnlyProtocols[in.Protocol]; isSB && in.Core != "sing-box" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed,
			fmt.Sprintf("protocol %q is locked to sing-box core", in.Protocol)).
			WithField("core").WithAllowedValues("sing-box").
			WithSuggestion("set core to 'sing-box'")
	}

	// Port
	if in.Port < 1 || in.Port > 65535 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "port must be between 1 and 65535").WithField("port")
	}

	// Stack & target server public IPv4/IPv6 validation
	in.Stack = strings.ToLower(strings.TrimSpace(in.Stack))
	if in.Stack == "" {
		in.Stack = "ipv4"
	}
	if in.Stack != "ipv4" && in.Stack != "ipv6" && in.Stack != "dual" {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid stack").
			WithField("stack").WithAllowedValues("ipv4", "ipv6", "dual")
	}
	if srv != nil {
		hasV4 := isUsableReportedIP(srv.IPv4, false)
		hasV6 := isUsableReportedIP(srv.IPv6, true)
		switch in.Stack {
		case "ipv4":
			if !hasV4 {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed,
					fmt.Sprintf("server %q has no usable IPv4 address for stack=ipv4", srv.Name)).
					WithField("stack").WithSuggestion("switch stack to ipv6 or configure a non-loopback server ipv4")
			}
		case "ipv6":
			if !hasV6 {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed,
					fmt.Sprintf("server %q has no usable IPv6 address for stack=ipv6", srv.Name)).
					WithField("stack").WithSuggestion("switch stack to ipv4 or configure a non-loopback server ipv6")
			}
		case "dual":
			if !hasV4 || !hasV6 {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed,
					fmt.Sprintf("server %q requires both usable IPv4 and IPv6 for stack=dual", srv.Name)).
					WithField("stack").WithSuggestion("select ipv4 or ipv6 matching the server's actual usable IP addresses")
			}
		}
	}
	in.Listen = NormalizeListen(in.Listen, in.Stack)

	// Share strategy & public_port
	in.ShareStrategy = strings.ToLower(strings.TrimSpace(in.ShareStrategy))
	if in.ShareStrategy == "" {
		in.ShareStrategy = "node"
	}
	switch in.ShareStrategy {
	case "node", "listen", "none":
	case "other":
		in.PublicHost = strings.TrimSpace(in.PublicHost)
		if in.PublicHost == "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "public_host is required when share_strategy is 'other'").
				WithField("public_host")
		}
	default:
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid share_strategy").
			WithField("share_strategy").WithAllowedValues(allowedShareStrategies...)
	}
	if in.PublicPort < 0 || in.PublicPort > 65535 {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "public_port must be 0..65535").WithField("public_port")
	}

	// Transport & Security matrix
	in.Transport = strings.ToLower(strings.TrimSpace(in.Transport))
	if in.Transport == "raw" {
		in.Transport = "tcp"
	}
	in.Security = strings.ToLower(strings.TrimSpace(in.Security))
	st := &in.Settings

	switch in.Protocol {
	case "vless", "vmess", "trojan":
		if in.Transport == "" {
			in.Transport = "tcp"
		}
		if in.Security == "" {
			if in.Protocol == "trojan" {
				in.Security = "tls"
			} else {
				in.Security = "none"
			}
		}
		allowedT := []string{"tcp", "ws", "grpc", "httpupgrade"}
		if in.Core == "xray" {
			allowedT = append(allowedT, "xhttp")
		}
		if !containsString(allowedT, in.Transport) {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed,
				fmt.Sprintf("transport %q is not supported for %s on core %q", in.Transport, in.Protocol, in.Core)).
				WithField("transport").WithAllowedValues(allowedT...).
				WithSuggestion("use xray core for xhttp, or pick tcp/ws/grpc/httpupgrade")
		}

		if in.Protocol == "trojan" {
			if in.Security != "tls" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "trojan security is locked to 'tls'").
					WithField("security").WithAllowedValues("tls")
			}
		} else {
			allowedS := []string{"none", "tls"}
			if in.Transport == "tcp" || (in.Core == "xray" && (in.Transport == "xhttp" || in.Transport == "grpc")) {
				allowedS = append(allowedS, "reality")
			}
			if !containsString(allowedS, in.Security) {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed,
					fmt.Sprintf("security %q is not allowed for %s with transport %q on core %q", in.Security, in.Protocol, in.Transport, in.Core)).
					WithField("security").WithAllowedValues(allowedS...)
			}
		}

		if in.Protocol == "vless" {
			st.Decryption = "none"
			eligibleForFlow := in.Transport == "tcp" && (in.Security == "tls" || in.Security == "reality")
			if eligibleForFlow {
				if in.Flow == nil {
					// Auto-default xtls-rprx-vision on VLESS + TCP + (TLS|REALITY).
					def := "xtls-rprx-vision"
					in.Flow = &def
				} else {
					f := strings.TrimSpace(*in.Flow)
					if f != "" && f != "xtls-rprx-vision" && f != "xtls-rprx-vision-udp443" {
						return nil, apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("unsupported VLESS flow %q", f)).
							WithField("flow").WithAllowedValues("", "xtls-rprx-vision", "xtls-rprx-vision-udp443")
					}
					if f == "xtls-rprx-vision-udp443" && in.Core == "sing-box" {
						return nil, apierr.BadRequest(apierr.CodeValidationFailed,
							"xtls-rprx-vision-udp443 is not supported on sing-box core").
							WithField("flow").WithAllowedValues("", "xtls-rprx-vision").
							WithSuggestion("use xtls-rprx-vision on sing-box or switch core to xray")
					}
					in.Flow = &f
				}
			} else {
				empty := ""
				in.Flow = &empty
			}
		} else {
			// vmess and trojan do not support flow.
			if in.Flow != nil && strings.TrimSpace(*in.Flow) != "" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed,
					fmt.Sprintf("protocol %q does not support XTLS flow", in.Protocol)).WithField("flow")
			}
			empty := ""
			in.Flow = &empty
		}

		// Default transport paths
		switch in.Transport {
		case "tcp":
			if st.TCPHeader == "" {
				st.TCPHeader = "none"
			}
			if st.TCPHeader != "none" && st.TCPHeader != "http" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "tcp_header must be none or http").WithField("settings.tcp_header")
			}
			if st.TCPHeader == "http" && st.HTTPPath == "" {
				st.HTTPPath = "/"
			}
		case "ws":
			if st.WSPath == "" {
				st.WSPath = "/"
			}
		case "grpc":
			if st.GRPCService == "" {
				st.GRPCService = "gun"
			}
		case "httpupgrade":
			if st.HTTPPath == "" {
				st.HTTPPath = "/"
			}
		case "xhttp":
			if st.HTTPPath == "" {
				st.HTTPPath = "/"
			}
			if st.HTTPMode == "" {
				st.HTTPMode = "auto"
			}
			if !containsString([]string{"auto", "packet-up", "stream-up", "stream-one"}, st.HTTPMode) {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid xhttp mode").
					WithField("settings.http_mode").WithAllowedValues("auto", "packet-up", "stream-up", "stream-one")
			}
		}

	case "anytls":
		if in.Transport == "" {
			in.Transport = "tcp"
		}
		if in.Transport != "tcp" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "anytls transport is locked to 'tcp'").
				WithField("transport").WithAllowedValues("tcp")
		}
		if in.Security == "" {
			in.Security = "tls"
		}
		if in.Security != "tls" && in.Security != "reality" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "anytls security must be 'tls' or 'reality'").
				WithField("security").WithAllowedValues("tls", "reality")
		}
		if in.Flow != nil && strings.TrimSpace(*in.Flow) != "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "anytls does not support flow").WithField("flow")
		}
		if st.UDPFragment {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "anytls does not support udp_fragment").WithField("settings.udp_fragment")
		}
		if st.AnyTLSKeepalive == "" && existing == nil {
			st.AnyTLSKeepalive = "30,30,0"
		}

	case "shadowsocks":
		in.Transport = "tcp"
		if in.Security != "" && in.Security != "none" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "shadowsocks security is locked to 'none'").
				WithField("security").WithAllowedValues("none")
		}
		in.Security = "none"
		if st.SSNetwork == "" {
			st.SSNetwork = "tcp,udp"
		}
		st.SSNetwork = strings.ToLower(strings.TrimSpace(st.SSNetwork))
		if !containsString([]string{"tcp,udp", "tcp", "udp"}, st.SSNetwork) {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid ss_network").
				WithField("settings.ss_network").WithAllowedValues("tcp,udp", "tcp", "udp")
		}
		if st.SSMethod == "" {
			st.SSMethod = "2022-blake3-aes-128-gcm"
		}
		if st.SSMethod == "2022-blake3-chacha20-poly1305" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed,
				"2022-blake3-chacha20-poly1305 does not support multi-user EIH and is forbidden").
				WithField("settings.ss_method").
				WithAllowedValues("2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm").
				WithSuggestion("use 2022-blake3-aes-128-gcm or 2022-blake3-aes-256-gcm")
		}
		ss2022Allowed := []string{"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"}
		legacyAllowed := []string{"aes-256-gcm", "aes-128-gcm", "chacha20-ietf-poly1305"}
		if containsString(legacyAllowed, st.SSMethod) {
			if in.Core != "xray" {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed,
					"legacy shadowsocks multi-user ciphers are only supported on xray core").
					WithField("settings.ss_method").WithAllowedValues(ss2022Allowed...)
			}
		} else if !containsString(ss2022Allowed, st.SSMethod) {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed,
				fmt.Sprintf("unsupported shadowsocks cipher %q", st.SSMethod)).
				WithField("settings.ss_method").WithAllowedValues(append(ss2022Allowed, legacyAllowed...)...)
		}
		if st.UDPFragment && (in.Core != "sing-box" || !strings.Contains(st.SSNetwork, "udp")) {
			st.UDPFragment = false
		}
		if strings.TrimSpace(in.SSServerKey) != "" {
			validatedKey, err := validateSSServerKey(st.SSMethod, in.SSServerKey)
			if err != nil {
				return nil, err
			}
			in.SSServerKey = validatedKey
		}

	case "hysteria2":
		if in.Transport == "" {
			in.Transport = "quic"
		}
		if in.Transport != "quic" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "hysteria2 transport is locked to 'quic'").
				WithField("transport").WithAllowedValues("quic")
		}
		if in.Security == "" {
			in.Security = "tls"
		}
		if in.Security != "tls" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "hysteria2 security is locked to 'tls'").
				WithField("security").WithAllowedValues("tls")
		}

	case "tuic":
		if in.Transport == "" {
			in.Transport = "quic"
		}
		if in.Transport != "quic" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "tuic transport is locked to 'quic'").
				WithField("transport").WithAllowedValues("quic")
		}
		if in.Security == "" {
			in.Security = "tls"
		}
		if in.Security != "tls" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "tuic security is locked to 'tls'").
				WithField("security").WithAllowedValues("tls")
		}
		if st.CongestionControl != "" && !containsString([]string{"bbr", "cubic", "new_reno"}, st.CongestionControl) {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "invalid congestion_control").
				WithField("settings.congestion_control").WithAllowedValues("bbr", "cubic", "new_reno")
		}

	case "http":
		if in.Transport == "" {
			in.Transport = "tcp"
		}
		if in.Transport != "tcp" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "http transport is locked to 'tcp'").
				WithField("transport").WithAllowedValues("tcp")
		}
		if in.Security == "" {
			in.Security = "none"
		}
		if in.Security != "none" && in.Security != "tls" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "http security must be 'none' or 'tls'").
				WithField("security").WithAllowedValues("none", "tls")
		}
		if st.AllowTransparent && in.Core != "xray" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed,
				"allow_transparent is only supported on xray core").
				WithField("settings.allow_transparent").
				WithSuggestion("switch core to xray or disable allow_transparent")
		}

	case "socks":
		if in.Transport == "" {
			in.Transport = "tcp"
		}
		if in.Transport != "tcp" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "socks transport is locked to 'tcp'").
				WithField("transport").WithAllowedValues("tcp")
		}
		if in.Security != "" && in.Security != "none" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "socks security is locked to 'none'").
				WithField("security").WithAllowedValues("none")
		}
		in.Security = "none"
		st.UDP = true

	case "mtproto":
		in.Transport = "tcp"
		in.Security = "none"
		emptyFlow := ""
		in.Flow = &emptyFlow
		st.MTProtoDomain = strings.ToLower(strings.TrimSpace(st.MTProtoDomain))
		st.MTProtoAdTag = strings.ToLower(strings.TrimSpace(st.MTProtoAdTag))
		st.MTProtoOutboundTag = strings.TrimSpace(st.MTProtoOutboundTag)
		if st.MTProtoAdTag != "" {
			if len(st.MTProtoAdTag) != 32 {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "mtproto_ad_tag must be 32 hex characters").
					WithField("settings.mtproto_ad_tag")
			}
			if _, err := hex.DecodeString(st.MTProtoAdTag); err != nil {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed, "mtproto_ad_tag must be valid hex").
					WithField("settings.mtproto_ad_tag")
			}
		}
		if strings.TrimSpace(in.MTProtoSecret) != "" {
			normSec, domFromSec, err := NormalizeAndValidateMTProtoSecret(in.MTProtoSecret)
			if err != nil {
				return nil, err
			}
			in.MTProtoSecret = normSec
			if st.MTProtoDomain == "" {
				st.MTProtoDomain = domFromSec
			}
		}
		if st.MTProtoDomain == "" {
			st.MTProtoDomain = "www.cloudflare.com"
		}
		if st.MTProtoOutboundTag != "" && !isBuiltinOutboundTag(st.MTProtoOutboundTag) {
			if _, ok := s.findNodeOutboundProtocol(ctx, in.NodeUUID, st.MTProtoOutboundTag); !ok {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed,
					fmt.Sprintf("mtproto_outbound_tag %q is not bound to this server", st.MTProtoOutboundTag)).
					WithField("settings.mtproto_outbound_tag").
					WithSuggestion("bind the selected outbound to this server first, or leave empty for direct")
			}
		}
	}

	// Dual-loopback fallback strict validation (Spec Section 2.1.B2)
	if err := validateDualLoopbackFallback(in.Protocol, in.Core, in.Security, st); err != nil {
		return nil, err
	}

	// Security defaults & cert checks
	switch in.Security {
	case "tls":
		// uTLS fingerprint belongs strictly to REALITY, never plain TLS.
		st.Fingerprint = ""
		in.CertID = strings.TrimSpace(in.CertID)
		if in.CertID == "" {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed,
				"cert_id is required when security is 'tls'").
				WithField("cert_id").
				WithSuggestion("select or issue a TLS certificate before saving a TLS inbound")
		}
		var certDomain, shareDomain string
		err := s.db.QueryRowContext(ctx, `SELECT domain, share_domain FROM certs WHERE id = ?`, in.CertID).
			Scan(&certDomain, &shareDomain)
		if err != nil {
			return nil, apierr.BadRequest(apierr.CodeValidationFailed, "referenced cert_id does not exist").WithField("cert_id")
		}
		domain := shareDomain
		if domain == "" {
			domain = strings.TrimPrefix(certDomain, "*.")
		}
		if st.TLSDomain == "" {
			st.TLSDomain = domain
		}
		if st.SNI == "" {
			st.SNI = st.TLSDomain
		}
	case "reality":
		if st.Fingerprint == "" {
			st.Fingerprint = "edge"
		}
		if st.SpiderX == "" {
			st.SpiderX = "/"
		}
		if st.RealityDest != "" && !strings.Contains(st.RealityDest, ":") {
			st.RealityDest += ":443"
		}
	case "none":
		in.CertID = ""
		st.Fingerprint = ""
	}

	// Sniffing rules (Spec Section 2.1.C)
	if st.Sniffing == nil {
		t := true
		st.Sniffing = &t
	}
	if len(st.DestOverride) == 0 && *st.Sniffing {
		st.DestOverride = []string{"http", "tls", "quic"}
	}
	if st.RouteOnly == nil {
		v := *st.Sniffing
		st.RouteOnly = &v
	}
	flowVal := ""
	if in.Flow != nil {
		flowVal = *in.Flow
	}
	if *st.Sniffing && (in.Security == "reality" || strings.Contains(flowVal, "vision")) {
		forced := true
		st.RouteOnly = &forced
	}

	// Strip self-node UUID and duplicates from firewall_allow_nodes (e.g. when moving an inbound to another node).
	if len(in.FirewallAllowNodes) > 0 {
		cleaned := make([]string, 0, len(in.FirewallAllowNodes))
		seen := make(map[string]struct{}, len(in.FirewallAllowNodes))
		for _, nid := range in.FirewallAllowNodes {
			nid = strings.TrimSpace(nid)
			if nid == "" || nid == in.NodeUUID {
				continue
			}
			if _, dup := seen[nid]; dup {
				continue
			}
			seen[nid] = struct{}{}
			cleaned = append(cleaned, nid)
		}
		in.FirewallAllowNodes = cleaned
	}

	// MaxConnsPerIP & relay anti-throttle protection
	if in.MaxConnsPerIP != nil && *in.MaxConnsPerIP < 0 {
		zero := 0
		in.MaxConnsPerIP = &zero
	}
	if len(in.FirewallAllowNodes) > 0 {
		if in.MaxConnsPerIP == nil {
			// Default to 0 when firewall_allow_nodes is configured so relay nodes are never throttled.
			zero := 0
			in.MaxConnsPerIP = &zero
		} else if *in.MaxConnsPerIP > 0 {
			warnings = append(warnings, "firewall_allow_nodes IPs will be automatically whitelisted in dynamic protection so relay traffic is not throttled by max_conns_per_ip")
		}
	}

	// Same-node (l4_proto, stack, port) collision check across BOTH xray & sing-box enabled inbounds.
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	} else if existing != nil {
		enabled = existing.Enabled
	}
	if enabled {
		excludeID := ""
		if existing != nil {
			excludeID = existing.ID
		}
		if err := s.checkInboundPortCollision(ctx, in.NodeUUID, excludeID, in.Protocol, in.Transport, st.SSNetwork, in.Stack, in.Port); err != nil {
			return nil, err
		}
	}

	return warnings, nil
}

// validateDualLoopbackFallback strictly enforces Spec Section 2.1.B2:
// - 127.0.0.1:8443 ONLY for (anytls|vless|vmess) + reality
// - 127.0.0.1:8080 ONLY for trojan+tls, xray vless+tls, hysteria2 (masquerade)
// - STRICTLY FORBID fallback/masquerade on anytls+tls, sing-box vless+tls, vmess+tls, tuic, shadowsocks, http, socks
func validateDualLoopbackFallback(protocol, core, security string, st *InboundSettings) error {
	fb := strings.TrimSpace(st.Fallback)
	rd := strings.TrimSpace(st.RealityDest)
	masq := strings.TrimSpace(st.Masquerade)

	isRealityCapable := security == "reality" && (protocol == "anytls" || protocol == "vless" || protocol == "vmess")
	isHTTPFallbackCapable := (protocol == "trojan" && security == "tls") ||
		(protocol == "vless" && core == "xray" && security == "tls")
	isHysteria2 := protocol == "hysteria2"

	// Validate reality_dest
	if rd != "" {
		if !isRealityCapable {
			return apierr.BadRequest(apierr.CodeValidationFailed,
				fmt.Sprintf("reality_dest is only allowed on anytls/vless/vmess with security=reality (not %s+%s)", protocol, security)).
				WithField("settings.reality_dest")
		}
		if strings.Contains(rd, "127.0.0.1:8080") || strings.Contains(rd, "localhost:8080") {
			return apierr.BadRequest(apierr.CodeValidationFailed,
				"REALITY handshake cannot target plaintext 127.0.0.1:8080").
				WithField("settings.reality_dest").
				WithSuggestion("use HTTPS decoy loopback 127.0.0.1:8443 or an external TLS 1.3 domain:443")
		}
	}

	// Validate plaintext fallback
	if fb != "" {
		if !isHTTPFallbackCapable {
			return apierr.BadRequest(apierr.CodeValidationFailed,
				fmt.Sprintf("fallback is strictly forbidden on %s (%s) with security=%s", protocol, core, security)).
				WithField("settings.fallback").
				WithSuggestion("plaintext 127.0.0.1:8080 fallback is only valid for Trojan+TLS, Xray VLESS+TLS, and Hysteria2 masquerade; AnyTLS+TLS, sing-box VLESS+TLS, VMess+TLS, TUIC, SS, HTTP, and SOCKS do not support fallback")
		}
		if strings.Contains(fb, "127.0.0.1:8443") || strings.Contains(fb, "localhost:8443") {
			return apierr.BadRequest(apierr.CodeValidationFailed,
				"decrypted TLS fallback cannot target HTTPS 127.0.0.1:8443").
				WithField("settings.fallback").
				WithSuggestion("use plaintext loopback 127.0.0.1:8080")
		}
	}

	// Validate Hysteria2 masquerade
	if masq != "" {
		if !isHysteria2 {
			return apierr.BadRequest(apierr.CodeValidationFailed,
				fmt.Sprintf("masquerade is only allowed for hysteria2, not %s", protocol)).
				WithField("settings.masquerade")
		}
		if strings.Contains(masq, "127.0.0.1:8443") || strings.Contains(masq, "localhost:8443") {
			return apierr.BadRequest(apierr.CodeValidationFailed,
				"hysteria2 masquerade must target plaintext http://127.0.0.1:8080, not 127.0.0.1:8443").
				WithField("settings.masquerade").
				WithSuggestion("set masquerade to http://127.0.0.1:8080")
		}
	}

	return nil
}

// checkInboundPortCollision checks (l4_proto, stack, port) across ALL enabled inbounds on nodeUUID
// (spanning both xray and sing-box cores).
func (s *Service) checkInboundPortCollision(ctx context.Context, nodeUUID, excludeID, protocol, transport, ssNetwork, stack string, port int) error {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, core, protocol, transport, stack, port, settings_json
		FROM inbounds
		WHERE node_uuid = ? AND enabled = 1 AND port = ?
	`, nodeUUID, port)
	if err != nil {
		return fmt.Errorf("query inbound port collisions: %w", err)
	}
	defer rows.Close()

	candL4 := ExpandInboundL4Protos(protocol, transport, ssNetwork)
	candStacks := ExpandStacks(stack)

	for rows.Next() {
		var id, name, core, proto, transp, stck, settingsJSON string
		var p int
		if err := rows.Scan(&id, &name, &core, &proto, &transp, &stck, &p, &settingsJSON); err != nil {
			return err
		}
		if id == excludeID {
			continue
		}
		var otherSettings InboundSettings
		_ = json.Unmarshal([]byte(settingsJSON), &otherSettings)

		otherL4 := ExpandInboundL4Protos(proto, transp, otherSettings.SSNetwork)
		otherStacks := ExpandStacks(stck)

		for _, l4a := range candL4 {
			for _, l4b := range otherL4 {
				if l4a != l4b {
					continue
				}
				for _, sa := range candStacks {
					for _, sb := range otherStacks {
						if sa == sb {
							return apierr.Conflict(apierr.CodeInboundPortConflict,
								fmt.Sprintf("port conflict on (%s, %s, %d): already used by enabled inbound %q (%s/%s)",
									l4a, sa, port, name, core, proto)).
								WithField("port").
								WithSuggestion("choose another port, use a non-overlapping IP stack, or disable the conflicting inbound")
						}
					}
				}
			}
		}
	}
	return rows.Err()
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// isUsableReportedIP returns true if raw parses to a valid IPv4 (wantV6=false) or IPv6 (wantV6=true)
// address that is not loopback, unspecified, link-local, or multicast.
func isUsableReportedIP(raw string, wantV6 bool) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if wantV6 && !addr.Is6() {
		return false
	}
	if !wantV6 && !addr.Is4() {
		return false
	}
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return false
	}
	return true
}

func ss2022KeyByteLen(method string) int {
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "2022-blake3-aes-128-gcm":
		return 16
	case "2022-blake3-aes-256-gcm":
		return 32
	default:
		return 0
	}
}

func validateSSServerKey(method, rawKey string) (string, error) {
	trimmed := strings.TrimSpace(rawKey)
	if trimmed == "" {
		return "", nil
	}
	wantLen := ss2022KeyByteLen(method)
	if wantLen == 0 {
		return trimmed, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return "", apierr.BadRequest(apierr.CodeValidationFailed,
			fmt.Sprintf("ss_server_key must be valid base64 (%d bytes) for %s", wantLen, method)).
			WithField("ss_server_key")
	}
	if len(decoded) != wantLen {
		return "", apierr.BadRequest(apierr.CodeValidationFailed,
			fmt.Sprintf("ss_server_key must decode to %d bytes for %s (got %d)", wantLen, method, len(decoded))).
			WithField("ss_server_key")
	}
	return base64.StdEncoding.EncodeToString(decoded), nil
}

// normalizeHostCIDR normalizes a single IPv4/IPv6 address to /32 or /128.
func normalizeHostCIDR(raw string, wantV6 bool) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()
	if wantV6 {
		if !addr.Is6() {
			return "", false
		}
		return addr.String() + "/128", true
	}
	if !addr.Is4() {
		return "", false
	}
	return addr.String() + "/32", true
}

// GenerateMTProtoFakeTLSSecret generates a standard Fake-TLS ("ee" + 16 random bytes + domain UTF-8) hex secret.
func GenerateMTProtoFakeTLSSecret(domain string) (string, error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	if dom == "" {
		dom = "www.cloudflare.com"
	}
	var key [16]byte
	if _, err := rand.Read(key[:]); err != nil {
		return "", err
	}
	raw := make([]byte, 0, 1+16+len(dom))
	raw = append(raw, 0xee)
	raw = append(raw, key[:]...)
	raw = append(raw, []byte(dom)...)
	return hex.EncodeToString(raw), nil
}

// NormalizeAndValidateMTProtoSecret accepts either hex ("ee...") or base64/base64url encoded Fake-TLS secrets
// and returns the canonical lowercase hex secret plus its embedded SNI camouflage domain.
func NormalizeAndValidateMTProtoSecret(raw string) (string, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", apierr.BadRequest(apierr.CodeValidationFailed, "mtproto secret cannot be empty").WithField("mtproto_secret")
	}
	var decoded []byte
	var err error
	if decoded, err = hex.DecodeString(s); err != nil {
		for _, enc := range []*base64.Encoding{
			base64.RawURLEncoding,
			base64.URLEncoding,
			base64.RawStdEncoding,
			base64.StdEncoding,
		} {
			if b, berr := enc.DecodeString(s); berr == nil {
				decoded = b
				err = nil
				break
			}
		}
	}
	if err != nil || len(decoded) < 18 {
		return "", "", apierr.BadRequest(apierr.CodeValidationFailed,
			"mtproto secret must be a valid Fake-TLS ee... secret (hex or base64: 0xee + 16-byte key + domain)").
			WithField("mtproto_secret")
	}
	if decoded[0] != 0xee {
		return "", "", apierr.BadRequest(apierr.CodeValidationFailed,
			"only Fake-TLS (ee...) MTProto secrets are supported by embedded mtg-multi").
			WithField("mtproto_secret").
			WithSuggestion("leave empty to auto-generate an ee... Fake-TLS secret from mtproto_domain, or paste an existing ee... secret")
	}
	dom := strings.ToLower(strings.TrimSpace(string(decoded[17:])))
	if dom == "" || strings.ContainsAny(dom, " \t\r\n/:") {
		return "", "", apierr.BadRequest(apierr.CodeValidationFailed,
			"mtproto Fake-TLS secret contains an invalid camouflage domain").
			WithField("mtproto_secret")
	}
	return hex.EncodeToString(decoded), dom, nil
}

// NormalizeEgressIPs validates and normalizes a list of IPv4/IPv6 addresses or CIDRs used for
// landing-node firewall whitelist linkage.
func NormalizeEgressIPs(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		var norm string
		if strings.Contains(s, "/") {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed,
					fmt.Sprintf("invalid egress CIDR %q", s)).WithField("settings.egress_ips")
			}
			addr := pfx.Addr().Unmap()
			if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed,
					fmt.Sprintf("egress CIDR %q cannot be loopback, unspecified, or multicast", s)).WithField("settings.egress_ips")
			}
			norm = netip.PrefixFrom(addr, pfx.Bits()).Masked().String()
		} else {
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed,
					fmt.Sprintf("invalid egress IP %q", s)).WithField("settings.egress_ips")
			}
			addr = addr.Unmap()
			if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
				return nil, apierr.BadRequest(apierr.CodeValidationFailed,
					fmt.Sprintf("egress IP %q cannot be loopback, unspecified, link-local, or multicast", s)).WithField("settings.egress_ips")
			}
			norm = addr.String()
		}
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	return out, nil
}

// normalizeEgressEntryCIDR converts an egress IP or CIDR into a canonical CIDR matching stack (wantV6).
func normalizeEgressEntryCIDR(raw string, wantV6 bool) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return "", false
		}
		addr := pfx.Addr().Unmap()
		if wantV6 != addr.Is6() {
			return "", false
		}
		return netip.PrefixFrom(addr, pfx.Bits()).Masked().String(), true
	}
	return normalizeHostCIDR(s, wantV6)
}

var allowedExternalInboundProtocols = map[string]struct{}{
	"vless":       {},
	"vmess":       {},
	"trojan":      {},
	"shadowsocks": {},
	"hysteria2":   {},
	"tuic":        {},
	"anytls":      {},
	"http":        {},
	"socks":       {},
}

func validateAndNormalizeExternalInbound(in *InboundInput, existing *Inbound, existingSec InboundSecrets) (InboundSecrets, error) {
	in.SourceType = InboundSourceExternal
	in.NodeUUID = ""
	in.Core = "external"
	in.ShareStrategy = "other"
	in.Listen = ""
	in.Stack = "ipv4"
	in.CertID = ""
	falseVal := false
	in.FirewallAllow = &falseVal
	in.FirewallPublic = &falseVal
	in.FirewallAllowNodes = []string{}
	in.FirewallAllowExternalInbounds = []string{}
	zero := 0
	in.MaxConnsPerIP = &zero

	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return InboundSecrets{}, apierr.BadRequest(apierr.CodeValidationFailed, "inbound name is required").WithField("name")
	}
	in.Protocol = strings.ToLower(strings.TrimSpace(in.Protocol))
	if _, ok := allowedExternalInboundProtocols[in.Protocol]; !ok {
		return InboundSecrets{}, apierr.BadRequest(apierr.CodeValidationFailed,
			fmt.Sprintf("external inbound protocol %q is not supported for subscription delivery", in.Protocol)).
			WithField("protocol").
			WithAllowedValues("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "http", "socks")
	}

	in.PublicHost = strings.TrimSpace(in.PublicHost)
	if in.PublicHost == "" {
		return InboundSecrets{}, apierr.BadRequest(apierr.CodeValidationFailed, "public_host (server address or domain) is required for external inbound").
			WithField("public_host")
	}
	if in.Port < 1 || in.Port > 65535 {
		return InboundSecrets{}, apierr.BadRequest(apierr.CodeValidationFailed, "port must be between 1 and 65535").WithField("port")
	}
	if in.PublicPort < 0 || in.PublicPort > 65535 {
		return InboundSecrets{}, apierr.BadRequest(apierr.CodeValidationFailed, "public_port must be between 0 and 65535").WithField("public_port")
	}

	in.Transport = strings.ToLower(strings.TrimSpace(in.Transport))
	if in.Transport == "" {
		switch in.Protocol {
		case "hysteria2", "tuic":
			in.Transport = "quic"
		default:
			in.Transport = "tcp"
		}
	}
	in.Security = strings.ToLower(strings.TrimSpace(in.Security))
	if in.Security == "" {
		switch in.Protocol {
		case "trojan", "hysteria2", "tuic", "anytls":
			in.Security = "tls"
		default:
			in.Security = "none"
		}
	}
	if in.Security != "none" && in.Security != "tls" && in.Security != "reality" {
		return InboundSecrets{}, apierr.BadRequest(apierr.CodeValidationFailed, "security must be none, tls, or reality").
			WithField("security").WithAllowedValues("none", "tls", "reality")
	}
	if in.Security == "reality" && strings.TrimSpace(in.Settings.RealityPublicKey) == "" {
		return InboundSecrets{}, apierr.BadRequest(apierr.CodeValidationFailed, "reality_public_key is required for external REALITY inbound").
			WithField("settings.reality_public_key")
	}

	egress, err := NormalizeEgressIPs(in.Settings.EgressIPs)
	if err != nil {
		return InboundSecrets{}, err
	}
	in.Settings.EgressIPs = egress
	in.Settings.ExternalRemark = strings.TrimSpace(in.Settings.ExternalRemark)

	sec := existingSec
	if strings.TrimSpace(in.ExternalUUID) != "" {
		sec.ExternalUUID = strings.TrimSpace(in.ExternalUUID)
	}
	if strings.TrimSpace(in.ExternalPassword) != "" {
		sec.ExternalPassword = strings.TrimSpace(in.ExternalPassword)
	}
	if strings.TrimSpace(in.ExternalUsername) != "" {
		sec.ExternalUsername = strings.TrimSpace(in.ExternalUsername)
	}
	// If protocol changed on update, keep only supplied fields unless preserved cleanly.
	if existing != nil && existing.Protocol != in.Protocol {
		if strings.TrimSpace(in.ExternalUUID) == "" {
			sec.ExternalUUID = ""
		}
		if strings.TrimSpace(in.ExternalPassword) == "" {
			sec.ExternalPassword = ""
		}
		if strings.TrimSpace(in.ExternalUsername) == "" {
			sec.ExternalUsername = ""
		}
	}

	switch in.Protocol {
	case "vless", "vmess":
		if sec.ExternalUUID == "" {
			return InboundSecrets{}, apierr.BadRequest(apierr.CodeValidationFailed,
				fmt.Sprintf("external_uuid is required for external %s inbound", in.Protocol)).
				WithField("external_uuid")
		}
	case "trojan", "hysteria2", "anytls":
		if sec.ExternalPassword == "" {
			return InboundSecrets{}, apierr.BadRequest(apierr.CodeValidationFailed,
				fmt.Sprintf("external_password is required for external %s inbound", in.Protocol)).
				WithField("external_password")
		}
	case "tuic":
		if sec.ExternalUUID == "" {
			return InboundSecrets{}, apierr.BadRequest(apierr.CodeValidationFailed, "external_uuid is required for external tuic inbound").
				WithField("external_uuid")
		}
		if sec.ExternalPassword == "" {
			return InboundSecrets{}, apierr.BadRequest(apierr.CodeValidationFailed, "external_password is required for external tuic inbound").
				WithField("external_password")
		}
	case "shadowsocks":
		in.Settings.SSMethod = strings.TrimSpace(in.Settings.SSMethod)
		if in.Settings.SSMethod == "" {
			return InboundSecrets{}, apierr.BadRequest(apierr.CodeValidationFailed, "settings.ss_method is required for external shadowsocks inbound").
				WithField("settings.ss_method")
		}
		if sec.ExternalPassword == "" {
			return InboundSecrets{}, apierr.BadRequest(apierr.CodeValidationFailed, "external_password is required for external shadowsocks inbound").
				WithField("external_password")
		}
	case "http", "socks":
		// Optional username/password.
	}

	return sec, nil
}
