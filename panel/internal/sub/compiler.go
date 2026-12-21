package sub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"strconv"
	"strings"
)

// SubNode is the protocol-normalized proxy node fed into all 8 zero-template client compilers.
type SubNode struct {
	Name             string
	Protocol         string // vless|vmess|trojan|shadowsocks|hysteria2|tuic|anytls|http|socks
	Server           string
	Port             int
	UUID             string
	Password         string
	Username         string
	Method           string // shadowsocks cipher
	Transport        string // tcp|ws|grpc|httpupgrade|xhttp|quic
	Security         string // none|tls|reality
	Flow             string
	SNI              string
	ALPN             string
	Fingerprint      string
	RealityPublicKey string
	RealityShortID   string
	SpiderX          string
	WSPath           string
	WSHost           string
	GRPCService      string
	HTTPPath         string
	HTTPHost         string
	AnyTLSKeepalive  string
	ObfsType         string
	ObfsPassword     string
	CongestionCtrl   string
	UpMbps           int
	DownMbps         int
	RawURI           string // optional preserved URI for external single links
}

// CompiledTarget holds the rendered subscription payload, MIME content-type, and any compatibility warnings.
type CompiledTarget struct {
	Target      string   `json:"target"`
	ContentType string   `json:"content_type"`
	Body        string   `json:"body"`
	NodeCount   int      `json:"node_count"`
	Warnings    []string `json:"warnings,omitempty"`
}

// CompileTarget renders all nodes into the requested zero-template client configuration with built-in rule presets
// (CN Direct / AI / Streaming / Crypto non-US / Advertising block) and per-node compatibility filtering.
func CompileTarget(target string, nodes []SubNode, profileName string) CompiledTarget {
	norm, ok := NormalizeTarget(target)
	if !ok {
		norm = TargetV2Ray
	}
	filtered, warnings := filterNodesForTarget(norm, nodes)

	switch norm {
	case TargetMihomo, TargetClash, TargetStash:
		return CompiledTarget{
			Target:      norm,
			ContentType: "text/yaml; charset=utf-8",
			Body:        compileClashFamilyYAML(norm, filtered),
			NodeCount:   len(filtered),
			Warnings:    warnings,
		}
	case TargetSurge, TargetSurgeMac:
		return CompiledTarget{
			Target:      norm,
			ContentType: "text/plain; charset=utf-8",
			Body:        compileSurgeConf(norm, filtered, profileName),
			NodeCount:   len(filtered),
			Warnings:    warnings,
		}
	case TargetLoon:
		return CompiledTarget{
			Target:      norm,
			ContentType: "text/plain; charset=utf-8",
			Body:        compileLoonConf(filtered),
			NodeCount:   len(filtered),
			Warnings:    warnings,
		}
	case TargetSingBox:
		return CompiledTarget{
			Target:      norm,
			ContentType: "application/json; charset=utf-8",
			Body:        compileSingBoxJSON(filtered),
			NodeCount:   len(filtered),
			Warnings:    warnings,
		}
	default: // v2ray Base64
		return CompiledTarget{
			Target:      TargetV2Ray,
			ContentType: "text/plain; charset=utf-8",
			Body:        compileV2RayBase64(filtered),
			NodeCount:   len(filtered),
			Warnings:    warnings,
		}
	}
}

// filterNodesForTarget enforces per-client protocol & security compatibility (Spec Section 2.8.A).
func filterNodesForTarget(target string, nodes []SubNode) ([]SubNode, []string) {
	kept := make([]SubNode, 0, len(nodes))
	var warnings []string

	for _, n := range nodes {
		reason := nodeIncompatibleReason(target, n)
		if reason != "" {
			warnings = append(warnings, fmt.Sprintf("filtered %q for %s: %s", n.Name, target, reason))
			continue
		}
		kept = append(kept, n)
	}
	if len(nodes) > 0 && len(kept) == 0 {
		warnings = append(warnings, fmt.Sprintf("all %d nodes were filtered for %s; falling back to DIRECT", len(nodes), target))
	}
	return kept, warnings
}

func nodeIncompatibleReason(target string, n SubNode) string {
	switch target {
	case TargetSurge, TargetSurgeMac:
		if n.Protocol == "vless" {
			return "Surge does not support VLESS"
		}
		if n.Protocol == "anytls" && n.Security == "reality" {
			return "Surge does not support AnyTLS+REALITY"
		}
		if n.Security == "reality" {
			return "Surge does not support REALITY"
		}
		if n.Transport == "xhttp" || n.Transport == "grpc" {
			return "Surge does not support " + n.Transport + " transport"
		}
	case TargetClash:
		switch n.Protocol {
		case "vless", "hysteria2", "tuic", "anytls":
			return "Classic Clash does not support " + n.Protocol
		}
		if n.Security == "reality" {
			return "Classic Clash does not support REALITY"
		}
		if n.Transport == "xhttp" {
			return "Classic Clash does not support xhttp"
		}
	case TargetStash:
		if n.Protocol == "anytls" && n.Security == "reality" {
			return "Stash does not support AnyTLS+REALITY"
		}
		if n.Transport == "xhttp" {
			return "Stash does not support xhttp"
		}
	case TargetLoon:
		if n.Protocol == "anytls" && n.Security == "reality" {
			return "Loon does not support AnyTLS+REALITY"
		}
		if n.Transport == "xhttp" {
			return "Loon does not support xhttp"
		}
	case TargetMihomo, TargetSingBox:
		if n.Transport == "xhttp" {
			return target + " does not support xhttp"
		}
	}
	return ""
}

// ============================================================================
// 1. Clash / Mihomo / Stash YAML Compiler
// ============================================================================

func compileClashFamilyYAML(target string, nodes []SubNode) string {
	var sb strings.Builder
	sb.WriteString("# Lite-Plus Next · Zero-Template " + strings.ToUpper(target) + " Configuration\n")
	sb.WriteString("mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: warning\nipv6: true\n\n")
	sb.WriteString("proxies:\n")

	proxyNames := make([]string, 0, len(nodes))
	for _, n := range nodes {
		proxyNames = append(proxyNames, n.Name)
		sb.WriteString(formatClashProxy(n))
	}

	// Fallback to DIRECT when all nodes filtered out (Spec 2.8.A).
	groupMembers := func(extra ...string) string {
		var all []string
		all = append(all, extra...)
		if len(proxyNames) == 0 {
			all = append(all, "DIRECT")
		} else {
			all = append(all, proxyNames...)
		}
		var b strings.Builder
		for _, m := range all {
			b.WriteString("      - " + yamlQuote(m) + "\n")
		}
		return b.String()
	}

	// Crypto non-US group filters out US nodes when possible.
	nonUSNames := make([]string, 0, len(proxyNames))
	for _, name := range proxyNames {
		low := strings.ToLower(name)
		if strings.Contains(low, "美国") || strings.Contains(low, "us-") || strings.HasPrefix(low, "us ") || strings.Contains(low, "usa") {
			continue
		}
		nonUSNames = append(nonUSNames, name)
	}
	cryptoMembers := func() string {
		list := nonUSNames
		if len(list) == 0 {
			list = proxyNames
		}
		if len(list) == 0 {
			list = []string{"DIRECT"}
		}
		var b strings.Builder
		for _, m := range list {
			b.WriteString("      - " + yamlQuote(m) + "\n")
		}
		return b.String()
	}

	sb.WriteString("\nproxy-groups:\n")
	sb.WriteString("  - name: \"Proxy\"\n    type: select\n    proxies:\n")
	sb.WriteString(groupMembers("Auto"))
	sb.WriteString("  - name: \"Auto\"\n    type: url-test\n    url: \"https://www.gstatic.com/generate_204\"\n    interval: 300\n    proxies:\n")
	sb.WriteString(groupMembers())
	sb.WriteString("  - name: \"AI\"\n    type: select\n    proxies:\n")
	sb.WriteString(groupMembers("Proxy"))
	sb.WriteString("  - name: \"Streaming\"\n    type: select\n    proxies:\n")
	sb.WriteString(groupMembers("Proxy"))
	sb.WriteString("  - name: \"Crypto\"\n    type: select\n    proxies:\n")
	sb.WriteString(cryptoMembers())

	sb.WriteString("\nrules:\n")
	sb.WriteString("  # Built-in Zero-Template Presets: Advertising / AI / Streaming / Crypto / CN Direct\n")
	sb.WriteString("  - DOMAIN-SUFFIX,doubleclick.net,REJECT\n")
	sb.WriteString("  - DOMAIN-SUFFIX,googlesyndication.com,REJECT\n")
	sb.WriteString("  - DOMAIN-SUFFIX,openai.com,AI\n")
	sb.WriteString("  - DOMAIN-SUFFIX,chatgpt.com,AI\n")
	sb.WriteString("  - DOMAIN-SUFFIX,anthropic.com,AI\n")
	sb.WriteString("  - DOMAIN-SUFFIX,claude.ai,AI\n")
	sb.WriteString("  - DOMAIN-SUFFIX,gemini.google.com,AI\n")
	sb.WriteString("  - DOMAIN-SUFFIX,githubcopilot.com,AI\n")
	sb.WriteString("  - DOMAIN-SUFFIX,youtube.com,Streaming\n")
	sb.WriteString("  - DOMAIN-SUFFIX,googlevideo.com,Streaming\n")
	sb.WriteString("  - DOMAIN-SUFFIX,netflix.com,Streaming\n")
	sb.WriteString("  - DOMAIN-SUFFIX,disneyplus.com,Streaming\n")
	sb.WriteString("  - DOMAIN-SUFFIX,binance.com,Crypto\n")
	sb.WriteString("  - DOMAIN-SUFFIX,okx.com,Crypto\n")
	sb.WriteString("  - DOMAIN-SUFFIX,cn,DIRECT\n")
	sb.WriteString("  - DOMAIN-SUFFIX,baidu.com,DIRECT\n")
	sb.WriteString("  - DOMAIN-SUFFIX,qq.com,DIRECT\n")
	sb.WriteString("  - GEOIP,PRIVATE,DIRECT,no-resolve\n")
	sb.WriteString("  - GEOIP,CN,DIRECT\n")
	sb.WriteString("  - MATCH,Proxy\n")
	return sb.String()
}

func formatClashProxy(n SubNode) string {
	var sb strings.Builder
	clashType := n.Protocol
	if clashType == "shadowsocks" {
		clashType = "ss"
	} else if clashType == "socks" {
		clashType = "socks5"
	}
	sb.WriteString("  - name: " + yamlQuote(n.Name) + "\n")
	sb.WriteString("    type: " + clashType + "\n")
	sb.WriteString("    server: " + yamlQuote(n.Server) + "\n")
	sb.WriteString(fmt.Sprintf("    port: %d\n", n.Port))

	switch n.Protocol {
	case "vless":
		sb.WriteString("    uuid: " + yamlQuote(n.UUID) + "\n")
		sb.WriteString("    udp: true\n")
		if n.Flow != "" {
			sb.WriteString("    flow: " + yamlQuote(n.Flow) + "\n")
		}
		if n.Security == "tls" || n.Security == "reality" {
			sb.WriteString("    tls: true\n")
			if n.SNI != "" {
				sb.WriteString("    servername: " + yamlQuote(n.SNI) + "\n")
			}
		}
		if n.Security == "reality" {
			sb.WriteString("    client-fingerprint: " + yamlQuote(defaultStr(n.Fingerprint, "edge")) + "\n")
			sb.WriteString("    reality-opts:\n")
			sb.WriteString("      public-key: " + yamlQuote(n.RealityPublicKey) + "\n")
			if n.RealityShortID != "" {
				sb.WriteString("      short-id: " + yamlQuote(n.RealityShortID) + "\n")
			}
		}
		writeClashTransport(&sb, n)
	case "vmess":
		sb.WriteString("    uuid: " + yamlQuote(n.UUID) + "\n")
		sb.WriteString("    alterId: 0\n    cipher: auto\n    udp: true\n")
		if n.Security == "tls" || n.Security == "reality" {
			sb.WriteString("    tls: true\n")
			if n.SNI != "" {
				sb.WriteString("    servername: " + yamlQuote(n.SNI) + "\n")
			}
		}
		writeClashTransport(&sb, n)
	case "trojan":
		sb.WriteString("    password: " + yamlQuote(n.Password) + "\n")
		sb.WriteString("    udp: true\n")
		if n.SNI != "" {
			sb.WriteString("    sni: " + yamlQuote(n.SNI) + "\n")
		}
		writeClashTransport(&sb, n)
	case "shadowsocks":
		sb.WriteString("    cipher: " + yamlQuote(defaultStr(n.Method, "2022-blake3-aes-128-gcm")) + "\n")
		sb.WriteString("    password: " + yamlQuote(n.Password) + "\n")
		sb.WriteString("    udp: true\n")
	case "hysteria2":
		sb.WriteString("    password: " + yamlQuote(n.Password) + "\n")
		if n.SNI != "" {
			sb.WriteString("    sni: " + yamlQuote(n.SNI) + "\n")
		}
		if n.ObfsType != "" {
			sb.WriteString("    obfs: " + yamlQuote(n.ObfsType) + "\n")
			sb.WriteString("    obfs-password: " + yamlQuote(n.ObfsPassword) + "\n")
		}
	case "tuic":
		sb.WriteString("    uuid: " + yamlQuote(n.UUID) + "\n")
		sb.WriteString("    password: " + yamlQuote(n.Password) + "\n")
		if n.SNI != "" {
			sb.WriteString("    sni: " + yamlQuote(n.SNI) + "\n")
		}
		if n.CongestionCtrl != "" {
			sb.WriteString("    congestion-controller: " + yamlQuote(n.CongestionCtrl) + "\n")
		}
	case "anytls":
		sb.WriteString("    password: " + yamlQuote(n.Password) + "\n")
		sb.WriteString("    udp: true\n")
		if n.SNI != "" {
			sb.WriteString("    sni: " + yamlQuote(n.SNI) + "\n")
		}
		if n.Security == "reality" {
			sb.WriteString("    client-fingerprint: " + yamlQuote(defaultStr(n.Fingerprint, "edge")) + "\n")
			sb.WriteString("    reality-opts:\n")
			sb.WriteString("      public-key: " + yamlQuote(n.RealityPublicKey) + "\n")
			if n.RealityShortID != "" {
				sb.WriteString("      short-id: " + yamlQuote(n.RealityShortID) + "\n")
			}
		}
	case "http", "socks":
		if n.Username != "" {
			sb.WriteString("    username: " + yamlQuote(n.Username) + "\n")
			sb.WriteString("    password: " + yamlQuote(n.Password) + "\n")
		}
		if n.Security == "tls" {
			sb.WriteString("    tls: true\n")
		}
	}
	return sb.String()
}

func writeClashTransport(sb *strings.Builder, n SubNode) {
	switch n.Transport {
	case "ws":
		sb.WriteString("    network: ws\n    ws-opts:\n")
		sb.WriteString("      path: " + yamlQuote(defaultStr(n.WSPath, "/")) + "\n")
		if n.WSHost != "" {
			sb.WriteString("      headers:\n        Host: " + yamlQuote(n.WSHost) + "\n")
		}
	case "grpc":
		sb.WriteString("    network: grpc\n    grpc-opts:\n")
		sb.WriteString("      grpc-service-name: " + yamlQuote(defaultStr(n.GRPCService, "gun")) + "\n")
	case "httpupgrade":
		sb.WriteString("    network: ws\n    ws-opts:\n      v2ray-http-upgrade: true\n")
		sb.WriteString("      path: " + yamlQuote(defaultStr(n.HTTPPath, "/")) + "\n")
		if n.HTTPHost != "" {
			sb.WriteString("      headers:\n        Host: " + yamlQuote(n.HTTPHost) + "\n")
		}
	}
}

func yamlQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// ============================================================================
// 2. Surge & Surge Mac Compiler
// ============================================================================

func compileSurgeConf(target string, nodes []SubNode, profileName string) string {
	var sb strings.Builder
	sb.WriteString("#!MANAGED-CONFIG interval=86400 strict=false\n")
	sb.WriteString("# Lite-Plus Next · Zero-Template " + strings.ToUpper(target) + "\n\n")
	sb.WriteString("[General]\nloglevel = notify\ninternet-test-url = http://www.gstatic.com/generate_204\nproxy-test-url = http://www.gstatic.com/generate_204\nipv6 = true\n\n")
	sb.WriteString("[Proxy]\nDIRECT = direct\nREJECT = reject\n")

	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		line := formatSurgeProxy(n)
		if line != "" {
			names = append(names, n.Name)
			sb.WriteString(line + "\n")
		}
	}

	members := "DIRECT"
	if len(names) > 0 {
		members = strings.Join(names, ", ")
	}
	sb.WriteString("\n[Proxy Group]\n")
	if len(names) > 0 {
		sb.WriteString("Proxy = select, Auto, " + members + "\n")
		sb.WriteString("Auto = url-test, " + members + ", url=http://www.gstatic.com/generate_204, interval=300\n")
	} else {
		sb.WriteString("Proxy = select, DIRECT\n")
	}
	sb.WriteString("AI = select, Proxy, " + members + "\n")
	sb.WriteString("Streaming = select, Proxy, " + members + "\n")
	sb.WriteString("Crypto = select, Proxy, " + members + "\n")

	sb.WriteString("\n[Rule]\n")
	sb.WriteString("DOMAIN-SUFFIX,doubleclick.net,REJECT\n")
	sb.WriteString("DOMAIN-SUFFIX,openai.com,AI\n")
	sb.WriteString("DOMAIN-SUFFIX,chatgpt.com,AI\n")
	sb.WriteString("DOMAIN-SUFFIX,anthropic.com,AI\n")
	sb.WriteString("DOMAIN-SUFFIX,claude.ai,AI\n")
	sb.WriteString("DOMAIN-SUFFIX,youtube.com,Streaming\n")
	sb.WriteString("DOMAIN-SUFFIX,netflix.com,Streaming\n")
	sb.WriteString("DOMAIN-SUFFIX,binance.com,Crypto\n")
	sb.WriteString("DOMAIN-SUFFIX,okx.com,Crypto\n")
	sb.WriteString("DOMAIN-SUFFIX,cn,DIRECT\n")
	sb.WriteString("GEOIP,CN,DIRECT\n")
	sb.WriteString("FINAL,Proxy,dns-failed\n")
	_ = profileName
	return sb.String()
}

func formatSurgeProxy(n SubNode) string {
	switch n.Protocol {
	case "vmess":
		parts := []string{
			fmt.Sprintf("%s = vmess, %s, %d", n.Name, n.Server, n.Port),
			"username=" + n.UUID,
			"vmess-aead=true",
		}
		if n.Security == "tls" {
			parts = append(parts, "tls=true")
			if n.SNI != "" {
				parts = append(parts, "sni="+n.SNI)
			}
		}
		if n.Transport == "ws" {
			parts = append(parts, "ws=true", "ws-path="+defaultStr(n.WSPath, "/"))
		}
		return strings.Join(parts, ", ")
	case "trojan":
		parts := []string{
			fmt.Sprintf("%s = trojan, %s, %d", n.Name, n.Server, n.Port),
			"password=" + n.Password,
		}
		if n.SNI != "" {
			parts = append(parts, "sni="+n.SNI)
		}
		return strings.Join(parts, ", ")
	case "shadowsocks":
		return fmt.Sprintf("%s = ss, %s, %d, encrypt-method=%s, password=%s, udp-relay=true",
			n.Name, n.Server, n.Port, defaultStr(n.Method, "2022-blake3-aes-128-gcm"), n.Password)
	case "hysteria2":
		parts := []string{
			fmt.Sprintf("%s = hysteria2, %s, %d", n.Name, n.Server, n.Port),
			"password=" + n.Password,
		}
		if n.SNI != "" {
			parts = append(parts, "sni="+n.SNI)
		}
		return strings.Join(parts, ", ")
	case "tuic":
		parts := []string{
			fmt.Sprintf("%s = tuic-v5, %s, %d", n.Name, n.Server, n.Port),
			"uuid=" + n.UUID,
			"password=" + n.Password,
		}
		if n.SNI != "" {
			parts = append(parts, "sni="+n.SNI)
		}
		return strings.Join(parts, ", ")
	case "anytls":
		parts := []string{
			fmt.Sprintf("%s = anytls, %s, %d", n.Name, n.Server, n.Port),
			"password=" + n.Password,
		}
		if n.SNI != "" {
			parts = append(parts, "sni="+n.SNI)
		}
		return strings.Join(parts, ", ")
	case "http":
		scheme := "http"
		if n.Security == "tls" {
			scheme = "https"
		}
		return fmt.Sprintf("%s = %s, %s, %d, %s, %s", n.Name, scheme, n.Server, n.Port, n.Username, n.Password)
	case "socks":
		return fmt.Sprintf("%s = socks5, %s, %d, %s, %s", n.Name, n.Server, n.Port, n.Username, n.Password)
	default:
		return ""
	}
}

// ============================================================================
// 3. Loon Compiler
// ============================================================================

func compileLoonConf(nodes []SubNode) string {
	var sb strings.Builder
	sb.WriteString("# Lite-Plus Next · Zero-Template Loon Configuration\n\n[Proxy]\n")
	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		line := formatLoonProxy(n)
		if line != "" {
			names = append(names, n.Name)
			sb.WriteString(line + "\n")
		}
	}
	members := "DIRECT"
	if len(names) > 0 {
		members = strings.Join(names, ", ")
	}
	sb.WriteString("\n[Proxy Group]\n")
	sb.WriteString("Proxy = select, " + members + "\n")
	sb.WriteString("AI = select, Proxy, " + members + "\n")
	sb.WriteString("Streaming = select, Proxy, " + members + "\n")
	sb.WriteString("Crypto = select, Proxy, " + members + "\n")
	sb.WriteString("\n[Rule]\n")
	sb.WriteString("DOMAIN-SUFFIX,openai.com,AI\n")
	sb.WriteString("DOMAIN-SUFFIX,anthropic.com,AI\n")
	sb.WriteString("DOMAIN-SUFFIX,youtube.com,Streaming\n")
	sb.WriteString("DOMAIN-SUFFIX,binance.com,Crypto\n")
	sb.WriteString("GEOIP,CN,DIRECT\n")
	sb.WriteString("FINAL,Proxy\n")
	return sb.String()
}

func formatLoonProxy(n SubNode) string {
	switch n.Protocol {
	case "vless":
		parts := []string{
			fmt.Sprintf("%s = VLESS, %s, %d, %q", n.Name, n.Server, n.Port, n.UUID),
			"transport=" + defaultStr(n.Transport, "tcp"),
		}
		if n.Flow != "" {
			parts = append(parts, "flow="+n.Flow)
		}
		if n.Security == "tls" {
			parts = append(parts, "over-tls=true")
			if n.SNI != "" {
				parts = append(parts, "sni="+n.SNI)
			}
		} else if n.Security == "reality" {
			parts = append(parts, "over-tls=true", "public-key="+n.RealityPublicKey)
			if n.RealityShortID != "" {
				parts = append(parts, "short-id="+n.RealityShortID)
			}
			if n.SNI != "" {
				parts = append(parts, "sni="+n.SNI)
			}
		}
		return strings.Join(parts, ", ")
	case "shadowsocks":
		return fmt.Sprintf("%s = Shadowsocks, %s, %d, %s, %q, udp=true",
			n.Name, n.Server, n.Port, defaultStr(n.Method, "2022-blake3-aes-128-gcm"), n.Password)
	case "trojan":
		return fmt.Sprintf("%s = Trojan, %s, %d, %q, sni=%s, udp=true", n.Name, n.Server, n.Port, n.Password, n.SNI)
	case "vmess":
		return fmt.Sprintf("%s = vmess, %s, %d, auto, %q, transport=%s", n.Name, n.Server, n.Port, n.UUID, defaultStr(n.Transport, "tcp"))
	case "hysteria2":
		return fmt.Sprintf("%s = Hysteria2, %s, %d, %q, sni=%s", n.Name, n.Server, n.Port, n.Password, n.SNI)
	case "tuic":
		return fmt.Sprintf("%s = TUIC, %s, %d, %q, %q, sni=%s", n.Name, n.Server, n.Port, n.UUID, n.Password, n.SNI)
	case "anytls":
		return fmt.Sprintf("%s = AnyTLS, %s, %d, %q, sni=%s", n.Name, n.Server, n.Port, n.Password, n.SNI)
	case "http":
		return fmt.Sprintf("%s = http, %s, %d, %s, %s", n.Name, n.Server, n.Port, n.Username, n.Password)
	case "socks":
		return fmt.Sprintf("%s = socks5, %s, %d, %s, %s", n.Name, n.Server, n.Port, n.Username, n.Password)
	default:
		return ""
	}
}

// ============================================================================
// 4. sing-box JSON Compiler
// ============================================================================

func compileSingBoxJSON(nodes []SubNode) string {
	tags := make([]string, 0, len(nodes))
	outbounds := make([]map[string]any, 0, len(nodes)+4)

	for _, n := range nodes {
		tags = append(tags, n.Name)
		outbounds = append(outbounds, buildSingBoxOutbound(n))
	}

	selectorOutbounds := []string{}
	if len(tags) == 0 {
		selectorOutbounds = []string{"direct"}
	} else {
		selectorOutbounds = append([]string{"auto"}, tags...)
	}

	header := []map[string]any{
		{"type": "selector", "tag": "proxy", "outbounds": selectorOutbounds, "default": selectorOutbounds[0]},
	}
	if len(tags) > 0 {
		header = append(header, map[string]any{
			"type":      "urltest",
			"tag":       "auto",
			"outbounds": tags,
			"url":       "https://www.gstatic.com/generate_204",
			"interval":  "5m",
		})
	}
	header = append(header,
		map[string]any{"type": "direct", "tag": "direct"},
		map[string]any{"type": "block", "tag": "block"},
	)

	doc := map[string]any{
		"log": map[string]any{"level": "warn"},
		"outbounds": append(header, outbounds...),
		"route": map[string]any{
			"rules": []map[string]any{
				{"domain_suffix": []string{"doubleclick.net", "googlesyndication.com"}, "outbound": "block"},
				{"domain_suffix": []string{"openai.com", "chatgpt.com", "anthropic.com", "claude.ai", "gemini.google.com"}, "outbound": "proxy"},
				{"domain_suffix": []string{"cn", "baidu.com", "qq.com"}, "outbound": "direct"},
				{"ip_is_private": true, "outbound": "direct"},
			},
			"final": "proxy",
		},
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	return string(raw)
}

func buildSingBoxOutbound(n SubNode) map[string]any {
	ob := map[string]any{
		"type":        n.Protocol,
		"tag":         n.Name,
		"server":      n.Server,
		"server_port": n.Port,
	}
	switch n.Protocol {
	case "vless":
		ob["uuid"] = n.UUID
		if n.Flow != "" {
			ob["flow"] = n.Flow
		}
	case "vmess":
		ob["uuid"] = n.UUID
		ob["security"] = "auto"
		ob["alter_id"] = 0
	case "trojan", "hysteria2", "anytls":
		ob["password"] = n.Password
	case "tuic":
		ob["uuid"] = n.UUID
		ob["password"] = n.Password
		if n.CongestionCtrl != "" {
			ob["congestion_control"] = n.CongestionCtrl
		}
	case "shadowsocks":
		ob["method"] = defaultStr(n.Method, "2022-blake3-aes-128-gcm")
		ob["password"] = n.Password
	case "http", "socks":
		if n.Username != "" {
			ob["username"] = n.Username
			ob["password"] = n.Password
		}
	}

	if n.Security == "tls" || n.Security == "reality" {
		tlsObj := map[string]any{"enabled": true}
		if n.SNI != "" {
			tlsObj["server_name"] = n.SNI
		}
		if n.Security == "reality" {
			tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": defaultStr(n.Fingerprint, "edge")}
			tlsObj["reality"] = map[string]any{
				"enabled":    true,
				"public_key": n.RealityPublicKey,
				"short_id":   n.RealityShortID,
			}
		}
		ob["tls"] = tlsObj
	}

	switch n.Transport {
	case "ws":
		tr := map[string]any{"type": "ws", "path": defaultStr(n.WSPath, "/")}
		if n.WSHost != "" {
			tr["headers"] = map[string]any{"Host": n.WSHost}
		}
		ob["transport"] = tr
	case "grpc":
		ob["transport"] = map[string]any{"type": "grpc", "service_name": defaultStr(n.GRPCService, "gun")}
	case "httpupgrade":
		tr := map[string]any{"type": "httpupgrade", "path": defaultStr(n.HTTPPath, "/")}
		if n.HTTPHost != "" {
			tr["host"] = n.HTTPHost
		}
		ob["transport"] = tr
	}
	return ob
}

// ============================================================================
// 5. V2Ray (Base64 Share URI list) Compiler
// ============================================================================

func compileV2RayBase64(nodes []SubNode) string {
	lines := make([]string, 0, len(nodes))
	for _, n := range nodes {
		uri := FormatNodeShareURI(n)
		if uri != "" {
			lines = append(lines, uri)
		}
	}
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n")))
}

// FormatNodeShareURI encodes a normalized SubNode into its standard share URI.
func FormatNodeShareURI(n SubNode) string {
	if n.RawURI != "" {
		if n.Name != "" {
			base := n.RawURI
			if idx := strings.IndexByte(base, '#'); idx >= 0 {
				base = base[:idx]
			}
			return base + "#" + url.QueryEscape(n.Name)
		}
		return n.RawURI
	}

	hostPort := formatHostPort(n.Server, n.Port)
	frag := url.QueryEscape(n.Name)

	switch n.Protocol {
	case "vless":
		q := url.Values{}
		q.Set("encryption", "none")
		q.Set("type", defaultStr(n.Transport, "tcp"))
		q.Set("security", defaultStr(n.Security, "none"))
		if n.Flow != "" {
			q.Set("flow", n.Flow)
		}
		if n.SNI != "" {
			q.Set("sni", n.SNI)
		}
		if n.Security == "reality" {
			q.Set("fp", defaultStr(n.Fingerprint, "edge"))
			q.Set("pbk", n.RealityPublicKey)
			if n.RealityShortID != "" {
				q.Set("sid", n.RealityShortID)
			}
			if n.SpiderX != "" {
				q.Set("spx", n.SpiderX)
			}
		}
		if n.Transport == "ws" {
			q.Set("path", defaultStr(n.WSPath, "/"))
			if n.WSHost != "" {
				q.Set("host", n.WSHost)
			}
		} else if n.Transport == "grpc" {
			q.Set("serviceName", defaultStr(n.GRPCService, "gun"))
		} else if n.Transport == "httpupgrade" || n.Transport == "xhttp" {
			q.Set("path", defaultStr(n.HTTPPath, "/"))
			if n.HTTPHost != "" {
				q.Set("host", n.HTTPHost)
			}
		}
		return fmt.Sprintf("vless://%s@%s?%s#%s", url.User(n.UUID).String(), hostPort, q.Encode(), frag)

	case "vmess":
		obj := map[string]any{
			"v":    "2",
			"ps":   n.Name,
			"add":  n.Server,
			"port": strconv.Itoa(n.Port),
			"id":   n.UUID,
			"aid":  "0",
			"scy":  "auto",
			"net":  defaultStr(n.Transport, "tcp"),
			"type": "none",
			"host": n.WSHost,
			"path": n.WSPath,
			"tls":  "",
			"sni":  n.SNI,
		}
		if n.Security == "tls" {
			obj["tls"] = "tls"
		}
		raw, _ := json.Marshal(obj)
		return "vmess://" + base64.StdEncoding.EncodeToString(raw)

	case "trojan":
		q := url.Values{}
		q.Set("security", "tls")
		q.Set("type", defaultStr(n.Transport, "tcp"))
		if n.SNI != "" {
			q.Set("sni", n.SNI)
		}
		return fmt.Sprintf("trojan://%s@%s?%s#%s", url.QueryEscape(n.Password), hostPort, q.Encode(), frag)

	case "shadowsocks":
		cred := base64.StdEncoding.EncodeToString([]byte(defaultStr(n.Method, "2022-blake3-aes-128-gcm") + ":" + n.Password))
		return fmt.Sprintf("ss://%s@%s#%s", cred, hostPort, frag)

	case "hysteria2":
		q := url.Values{}
		if n.SNI != "" {
			q.Set("sni", n.SNI)
		}
		if n.ObfsType != "" {
			q.Set("obfs", n.ObfsType)
			q.Set("obfs-password", n.ObfsPassword)
		}
		return fmt.Sprintf("hysteria2://%s@%s?%s#%s", url.QueryEscape(n.Password), hostPort, q.Encode(), frag)

	case "tuic":
		q := url.Values{}
		if n.SNI != "" {
			q.Set("sni", n.SNI)
		}
		if n.CongestionCtrl != "" {
			q.Set("congestion_control", n.CongestionCtrl)
		}
		return fmt.Sprintf("tuic://%s:%s@%s?%s#%s", url.QueryEscape(n.UUID), url.QueryEscape(n.Password), hostPort, q.Encode(), frag)

	case "anytls":
		q := url.Values{}
		if n.SNI != "" {
			q.Set("sni", n.SNI)
		}
		if n.Security == "reality" {
			q.Set("security", "reality")
			q.Set("pbk", n.RealityPublicKey)
			if n.RealityShortID != "" {
				q.Set("sid", n.RealityShortID)
			}
			q.Set("fp", defaultStr(n.Fingerprint, "edge"))
		}
		if n.AnyTLSKeepalive != "" {
			q.Set("keepalive", n.AnyTLSKeepalive)
		}
		return fmt.Sprintf("anytls://%s@%s?%s#%s", url.QueryEscape(n.Password), hostPort, q.Encode(), frag)

	case "http":
		scheme := "http"
		if n.Security == "tls" {
			scheme = "https"
		}
		return fmt.Sprintf("%s://%s:%s@%s#%s", scheme, url.QueryEscape(n.Username), url.QueryEscape(n.Password), hostPort, frag)

	case "socks":
		return fmt.Sprintf("socks5://%s:%s@%s#%s", url.QueryEscape(n.Username), url.QueryEscape(n.Password), hostPort, frag)
	default:
		return ""
	}
}

func formatHostPort(host string, port int) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func defaultStr(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

// LandingPageData holds strictly read-only summary data for the browser HTML landing page.
type LandingPageData struct {
	Username      string
	UniversalURL  string
	UsedBytes     int64
	QuotaBytes    int64
	ExpiresAtText string
	NodeCount     int
}

// RenderLandingHTML renders the strictly read-only HTML landing page (Spec Section 2.8.C):
// - Displays quota progress bar, expiry date, node count, universal link copy, and 6 client ?target= import buttons.
// - ZERO token rotation buttons, ZERO panel origin callbacks!
func RenderLandingHTML(d LandingPageData) string {
	pct := 0.0
	if d.QuotaBytes > 0 {
		pct = float64(d.UsedBytes) * 100 / float64(d.QuotaBytes)
		if pct > 100 {
			pct = 100
		}
	}
	expText := d.ExpiresAtText
	if expText == "" {
		expText = "Permanent"
	}
	uEsc := html.EscapeString(d.UniversalURL)
	userEsc := html.EscapeString(d.Username)
	clients := []struct{ Label, Target string }{
		{"Mihomo / Clash Verge", TargetMihomo},
		{"sing-box / Hiddify", TargetSingBox},
		{"Shadowrocket / V2Ray", TargetV2Ray},
		{"Surge", TargetSurge},
		{"Loon", TargetLoon},
		{"Stash", TargetStash},
	}

	var btns strings.Builder
	for _, c := range clients {
		tURL := html.EscapeString(d.UniversalURL + "?target=" + c.Target)
		btns.WriteString(fmt.Sprintf(
			`<a class="btn" href="%s" rel="noopener noreferrer">%s</a>`,
			tURL, html.EscapeString(c.Label)))
	}

	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s · Subscription</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:24px}
.card{max-width:640px;margin:24px auto;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:24px;box-shadow:0 1px 3px rgba(0,0,0,.05)}
.meta{display:flex;gap:16px;flex-wrap:wrap;margin:12px 0;font-size:14px;color:#475569}
.bar{height:8px;background:#e2e8f0;border-radius:999px;overflow:hidden;margin:12px 0}
.bar>div{height:100%%;background:#2563eb;width:%.1f%%}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:10px;margin-top:16px}
.btn{display:block;text-align:center;padding:10px 12px;border-radius:8px;border:1px solid #cbd5e1;color:#0f172a;text-decoration:none;font-weight:500}
.btn:hover{background:#eff6ff;border-color:#2563eb}
.urlbox{width:100%%;padding:10px;border:1px solid #cbd5e1;border-radius:8px;font-family:monospace;font-size:13px;box-sizing:border-box}
</style>
</head>
<body>
<div class="card">
  <h1>%s</h1>
  <div class="meta">
    <span>Nodes: <strong>%d</strong></span>
    <span>Expires: <strong>%s</strong></span>
    <span>Usage: <strong>%s / %s</strong></span>
  </div>
  <div class="bar"><div></div></div>
  <label>Universal Subscription URL (Auto-Detects Client)</label>
  <input class="urlbox" type="text" readonly value="%s">
  <div class="grid">%s</div>
</div>
</body>
</html>`,
		userEsc, pct, userEsc, d.NodeCount, html.EscapeString(expText),
		formatBytes(d.UsedBytes), formatQuotaBytes(d.QuotaBytes), uEsc, btns.String())
}

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

func formatQuotaBytes(q int64) string {
	if q <= 0 {
		return "Unlimited"
	}
	return formatBytes(q)
}
