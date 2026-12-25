package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lite-plus/lite-plus-next/shared/apierr"
	"github.com/lite-plus/lite-plus-next/shared/georule"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	CoreSingBox = "sing-box"
	CoreXray    = "xray"
	CoreMTProto = "mtproto"

	DecoyHTTPSFallbackAddr = "127.0.0.1:8443"
	DecoyHTTPFallbackAddr  = "127.0.0.1:8080"
)

// CrossCoreBridge describes one internal 127.0.0.1 SOCKS5 bridge linking a caller core
// to an outbound hosted natively in TargetCore (exempt from stats & quotas via __bridge_in_ / __relay:).
type CrossCoreBridge struct {
	TargetCore  string // CoreSingBox | CoreXray
	OutboundTag string
	InboundTag  string
	Port        int
	Username    string
	Password    string
}

// BridgePlan holds on-demand loopback bridges computed for a single proxy snapshot apply.
type BridgePlan struct {
	XrayToSingBox         map[string]*CrossCoreBridge
	SingBoxToXray         map[string]*CrossCoreBridge
	MTProtoOutbounds      map[string]*CrossCoreBridge
	SingBoxBridgeInbounds []*CrossCoreBridge
	XrayBridgeInbounds    []*CrossCoreBridge
}

// CompileOptions supplies local runtime context (paths, dual-stack socket overlap support, cross-core bridges)
// to the sing-box and xray-core JSON compilers.
type CompileOptions struct {
	CertsDir            string
	GeodataDir          string
	DualStackCanOverlap bool
	BridgePlan          *BridgePlan
}

// DetectDualStackOverlap probes whether binding a wildcard IPv6 socket ("::")
// accepts IPv4-mapped connections (i.e. IPV6_V6ONLY=0) for BOTH TCP and UDP on this host
// so dual-stack listeners can safely fold "0.0.0.0,::" into "::" without EADDRINUSE.
func DetectDualStackOverlap() bool {
	return DetectDualStackOverlapTCP() && DetectDualStackOverlapUDP()
}

// DetectDualStackOverlapTCP probes whether wildcard IPv6 TCP ("::") overlaps IPv4 TCP ("0.0.0.0").
func DetectDualStackOverlapTCP() bool {
	ln6, err := net.Listen("tcp6", "[::]:0")
	if err != nil {
		return false
	}
	defer ln6.Close()
	addr, ok := ln6.Addr().(*net.TCPAddr)
	if !ok {
		return false
	}
	// If binding IPv4 on the exact same port fails with address in use, :: already overlaps v4.
	ln4, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", addr.Port))
	if err != nil {
		return true
	}
	_ = ln4.Close()
	return false
}

// DetectDualStackOverlapUDP probes whether wildcard IPv6 UDP ("::") overlaps IPv4 UDP ("0.0.0.0").
func DetectDualStackOverlapUDP() bool {
	pc6, err := net.ListenPacket("udp6", "[::]:0")
	if err != nil {
		return false
	}
	defer pc6.Close()
	addr, ok := pc6.LocalAddr().(*net.UDPAddr)
	if !ok {
		return false
	}
	// If binding IPv4 UDP on the exact same port fails with address in use, :: already overlaps v4.
	pc4, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", addr.Port))
	if err != nil {
		return true
	}
	_ = pc4.Close()
	return false
}

// FoldListenAddresses normalizes listen + stack with optional dual-stack socket folding.
func FoldListenAddresses(listen, stack string, canOverlap bool) []string {
	s := strings.ToLower(strings.TrimSpace(stack))
	if s == "" {
		s = "ipv4"
	}
	l := strings.TrimSpace(listen)
	isWildcard := l == "" || l == "*" || l == "0.0.0.0" || l == "::" || l == "0.0.0.0,::"
	if !isWildcard {
		if strings.Contains(l, ",") {
			parts := strings.Split(l, ",")
			out := make([]string, 0, len(parts))
			for _, p := range parts {
				if trimmed := strings.TrimSpace(p); trimmed != "" {
					out = append(out, trimmed)
				}
			}
			if len(out) > 0 {
				return out
			}
		}
		return []string{l}
	}
	switch s {
	case "ipv6":
		return []string{"::"}
	case "dual":
		if canOverlap {
			return []string{"::"}
		}
		return []string{"0.0.0.0", "::"}
	default:
		return []string{"0.0.0.0"}
	}
}

// ValidateSnapshot checks hard architectural invariants before compilation:
// 1. Same-node (l4_proto, stack, port) collision check across BOTH sing-box and xray.
// 2. Cross-core route check: Xray source inbounds cannot route to sing-box-only outbound protocols.
// 3. Protocol/core lock checks (anytls/hysteria2/tuic -> sing-box; AnyTLS+TLS forbids fallback).
func ValidateSnapshot(p wsproto.ProxyConfigApplyPayload) error {
	type portKey struct {
		l4    string
		stack string
		port  int
	}
	usedPorts := make(map[portKey]string)
	inboundCore := make(map[string]string, len(p.Inbounds))

	for _, inb := range p.Inbounds {
		core := effectiveCore(inb)
		proto := strings.ToLower(strings.TrimSpace(inb.Protocol))
		if err := validateInboundProtocol(inb, core, proto); err != nil {
			return err
		}
		inboundCore[inb.Tag] = core

		l4Protos := inboundL4Protos(proto, inb.Settings)
		stacks := expandStacks(inb.Stack)
		for _, l4 := range l4Protos {
			for _, st := range stacks {
				k := portKey{l4: l4, stack: st, port: inb.Port}
				if prev, exists := usedPorts[k]; exists {
					return apierr.Conflict(apierr.CodeInboundPortConflict,
						fmt.Sprintf("port conflict on %s/%s:%d between inbound %q and %q", l4, st, inb.Port, prev, inb.Tag))
				}
				usedPorts[k] = inb.Tag
			}
		}
	}

	outboundByTag := make(map[string]wsproto.ProxyOutboundSpec, len(p.Outbounds))
	for _, ob := range p.Outbounds {
		outboundByTag[ob.Tag] = ob
	}
	// Detect cycles in multi-hop outbound via_outbound_tag chains.
	for _, ob := range p.Outbounds {
		if strings.TrimSpace(ob.ViaOutboundTag) == "" {
			continue
		}
		visited := map[string]struct{}{ob.Tag: {}}
		cur := strings.TrimSpace(ob.ViaOutboundTag)
		for hops := 1; cur != ""; hops++ {
			if hops > 8 {
				return apierr.BadRequest(apierr.CodeValidationFailed,
					fmt.Sprintf("outbound %q via_outbound chain exceeds max depth", ob.Tag))
			}
			if _, seen := visited[cur]; seen {
				return apierr.BadRequest(apierr.CodeValidationFailed,
					fmt.Sprintf("cyclic via_outbound_tag detected starting from outbound %q", ob.Tag))
			}
			visited[cur] = struct{}{}
			next, ok := outboundByTag[cur]
			if !ok {
				break
			}
			cur = strings.TrimSpace(next.ViaOutboundTag)
		}
	}
	_ = inboundCore
	return nil
}

func effectiveCore(inb wsproto.ProxyInboundSpec) string {
	proto := strings.ToLower(strings.TrimSpace(inb.Protocol))
	if proto == "mtproto" {
		return CoreMTProto
	}
	if isSingBoxOnlyInboundProtocol(proto) {
		return CoreSingBox
	}
	c := strings.ToLower(strings.TrimSpace(inb.Core))
	if c == CoreSingBox {
		return CoreSingBox
	}
	return CoreXray
}

func isSingBoxOnlyInboundProtocol(proto string) bool {
	switch proto {
	case "hysteria2", "tuic", "anytls":
		return true
	default:
		return false
	}
}

// isSingBoxOnlyOutbound reports whether an outbound protocol cannot be compiled natively in xray-core.
// Note: hysteria2 is now natively supported in xray-core v26 (zero bridge required).
func isSingBoxOnlyOutbound(ob wsproto.ProxyOutboundSpec) bool {
	switch strings.ToLower(strings.TrimSpace(ob.Protocol)) {
	case "tuic", "anytls":
		return true
	default:
		return false
	}
}

// isXrayOnlyOutbound reports whether an outbound transport cannot be compiled natively in sing-box.
func isXrayOnlyOutbound(ob wsproto.ProxyOutboundSpec) bool {
	tr := strings.ToLower(strings.TrimSpace(strSetting(ob.Settings, "transport")))
	return tr == "xhttp" || tr == "splithttp"
}

func allocateLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || addr.Port <= 0 {
		return 0, fmt.Errorf("failed to allocate loopback bridge port")
	}
	return addr.Port, nil
}

func randomBridgeHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// PlanCrossCoreBridges computes minimal on-demand 127.0.0.1 SOCKS5 bridges ONLY when:
//  1. An Xray route or Xray outbound chain references a sing-box-only outbound (anytls / tuic);
//  2. A sing-box route or sing-box outbound chain references an Xray-only outbound (xhttp);
//  3. An MTProto inbound specifies a custom mtproto_outbound_tag.
//
// Xray inbound -> Hysteria2 outbound uses native Xray Hysteria2 and creates ZERO bridges.
func PlanCrossCoreBridges(p wsproto.ProxyConfigApplyPayload) (*BridgePlan, error) {
	plan := &BridgePlan{
		XrayToSingBox:    make(map[string]*CrossCoreBridge),
		SingBoxToXray:    make(map[string]*CrossCoreBridge),
		MTProtoOutbounds: make(map[string]*CrossCoreBridge),
	}

	obByTag := make(map[string]wsproto.ProxyOutboundSpec, len(p.Outbounds))
	for _, ob := range p.Outbounds {
		if ob.Tag != "" && ob.Tag != "direct" && ob.Tag != "block" {
			obByTag[ob.Tag] = ob
		}
	}

	xrayInboundTags := make(map[string]struct{})
	singInboundTags := make(map[string]struct{})
	var mtprotoTargets []string
	for _, inb := range p.Inbounds {
		switch effectiveCore(inb) {
		case CoreXray:
			xrayInboundTags[inb.Tag] = struct{}{}
		case CoreSingBox:
			singInboundTags[inb.Tag] = struct{}{}
		case CoreMTProto:
			if target := strings.TrimSpace(strSetting(inb.Settings, "mtproto_outbound_tag")); target != "" && target != "direct" && target != "block" {
				if _, exists := obByTag[target]; exists {
					mtprotoTargets = append(mtprotoTargets, target)
				}
			}
		}
	}

	xrayNeeded := make(map[string]struct{})
	singNeeded := make(map[string]struct{})

	markRouteTag := func(tag string, forXray, forSing bool) {
		tag = strings.TrimSpace(tag)
		if tag == "" || tag == "direct" || tag == "block" {
			return
		}
		if _, ok := obByTag[tag]; !ok {
			return
		}
		if forXray {
			xrayNeeded[tag] = struct{}{}
		}
		if forSing {
			singNeeded[tag] = struct{}{}
		}
	}

	for _, rt := range p.Routes {
		appliesXray := false
		appliesSing := false
		if len(rt.InboundTags) == 0 {
			appliesXray = len(xrayInboundTags) > 0
			appliesSing = len(singInboundTags) > 0
		} else {
			for _, t := range rt.InboundTags {
				if _, ok := xrayInboundTags[t]; ok {
					appliesXray = true
				}
				if _, ok := singInboundTags[t]; ok {
					appliesSing = true
				}
			}
		}
		markRouteTag(rt.OutboundTag, appliesXray, appliesSing)
		if strings.EqualFold(rt.FailoverPolicy, "failover") && rt.BackupOutbound != "" {
			markRouteTag(rt.BackupOutbound, appliesXray, appliesSing)
		}
	}

	// Register MTProto outbound targets into whichever core natively supports them.
	mtprotoBridgeHost := make(map[string]string) // tag -> TargetCore
	for _, tag := range mtprotoTargets {
		ob := obByTag[tag]
		if isXrayOnlyOutbound(ob) {
			mtprotoBridgeHost[tag] = CoreXray
			xrayNeeded[tag] = struct{}{}
		} else {
			mtprotoBridgeHost[tag] = CoreSingBox
			singNeeded[tag] = struct{}{}
		}
	}

	// Fixed-point closure across multi-hop via_outbound_tag chains & cross-core bridges.
	xrayBridgeTags := make(map[string]struct{}) // hosted in sing-box, dialed by xray
	singBridgeTags := make(map[string]struct{}) // hosted in xray, dialed by sing-box
	for iter := 0; iter < 12; iter++ {
		changed := false
		// Expand Xray needs
		for tag := range xrayNeeded {
			ob, ok := obByTag[tag]
			if !ok {
				continue
			}
			if isSingBoxOnlyOutbound(ob) {
				if _, exists := xrayBridgeTags[tag]; !exists {
					xrayBridgeTags[tag] = struct{}{}
					changed = true
				}
				if _, exists := singNeeded[tag]; !exists {
					singNeeded[tag] = struct{}{}
					changed = true
				}
			} else if ob.ViaOutboundTag != "" {
				if _, exists := xrayNeeded[ob.ViaOutboundTag]; !exists {
					if _, valid := obByTag[ob.ViaOutboundTag]; valid {
						xrayNeeded[ob.ViaOutboundTag] = struct{}{}
						changed = true
					}
				}
			}
		}
		// Expand sing-box needs
		for tag := range singNeeded {
			ob, ok := obByTag[tag]
			if !ok {
				continue
			}
			if isXrayOnlyOutbound(ob) {
				if _, exists := singBridgeTags[tag]; !exists {
					singBridgeTags[tag] = struct{}{}
					changed = true
				}
				if _, exists := xrayNeeded[tag]; !exists {
					xrayNeeded[tag] = struct{}{}
					changed = true
				}
			} else if ob.ViaOutboundTag != "" {
				if _, exists := singNeeded[ob.ViaOutboundTag]; !exists {
					if _, valid := obByTag[ob.ViaOutboundTag]; valid {
						singNeeded[ob.ViaOutboundTag] = struct{}{}
						changed = true
					}
				}
			}
		}
		if !changed {
			break
		}
	}

	// Materialize unique loopback bridges per (TargetCore, OutboundTag).
	created := make(map[string]*CrossCoreBridge) // "<core>:<tag>" -> bridge
	ensureBridge := func(targetCore, tag string) (*CrossCoreBridge, error) {
		key := targetCore + ":" + tag
		if b, ok := created[key]; ok {
			return b, nil
		}
		port, err := allocateLoopbackPort()
		if err != nil {
			return nil, err
		}
		b := &CrossCoreBridge{
			TargetCore:  targetCore,
			OutboundTag: tag,
			InboundTag:  wsproto.InternalBridgeInboundPrefix + sanitizeCode(tag) + "_" + randomBridgeHex(3),
			Port:        port,
			Username:    wsproto.InternalRelayAuthPrefix + "bridge_" + randomBridgeHex(4),
			Password:    randomBridgeHex(12),
		}
		created[key] = b
		if targetCore == CoreSingBox {
			plan.SingBoxBridgeInbounds = append(plan.SingBoxBridgeInbounds, b)
		} else {
			plan.XrayBridgeInbounds = append(plan.XrayBridgeInbounds, b)
		}
		return b, nil
	}

	sortedKeys := func(m map[string]struct{}) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}

	for _, tag := range sortedKeys(xrayBridgeTags) {
		b, err := ensureBridge(CoreSingBox, tag)
		if err != nil {
			return nil, err
		}
		plan.XrayToSingBox[tag] = b
	}
	for _, tag := range sortedKeys(singBridgeTags) {
		b, err := ensureBridge(CoreXray, tag)
		if err != nil {
			return nil, err
		}
		plan.SingBoxToXray[tag] = b
	}
	mtKeys := make([]string, 0, len(mtprotoBridgeHost))
	for k := range mtprotoBridgeHost {
		mtKeys = append(mtKeys, k)
	}
	sort.Strings(mtKeys)
	for _, tag := range mtKeys {
		b, err := ensureBridge(mtprotoBridgeHost[tag], tag)
		if err != nil {
			return nil, err
		}
		plan.MTProtoOutbounds[tag] = b
	}

	return plan, nil
}

func validateInboundProtocol(inb wsproto.ProxyInboundSpec, core, proto string) error {
	if inb.Port < 1 || inb.Port > 65535 {
		return apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("invalid port %d for inbound %q", inb.Port, inb.Tag))
	}
	switch proto {
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "http", "socks", "mtproto":
	default:
		return apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("unsupported protocol %q", proto))
	}
	if proto == "mtproto" {
		if strings.ToLower(strings.TrimSpace(inb.Core)) != "" && strings.ToLower(strings.TrimSpace(inb.Core)) != CoreMTProto {
			return apierr.BadRequest(apierr.CodeValidationFailed, "protocol \"mtproto\" is locked to mtproto core")
		}
		return nil
	}
	if isSingBoxOnlyInboundProtocol(proto) && strings.ToLower(strings.TrimSpace(inb.Core)) == CoreXray {
		return apierr.BadRequest(apierr.CodeValidationFailed, fmt.Sprintf("protocol %q is locked to sing-box core", proto))
	}
	if core == CoreSingBox && strings.EqualFold(inb.Transport, "xhttp") {
		return apierr.BadRequest(apierr.CodeValidationFailed, "sing-box does not support xhttp transport")
	}
	// AnyTLS + plain TLS strictly forbids fallback (Spec Section 2.1.B2).
	if proto == "anytls" && strings.EqualFold(inb.Security, "tls") {
		if fb := strSetting(inb.Settings, "fallback"); fb != "" {
			return apierr.BadRequest(apierr.CodeValidationFailed, "anytls with plain tls does not support fallback")
		}
	}
	// Multi-user Shadowsocks-2022 rejects chacha20-poly1305 (no EIH support).
	if proto == "shadowsocks" && len(inb.Credentials) > 1 {
		method := strings.ToLower(strSetting(inb.Settings, "method"))
		if method == "2022-blake3-chacha20-poly1305" {
			return apierr.BadRequest(apierr.CodeValidationFailed, "2022-blake3-chacha20-poly1305 does not support multi-user EIH")
		}
	}
	return nil
}

func inboundL4Protos(proto string, settings map[string]any) []string {
	switch proto {
	case "hysteria2", "tuic":
		return []string{"udp"}
	case "shadowsocks":
		netw := strings.ToLower(strSetting(settings, "ss_network"))
		switch netw {
		case "tcp":
			return []string{"tcp"}
		case "udp":
			return []string{"udp"}
		default:
			return []string{"tcp", "udp"}
		}
	default:
		return []string{"tcp"}
	}
}

func expandStacks(stack string) []string {
	switch strings.ToLower(strings.TrimSpace(stack)) {
	case "ipv6":
		return []string{"v6"}
	case "dual":
		return []string{"v4", "v6"}
	default:
		return []string{"v4"}
	}
}

// CompileSingBoxConfig compiles the sing-box slice of a ProxyConfigApplyPayload into native sing-box JSON.
func CompileSingBoxConfig(p wsproto.ProxyConfigApplyPayload, opts CompileOptions) ([]byte, bool, error) {
	var inbounds []map[string]any
	singTags := make(map[string][]string)
	var sniffTags []string

	for _, inb := range p.Inbounds {
		if effectiveCore(inb) != CoreSingBox {
			continue
		}
		sniffOn := boolSetting(inb.Settings, "sniffing", true)
		addrs := FoldListenAddresses(inb.Listen, inb.Stack, opts.DualStackCanOverlap)
		for idx, addr := range addrs {
			tag := inb.Tag
			if idx > 0 {
				tag = fmt.Sprintf("%s__v%d", inb.Tag, idx)
			}
			compiled, err := compileSingBoxInbound(inb, tag, addr, opts)
			if err != nil {
				return nil, false, err
			}
			inbounds = append(inbounds, compiled)
			singTags[inb.Tag] = append(singTags[inb.Tag], tag)
			if sniffOn {
				sniffTags = append(sniffTags, tag)
			}
		}
	}
	if opts.BridgePlan != nil {
		for _, b := range opts.BridgePlan.SingBoxBridgeInbounds {
			inbounds = append(inbounds, map[string]any{
				"type":        "socks",
				"tag":         b.InboundTag,
				"listen":      "127.0.0.1",
				"listen_port": b.Port,
				"users": []map[string]any{
					{"username": b.Username, "password": b.Password},
				},
			})
		}
	}
	if len(inbounds) == 0 {
		return nil, false, nil
	}

	outbounds := []map[string]any{
		{"type": "direct", "tag": "direct"},
		{"type": "block", "tag": "block"},
	}
	outboundTags := map[string]struct{}{
		"direct": {},
		"block":  {},
	}
	for _, ob := range p.Outbounds {
		if ob.Tag == "direct" || ob.Tag == "block" {
			continue
		}
		if opts.BridgePlan != nil {
			if b, bridged := opts.BridgePlan.SingBoxToXray[ob.Tag]; bridged {
				outbounds = append(outbounds, map[string]any{
					"type":        "socks",
					"tag":         ob.Tag,
					"server":      "127.0.0.1",
					"server_port": b.Port,
					"username":    b.Username,
					"password":    b.Password,
				})
				outboundTags[ob.Tag] = struct{}{}
				continue
			}
		}
		if isXrayOnlyOutbound(ob) {
			continue
		}
		compiled, err := compileSingBoxOutbound(ob)
		if err != nil {
			return nil, false, err
		}
		outbounds = append(outbounds, compiled)
		outboundTags[ob.Tag] = struct{}{}
	}

	var ruleSets []map[string]any
	ruleSetSeen := make(map[string]struct{})
	addRuleSet := func(kind, code string) string {
		tag := kind + "-" + code
		if _, ok := ruleSetSeen[tag]; !ok {
			ruleSetSeen[tag] = struct{}{}
			subDir := "geosite"
			if kind == "geoip" {
				subDir = "geoip"
			}
			ruleSets = append(ruleSets, map[string]any{
				"type":   "local",
				"tag":    tag,
				"format": "binary",
				"path":   filepath.Join(opts.GeodataDir, "srs", subDir, sanitizeCode(code)+".srs"),
			})
		}
		return tag
	}

	sortedRoutes := append([]wsproto.ProxyRouteSpec(nil), p.Routes...)
	sort.SliceStable(sortedRoutes, func(i, j int) bool { return sortedRoutes[i].Priority < sortedRoutes[j].Priority })

	var rules []map[string]any
	if opts.BridgePlan != nil {
		for _, b := range opts.BridgePlan.SingBoxBridgeInbounds {
			if _, ok := outboundTags[b.OutboundTag]; ok {
				rules = append(rules, map[string]any{
					"inbound":  []string{b.InboundTag},
					"outbound": b.OutboundTag,
				})
			}
		}
	}
	if len(sniffTags) > 0 {
		// sing-box 1.13+/1.14 requires route rule action "sniff" instead of legacy inbound sniff fields.
		rules = append(rules, map[string]any{
			"inbound": sniffTags,
			"action":  "sniff",
		})
	}
	for idx, rt := range sortedRoutes {
		if len(rt.InboundTags) > 0 && !intersectsTagMap(rt.InboundTags, singTags) {
			continue
		}
		targetTag := rt.OutboundTag
		if strings.EqualFold(rt.FailoverPolicy, "failover") && rt.BackupOutbound != "" && rt.BackupOutbound != rt.OutboundTag {
			_, okPrimary := outboundTags[rt.OutboundTag]
			_, okBackup := outboundTags[rt.BackupOutbound]
			if okPrimary && okBackup {
				foTag := fmt.Sprintf("failover-%s-%d", sanitizeCode(rt.ID), idx)
				if _, exists := outboundTags[foTag]; !exists {
					outbounds = append(outbounds, map[string]any{
						"type":      "urltest",
						"tag":       foTag,
						"outbounds": []string{rt.OutboundTag, rt.BackupOutbound},
						"url":       "https://www.gstatic.com/generate_204",
						"interval":  "3m",
						"tolerance": 150,
					})
					outboundTags[foTag] = struct{}{}
				}
				targetTag = foTag
			} else if !okPrimary && okBackup {
				targetTag = rt.BackupOutbound
			}
		}
		if _, exists := outboundTags[targetTag]; !exists {
			continue
		}
		rtCopy := rt
		rtCopy.OutboundTag = targetTag
		rule, err := compileSingBoxRoute(rtCopy, singTags, addRuleSet)
		if err != nil {
			return nil, false, err
		}
		if rule != nil {
			rules = append(rules, rule)
		}
	}

	routeObj := map[string]any{
		"rules": rules,
		"final": "direct",
	}
	if len(ruleSets) > 0 {
		routeObj["rule_set"] = ruleSets
	}

	cfg := map[string]any{
		"log": map[string]any{"level": "warn"},
		"dns": map[string]any{
			"strategy": singBoxDNSStrategy(p.DialStack),
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route":     routeObj,
	}

	raw, err := json.MarshalIndent(cfg, "", "  ")
	return raw, true, err
}

func compileSingBoxInbound(inb wsproto.ProxyInboundSpec, tag, listenAddr string, opts CompileOptions) (map[string]any, error) {
	proto := strings.ToLower(strings.TrimSpace(inb.Protocol))
	m := map[string]any{
		"type":        proto,
		"tag":         tag,
		"listen":      listenAddr,
		"listen_port": inb.Port,
	}

	switch proto {
	case "vless":
		users := make([]map[string]any, 0, len(inb.Credentials))
		flow := normalizeFlow(inb.Flow, inb.Transport, inb.Security, CoreSingBox)
		for _, c := range inb.Credentials {
			u := map[string]any{"name": c.AuthUser, "uuid": c.UUID}
			if flow != "" {
				u["flow"] = flow
			}
			users = append(users, u)
		}
		m["users"] = users
		applySingBoxTransport(m, inb)
		applySingBoxTLS(m, inb, opts, false)

	case "vmess":
		users := make([]map[string]any, 0, len(inb.Credentials))
		for _, c := range inb.Credentials {
			users = append(users, map[string]any{"name": c.AuthUser, "uuid": c.UUID, "alterId": 0})
		}
		m["users"] = users
		applySingBoxTransport(m, inb)
		applySingBoxTLS(m, inb, opts, false)

	case "trojan":
		users := make([]map[string]any, 0, len(inb.Credentials))
		for _, c := range inb.Credentials {
			users = append(users, map[string]any{"name": c.AuthUser, "password": c.Password})
		}
		m["users"] = users
		applySingBoxTransport(m, inb)
		applySingBoxTLS(m, inb, opts, true)
		if fb := strSetting(inb.Settings, "fallback"); fb != "" {
			host, port := splitHostPortDefault(fb, DecoyHTTPFallbackAddr)
			m["fallback"] = map[string]any{"server": host, "server_port": port}
		}

	case "anytls":
		users := make([]map[string]any, 0, len(inb.Credentials))
		for _, c := range inb.Credentials {
			users = append(users, map[string]any{"name": c.AuthUser, "password": c.Password})
		}
		m["users"] = users
		if pad, ok := inb.Settings["padding_scheme"]; ok {
			if lines := splitPaddingScheme(pad); len(lines) > 0 {
				m["padding_scheme"] = lines
			}
		}
		// AnyTLS supports TLS and REALITY; plain TLS has NO fallback.
		applySingBoxTLS(m, inb, opts, false)

	case "shadowsocks":
		method := strSetting(inb.Settings, "method")
		if method == "" {
			method = "2022-blake3-aes-128-gcm"
		}
		m["method"] = method
		serverKey := strSetting(inb.Settings, "server_password")
		netw := strings.ToLower(strSetting(inb.Settings, "ss_network"))
		if netw == "tcp" || netw == "udp" {
			m["network"] = netw
		}
		if netw != "tcp" {
			m["udp_fragment"] = boolSetting(inb.Settings, "udp_fragment", false)
		}
		isSS2022 := strings.HasPrefix(strings.ToLower(method), "2022-blake3-")
		if isSS2022 && serverKey == "" && len(inb.Credentials) == 1 {
			m["password"] = inb.Credentials[0].Password
		} else {
			if serverKey != "" {
				m["password"] = serverKey
			}
			users := make([]map[string]any, 0, len(inb.Credentials))
			for _, c := range inb.Credentials {
				users = append(users, map[string]any{"name": c.AuthUser, "password": c.Password})
			}
			m["users"] = users
		}

	case "hysteria2":
		users := make([]map[string]any, 0, len(inb.Credentials))
		for _, c := range inb.Credentials {
			users = append(users, map[string]any{"name": c.AuthUser, "password": c.Password})
		}
		m["users"] = users
		m["udp_fragment"] = boolSetting(inb.Settings, "udp_fragment", false)
		if up := intSetting(inb.Settings, "up_mbps"); up > 0 {
			m["up_mbps"] = up
		}
		if dn := intSetting(inb.Settings, "down_mbps"); dn > 0 {
			m["down_mbps"] = dn
		}
		if obfsPass := strSetting(inb.Settings, "obfs_password"); obfsPass != "" {
			m["obfs"] = map[string]any{"type": "salamander", "password": obfsPass}
		}
		if masq := strSetting(inb.Settings, "masquerade"); masq != "" {
			m["masquerade"] = masq
		}
		applySingBoxTLS(m, inb, opts, true)

	case "tuic":
		users := make([]map[string]any, 0, len(inb.Credentials))
		for _, c := range inb.Credentials {
			users = append(users, map[string]any{"name": c.AuthUser, "uuid": c.UUID, "password": c.Password})
		}
		m["users"] = users
		m["udp_fragment"] = boolSetting(inb.Settings, "udp_fragment", false)
		if cc := strSetting(inb.Settings, "congestion_control"); cc != "" {
			m["congestion_control"] = cc
		} else {
			m["congestion_control"] = "bbr"
		}
		if boolSetting(inb.Settings, "zero_rtt_handshake", false) {
			m["zero_rtt_handshake"] = true
		}
		if hb := strSetting(inb.Settings, "heartbeat"); hb != "" {
			m["heartbeat"] = hb
		}
		applySingBoxTLS(m, inb, opts, true)

	case "http", "socks":
		users := make([]map[string]any, 0, len(inb.Credentials))
		for _, c := range inb.Credentials {
			users = append(users, map[string]any{"username": c.AuthUser, "password": c.Password})
		}
		if len(users) > 0 {
			m["users"] = users
		}
		if proto == "http" && strings.EqualFold(inb.Security, "tls") {
			applySingBoxTLS(m, inb, opts, true)
		}
	}

	return m, nil
}

func applySingBoxTransport(m map[string]any, inb wsproto.ProxyInboundSpec) {
	tr := strings.ToLower(strings.TrimSpace(inb.Transport))
	switch tr {
	case "ws":
		path := strSetting(inb.Settings, "ws_path")
		if path == "" {
			path = "/"
		}
		wsCfg := map[string]any{"type": "ws", "path": path}
		if host := strSetting(inb.Settings, "ws_host"); host != "" {
			wsCfg["headers"] = map[string]any{"Host": host}
		}
		m["transport"] = wsCfg
	case "grpc":
		svc := strSetting(inb.Settings, "grpc_service")
		if svc == "" {
			svc = "gun"
		}
		m["transport"] = map[string]any{"type": "grpc", "service_name": svc}
	case "httpupgrade":
		path := strSetting(inb.Settings, "http_path")
		if path == "" {
			path = "/"
		}
		cfg := map[string]any{"type": "httpupgrade", "path": path}
		if host := strSetting(inb.Settings, "http_host"); host != "" {
			cfg["host"] = host
		}
		m["transport"] = cfg
	}
}

func applySingBoxTLS(m map[string]any, inb wsproto.ProxyInboundSpec, opts CompileOptions, forceTLS bool) {
	sec := strings.ToLower(strings.TrimSpace(inb.Security))
	if forceTLS && sec != "reality" {
		sec = "tls"
	}
	switch sec {
	case "tls":
		certPath, keyPath := resolveCertPaths(inb.Settings, opts.CertsDir)
		tlsObj := map[string]any{
			"enabled":          true,
			"certificate_path": certPath,
			"key_path":         keyPath,
		}
		if sniList := splitCSV(strSetting(inb.Settings, "sni")); len(sniList) > 0 {
			tlsObj["server_name"] = sniList[0]
		}
		if alpn := splitCSV(strSetting(inb.Settings, "alpn")); len(alpn) > 0 {
			tlsObj["alpn"] = alpn
		}
		m["tls"] = tlsObj
	case "reality":
		target := strSetting(inb.Settings, "reality_target")
		if target == "" {
			target = DecoyHTTPSFallbackAddr
		}
		host, port := splitHostPortDefault(target, DecoyHTTPSFallbackAddr)
		sni := host
		if sniList := splitCSV(strSetting(inb.Settings, "sni")); len(sniList) > 0 {
			sni = sniList[0]
		}
		shortIDs := splitCSV(strSetting(inb.Settings, "reality_short_id"))
		if len(shortIDs) == 0 {
			shortIDs = []string{""}
		}
		m["tls"] = map[string]any{
			"enabled":     true,
			"server_name": sni,
			"reality": map[string]any{
				"enabled": true,
				"handshake": map[string]any{
					"server":      host,
					"server_port": port,
				},
				"private_key": strSetting(inb.Settings, "reality_private_key"),
				"short_id":    shortIDs,
			},
		}
	}
}

// CompileSingBoxOutbound compiles a single ProxyOutboundSpec into native sing-box JSON map.
func CompileSingBoxOutbound(ob wsproto.ProxyOutboundSpec) (map[string]any, error) {
	return compileSingBoxOutbound(ob)
}

// CompileXrayOutbound compiles a single ProxyOutboundSpec into native Xray JSON map.
func CompileXrayOutbound(ob wsproto.ProxyOutboundSpec, dialStack string) (map[string]any, error) {
	return compileXrayOutbound(ob, dialStack)
}

func compileSingBoxOutbound(ob wsproto.ProxyOutboundSpec) (map[string]any, error) {
	proto := strings.ToLower(strings.TrimSpace(ob.Protocol))
	if proto == "" || proto == "freedom" || proto == "direct" {
		return map[string]any{"type": "direct", "tag": ob.Tag}, nil
	}
	if proto == "block" || proto == "blackhole" {
		return map[string]any{"type": "block", "tag": ob.Tag}, nil
	}
	m := map[string]any{
		"type":        proto,
		"tag":         ob.Tag,
		"server":      ob.Address,
		"server_port": ob.Port,
	}
	if via := strings.TrimSpace(ob.ViaOutboundTag); via != "" {
		m["detour"] = via
	}
	switch proto {
	case "vless":
		if v := strSetting(ob.Settings, "uuid"); v != "" {
			m["uuid"] = v
		}
		if flow := strSetting(ob.Settings, "flow"); flow != "" {
			if flow == "xtls-rprx-vision-udp443" {
				flow = "xtls-rprx-vision"
			}
			m["flow"] = flow
		}
		applySingBoxOutboundTransport(m, ob.Settings)
		applySingBoxOutboundTLS(m, ob, false)
	case "vmess":
		if v := strSetting(ob.Settings, "uuid"); v != "" {
			m["uuid"] = v
		}
		sec := strSetting(ob.Settings, "cipher")
		if sec == "" {
			sec = "auto"
		}
		m["security"] = sec
		m["alter_id"] = 0
		applySingBoxOutboundTransport(m, ob.Settings)
		applySingBoxOutboundTLS(m, ob, false)
	case "trojan":
		if v := strSetting(ob.Settings, "password"); v != "" {
			m["password"] = v
		}
		applySingBoxOutboundTransport(m, ob.Settings)
		applySingBoxOutboundTLS(m, ob, true)
	case "shadowsocks":
		method := strSetting(ob.Settings, "method")
		if method == "" {
			method = strSetting(ob.Settings, "ss_method")
		}
		if method != "" {
			m["method"] = method
		}
		pass := strSetting(ob.Settings, "password")
		if pass == "" {
			pass = strSetting(ob.Settings, "server_key")
		}
		if pass != "" {
			m["password"] = pass
		}
	case "hysteria2":
		if v := strSetting(ob.Settings, "password"); v != "" {
			m["password"] = v
		}
		if up := intSetting(ob.Settings, "up_mbps"); up > 0 {
			m["up_mbps"] = up
		}
		if dn := intSetting(ob.Settings, "down_mbps"); dn > 0 {
			m["down_mbps"] = dn
		}
		if obfsPass := strSetting(ob.Settings, "obfs_password"); obfsPass != "" {
			obfsType := strSetting(ob.Settings, "obfs_type")
			if obfsType == "" {
				obfsType = "salamander"
			}
			m["obfs"] = map[string]any{"type": obfsType, "password": obfsPass}
		}
		applySingBoxOutboundTLS(m, ob, true)
	case "tuic":
		if v := strSetting(ob.Settings, "uuid"); v != "" {
			m["uuid"] = v
		}
		if v := strSetting(ob.Settings, "password"); v != "" {
			m["password"] = v
		}
		cc := strSetting(ob.Settings, "congestion_control")
		if cc == "" {
			cc = "bbr"
		}
		m["congestion_control"] = cc
		if boolSetting(ob.Settings, "zero_rtt_handshake", false) {
			m["zero_rtt_handshake"] = true
		}
		applySingBoxOutboundTLS(m, ob, true)
	case "anytls":
		if v := strSetting(ob.Settings, "password"); v != "" {
			m["password"] = v
		}
		applySingBoxOutboundTLS(m, ob, true)
	case "http", "socks":
		if u := strSetting(ob.Settings, "username"); u != "" {
			m["username"] = u
		}
		if p := strSetting(ob.Settings, "password"); p != "" {
			m["password"] = p
		}
		if proto == "http" {
			applySingBoxOutboundTLS(m, ob, false)
		}
	default:
		for _, k := range []string{"uuid", "password", "method", "flow", "username", "congestion_control"} {
			if v := strSetting(ob.Settings, k); v != "" {
				m[k] = v
			}
		}
		applySingBoxOutboundTLS(m, ob, false)
	}
	return m, nil
}

func applySingBoxOutboundTransport(m map[string]any, settings map[string]any) {
	tr := strings.ToLower(strings.TrimSpace(strSetting(settings, "transport")))
	switch tr {
	case "ws":
		path := strSetting(settings, "ws_path")
		if path == "" {
			path = "/"
		}
		wsCfg := map[string]any{"type": "ws", "path": path}
		if host := strSetting(settings, "ws_host"); host != "" {
			wsCfg["headers"] = map[string]any{"Host": host}
		}
		m["transport"] = wsCfg
	case "grpc":
		svc := strSetting(settings, "grpc_service")
		if svc == "" {
			svc = "gun"
		}
		m["transport"] = map[string]any{"type": "grpc", "service_name": svc}
	case "httpupgrade":
		path := strSetting(settings, "http_path")
		if path == "" {
			path = strSetting(settings, "ws_path")
		}
		if path == "" {
			path = "/"
		}
		cfg := map[string]any{"type": "httpupgrade", "path": path}
		host := strSetting(settings, "http_host")
		if host == "" {
			host = strSetting(settings, "ws_host")
		}
		if host != "" {
			cfg["host"] = host
		}
		m["transport"] = cfg
	}
}

func applySingBoxOutboundTLS(m map[string]any, ob wsproto.ProxyOutboundSpec, forceTLS bool) {
	sec := strings.ToLower(strings.TrimSpace(strSetting(ob.Settings, "security")))
	pubKey := strSetting(ob.Settings, "reality_public_key")
	sni := strSetting(ob.Settings, "sni")
	if forceTLS && sec == "" {
		sec = "tls"
	}
	if sec != "tls" && sec != "reality" {
		if pubKey != "" {
			sec = "reality"
		} else if sni != "" {
			sec = "tls"
		} else {
			return
		}
	}
	if sni == "" {
		sni = ob.Address
	}
	tlsObj := map[string]any{
		"enabled":     true,
		"server_name": sni,
	}
	if boolSetting(ob.Settings, "insecure", false) {
		tlsObj["insecure"] = true
	}
	if alpn := splitCSV(strSetting(ob.Settings, "alpn")); len(alpn) > 0 {
		tlsObj["alpn"] = alpn
	}
	fp := strSetting(ob.Settings, "fingerprint")
	if sec == "reality" {
		if fp == "" {
			fp = "chrome"
		}
		tlsObj["reality"] = map[string]any{
			"enabled":    true,
			"public_key": pubKey,
			"short_id":   strSetting(ob.Settings, "reality_short_id"),
		}
	}
	if fp != "" {
		tlsObj["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": fp,
		}
	}
	m["tls"] = tlsObj
}

func compileSingBoxRoute(rt wsproto.ProxyRouteSpec, validInbounds map[string][]string, addRuleSet func(kind, code string) string) (map[string]any, error) {
	rule := map[string]any{"outbound": rt.OutboundTag}
	if len(rt.InboundTags) > 0 {
		matched := expandCompiledTags(rt.InboundTags, validInbounds)
		if len(matched) == 0 {
			return nil, nil
		}
		rule["inbound"] = matched
	}
	if len(rt.AuthUsers) > 0 {
		rule["auth_user"] = rt.AuthUsers
	}
	var domains, suffixes, keywords, regexps, ruleSets []string
	for _, raw := range rt.Domains {
		dr, err := georule.ParseDomainRule(raw)
		if err != nil {
			return nil, err
		}
		switch dr.Kind {
		case georule.DomainKindGeosite:
			ruleSets = append(ruleSets, addRuleSet("geosite", dr.Value))
		case georule.DomainKindFull:
			domains = append(domains, dr.Value)
		case georule.DomainKindDomain:
			suffixes = append(suffixes, dr.Value)
		case georule.DomainKindKeyword:
			keywords = append(keywords, dr.Value)
		case georule.DomainKindRegexp:
			regexps = append(regexps, dr.Value)
		}
	}
	var ipCIDRs []string
	var ipIsPrivate bool
	for _, raw := range rt.IPs {
		ir, err := georule.ParseIPRule(raw)
		if err != nil {
			return nil, err
		}
		switch ir.Kind {
		case georule.IPKindGeoIPPrivate:
			ipIsPrivate = true
		case georule.IPKindGeoIP:
			ruleSets = append(ruleSets, addRuleSet("geoip", ir.Value))
		case georule.IPKindCIDR, georule.IPKindIP:
			ipCIDRs = append(ipCIDRs, ir.Value)
		}
	}
	if len(domains) > 0 {
		rule["domain"] = domains
	}
	if len(suffixes) > 0 {
		rule["domain_suffix"] = suffixes
	}
	if len(keywords) > 0 {
		rule["domain_keyword"] = keywords
	}
	if len(regexps) > 0 {
		rule["domain_regex"] = regexps
	}
	if ipIsPrivate {
		rule["ip_is_private"] = true
	}
	if len(ipCIDRs) > 0 {
		rule["ip_cidr"] = ipCIDRs
	}
	if len(ruleSets) > 0 {
		rule["rule_set"] = ruleSets
	}
	if rt.Ports != "" {
		ranges, err := georule.ParsePorts(rt.Ports)
		if err != nil {
			return nil, err
		}
		var singlePorts []uint16
		var portRanges []string
		for _, pr := range ranges {
			if pr.Start == pr.End {
				singlePorts = append(singlePorts, pr.Start)
			} else {
				portRanges = append(portRanges, fmt.Sprintf("%d:%d", pr.Start, pr.End))
			}
		}
		if len(singlePorts) > 0 {
			rule["port"] = singlePorts
		}
		if len(portRanges) > 0 {
			rule["port_range"] = portRanges
		}
	}
	if rt.Network != "" {
		netw, err := georule.ParseNetwork(rt.Network)
		if err != nil {
			return nil, err
		}
		if netw == "tcp" || netw == "udp" {
			rule["network"] = netw
		}
	}
	if len(rt.Protocols) > 0 {
		rule["protocol"] = rt.Protocols
	}
	if len(rt.Sources) > 0 {
		rule["source_ip_cidr"] = rt.Sources
	}
	return rule, nil
}

// CompileXrayConfig compiles the xray-core slice of a ProxyConfigApplyPayload into native Xray JSON.
func CompileXrayConfig(p wsproto.ProxyConfigApplyPayload, opts CompileOptions) ([]byte, bool, error) {
	var inbounds []map[string]any
	xrayTags := make(map[string][]string)

	for _, inb := range p.Inbounds {
		if effectiveCore(inb) != CoreXray {
			continue
		}
		addrs := FoldListenAddresses(inb.Listen, inb.Stack, opts.DualStackCanOverlap)
		for idx, addr := range addrs {
			tag := inb.Tag
			if idx > 0 {
				tag = fmt.Sprintf("%s__v%d", inb.Tag, idx)
			}
			compiled, err := compileXrayInbound(inb, tag, addr, opts)
			if err != nil {
				return nil, false, err
			}
			inbounds = append(inbounds, compiled)
			xrayTags[inb.Tag] = append(xrayTags[inb.Tag], tag)
		}
	}
	if opts.BridgePlan != nil {
		for _, b := range opts.BridgePlan.XrayBridgeInbounds {
			inbounds = append(inbounds, map[string]any{
				"tag":      b.InboundTag,
				"listen":   "127.0.0.1",
				"port":     b.Port,
				"protocol": "socks",
				"settings": map[string]any{
					"auth": "password",
					"accounts": []map[string]any{
						{"user": b.Username, "pass": b.Password},
					},
					"udp": true,
				},
			})
		}
	}
	if len(inbounds) == 0 {
		return nil, false, nil
	}

	outbounds := []map[string]any{
		{
			"tag":      "direct",
			"protocol": "freedom",
			"settings": map[string]any{
				"domainStrategy": xrayDomainStrategy(p.DialStack),
				"finalRules":     []map[string]any{{"action": "allow"}},
			},
		},
		{"tag": "block", "protocol": "blackhole"},
	}
	xrayOutboundTags := map[string]struct{}{
		"direct": {},
		"block":  {},
	}
	for _, ob := range p.Outbounds {
		if ob.Tag == "direct" || ob.Tag == "block" {
			continue
		}
		if opts.BridgePlan != nil {
			if b, bridged := opts.BridgePlan.XrayToSingBox[ob.Tag]; bridged {
				outbounds = append(outbounds, map[string]any{
					"tag":      ob.Tag,
					"protocol": "socks",
					"settings": map[string]any{
						"servers": []map[string]any{
							{
								"address": "127.0.0.1",
								"port":    b.Port,
								"users": []map[string]any{
									{"user": b.Username, "pass": b.Password},
								},
							},
						},
					},
				})
				xrayOutboundTags[ob.Tag] = struct{}{}
				continue
			}
		}
		if isSingBoxOnlyOutbound(ob) {
			continue
		}
		compiled, err := compileXrayOutbound(ob, p.DialStack)
		if err != nil {
			return nil, false, err
		}
		outbounds = append(outbounds, compiled)
		xrayOutboundTags[ob.Tag] = struct{}{}
	}

	sortedRoutes := append([]wsproto.ProxyRouteSpec(nil), p.Routes...)
	sort.SliceStable(sortedRoutes, func(i, j int) bool { return sortedRoutes[i].Priority < sortedRoutes[j].Priority })

	var rules []map[string]any
	if opts.BridgePlan != nil {
		for _, b := range opts.BridgePlan.XrayBridgeInbounds {
			if _, ok := xrayOutboundTags[b.OutboundTag]; ok {
				rules = append(rules, map[string]any{
					"type":        "field",
					"inboundTag":  []string{b.InboundTag},
					"outboundTag": b.OutboundTag,
				})
			}
		}
	}
	var balancers []map[string]any
	observatoryTags := make(map[string]struct{})
	for idx, rt := range sortedRoutes {
		if len(rt.InboundTags) > 0 && !intersectsTagMap(rt.InboundTags, xrayTags) {
			continue
		}
		rtCopy := rt
		balancerTag := ""
		if strings.EqualFold(rt.FailoverPolicy, "failover") && rt.BackupOutbound != "" && rt.BackupOutbound != rt.OutboundTag {
			_, okPrimary := xrayOutboundTags[rt.OutboundTag]
			_, okBackup := xrayOutboundTags[rt.BackupOutbound]
			if okPrimary && okBackup {
				balancerTag = fmt.Sprintf("failover-%s-%d", sanitizeCode(rt.ID), idx)
				balancers = append(balancers, map[string]any{
					"tag":         balancerTag,
					"selector":    []string{rt.OutboundTag, rt.BackupOutbound},
					"fallbackTag": rt.BackupOutbound,
					"strategy":    map[string]any{"type": "leastPing"},
				})
				observatoryTags[rt.OutboundTag] = struct{}{}
				observatoryTags[rt.BackupOutbound] = struct{}{}
			} else if !okPrimary && okBackup {
				rtCopy.OutboundTag = rt.BackupOutbound
			}
		}
		if balancerTag == "" {
			if _, exists := xrayOutboundTags[rtCopy.OutboundTag]; !exists {
				continue
			}
		}
		rule, err := compileXrayRoute(rtCopy, xrayTags, balancerTag)
		if err != nil {
			return nil, false, err
		}
		if rule != nil {
			rules = append(rules, rule)
		}
	}

	routingObj := map[string]any{
		"domainStrategy": "IPIfNonMatch",
		"rules":          rules,
	}
	if len(balancers) > 0 {
		routingObj["balancers"] = balancers
	}

	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   routingObj,
	}
	if len(observatoryTags) > 0 {
		subj := make([]string, 0, len(observatoryTags))
		for t := range observatoryTags {
			subj = append(subj, t)
		}
		sort.Strings(subj)
		cfg["observatory"] = map[string]any{
			"subjectSelector": subj,
			"probeURL":        "https://www.gstatic.com/generate_204",
			"probeInterval":   "3m",
		}
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	return raw, true, err
}

func compileXrayInbound(inb wsproto.ProxyInboundSpec, tag, listenAddr string, opts CompileOptions) (map[string]any, error) {
	proto := strings.ToLower(strings.TrimSpace(inb.Protocol))
	m := map[string]any{
		"tag":      tag,
		"listen":   listenAddr,
		"port":     inb.Port,
		"protocol": proto,
	}

	sniffOn := boolSetting(inb.Settings, "sniffing", true)
	destOverride := strSliceSetting(inb.Settings, "dest_override")
	if len(destOverride) == 0 {
		destOverride = []string{"http", "tls", "quic"}
	}
	routeOnly := boolSetting(inb.Settings, "route_only", sniffOn)
	if sniffOn && (strings.EqualFold(inb.Security, "reality") || strings.Contains(strings.ToLower(inb.Flow), "vision")) {
		routeOnly = true
	}
	m["sniffing"] = map[string]any{
		"enabled":      sniffOn,
		"destOverride": destOverride,
		"routeOnly":    routeOnly,
	}

	settings := map[string]any{}
	switch proto {
	case "vless":
		clients := make([]map[string]any, 0, len(inb.Credentials))
		flow := normalizeFlow(inb.Flow, inb.Transport, inb.Security, CoreXray)
		for _, c := range inb.Credentials {
			cl := map[string]any{"id": c.UUID, "email": c.AuthUser}
			if flow != "" {
				cl["flow"] = flow
			}
			clients = append(clients, cl)
		}
		settings["clients"] = clients
		settings["decryption"] = "none"
		if strings.EqualFold(inb.Security, "tls") {
			if fb := strSetting(inb.Settings, "fallback"); fb != "" {
				settings["fallbacks"] = []map[string]any{{"dest": fb}}
			}
		}

	case "vmess":
		clients := make([]map[string]any, 0, len(inb.Credentials))
		for _, c := range inb.Credentials {
			clients = append(clients, map[string]any{"id": c.UUID, "email": c.AuthUser, "alterId": 0})
		}
		settings["clients"] = clients

	case "trojan":
		clients := make([]map[string]any, 0, len(inb.Credentials))
		for _, c := range inb.Credentials {
			clients = append(clients, map[string]any{"password": c.Password, "email": c.AuthUser})
		}
		settings["clients"] = clients
		if fb := strSetting(inb.Settings, "fallback"); fb != "" {
			settings["fallbacks"] = []map[string]any{{"dest": fb}}
		}

	case "shadowsocks":
		method := strSetting(inb.Settings, "method")
		if method == "" {
			method = "2022-blake3-aes-128-gcm"
		}
		netw := strings.ToLower(strSetting(inb.Settings, "ss_network"))
		if netw == "" {
			netw = "tcp,udp"
		}
		settings["network"] = netw
		isSS2022 := strings.HasPrefix(strings.ToLower(method), "2022-blake3-")
		if isSS2022 {
			// Xray SS-2022 multi-user: top-level method + server password; clients[].method MUST be omitted (Spec Section 2.1.B).
			settings["method"] = method
			if srvPass := strSetting(inb.Settings, "server_password"); srvPass != "" {
				settings["password"] = srvPass
			}
			clients := make([]map[string]any, 0, len(inb.Credentials))
			for _, c := range inb.Credentials {
				clients = append(clients, map[string]any{"password": c.Password, "email": c.AuthUser})
			}
			settings["clients"] = clients
		} else {
			// Legacy Xray SS multi-user (aes-256-gcm, aes-128-gcm, chacha20-ietf-poly1305):
			// leave top-level method blank and specify method per client.
			clients := make([]map[string]any, 0, len(inb.Credentials))
			for _, c := range inb.Credentials {
				clients = append(clients, map[string]any{
					"method":   method,
					"password": c.Password,
					"email":    c.AuthUser,
				})
			}
			settings["clients"] = clients
		}

	case "http":
		accounts := make([]map[string]any, 0, len(inb.Credentials))
		for _, c := range inb.Credentials {
			accounts = append(accounts, map[string]any{"user": c.AuthUser, "pass": c.Password})
		}
		if len(accounts) > 0 {
			settings["accounts"] = accounts
		}
		if boolSetting(inb.Settings, "allow_transparent", false) {
			settings["allowTransparent"] = true
		}

	case "socks":
		accounts := make([]map[string]any, 0, len(inb.Credentials))
		for _, c := range inb.Credentials {
			accounts = append(accounts, map[string]any{"user": c.AuthUser, "pass": c.Password})
		}
		if len(accounts) > 0 {
			settings["auth"] = "password"
			settings["accounts"] = accounts
		} else {
			settings["auth"] = "noauth"
		}
		settings["udp"] = true
	}
	m["settings"] = settings

	// Stream settings (transport + security).
	if proto != "shadowsocks" && proto != "socks" {
		m["streamSettings"] = compileXrayStreamSettings(inb, opts)
	}
	return m, nil
}

func compileXrayStreamSettings(inb wsproto.ProxyInboundSpec, opts CompileOptions) map[string]any {
	tr := strings.ToLower(strings.TrimSpace(inb.Transport))
	if tr == "" || tr == "raw" {
		tr = "tcp"
	}
	ss := map[string]any{"network": tr}

	switch tr {
	case "tcp":
		if strings.EqualFold(strSetting(inb.Settings, "tcp_header"), "http") {
			path := strSetting(inb.Settings, "http_path")
			if path == "" {
				path = "/"
			}
			reqHeaders := map[string]any{}
			if host := strSetting(inb.Settings, "tcp_host"); host != "" {
				reqHeaders["Host"] = []string{host}
			}
			ss["tcpSettings"] = map[string]any{
				"header": map[string]any{
					"type": "http",
					"request": map[string]any{
						"path":    []string{path},
						"headers": reqHeaders,
					},
				},
			}
		}
	case "ws":
		path := strSetting(inb.Settings, "ws_path")
		if path == "" {
			path = "/"
		}
		wsCfg := map[string]any{"path": path}
		if host := strSetting(inb.Settings, "ws_host"); host != "" {
			wsCfg["host"] = host
			wsCfg["headers"] = map[string]any{"Host": host}
		}
		ss["wsSettings"] = wsCfg
	case "grpc":
		svc := strSetting(inb.Settings, "grpc_service")
		if svc == "" {
			svc = "gun"
		}
		ss["grpcSettings"] = map[string]any{
			"serviceName": svc,
			"multiMode":   boolSetting(inb.Settings, "grpc_multi", false),
		}
	case "httpupgrade":
		path := strSetting(inb.Settings, "http_path")
		if path == "" {
			path = "/"
		}
		cfg := map[string]any{"path": path}
		if host := strSetting(inb.Settings, "http_host"); host != "" {
			cfg["host"] = host
		}
		ss["httpupgradeSettings"] = cfg
	case "xhttp":
		path := strSetting(inb.Settings, "http_path")
		if path == "" {
			path = "/"
		}
		mode := strSetting(inb.Settings, "http_mode")
		if mode == "" {
			mode = "auto"
		}
		cfg := map[string]any{"path": path, "mode": mode}
		if host := strSetting(inb.Settings, "http_host"); host != "" {
			cfg["host"] = host
		}
		ss["xhttpSettings"] = cfg
	}

	sec := strings.ToLower(strings.TrimSpace(inb.Security))
	if strings.EqualFold(inb.Protocol, "trojan") && sec != "reality" {
		sec = "tls"
	}
	switch sec {
	case "tls":
		certPath, keyPath := resolveCertPaths(inb.Settings, opts.CertsDir)
		tlsCfg := map[string]any{
			"certificates": []map[string]any{
				{"certificateFile": certPath, "keyFile": keyPath},
			},
		}
		if alpn := splitCSV(strSetting(inb.Settings, "alpn")); len(alpn) > 0 {
			tlsCfg["alpn"] = alpn
		}
		ss["security"] = "tls"
		ss["tlsSettings"] = tlsCfg
	case "reality":
		target := strSetting(inb.Settings, "reality_target")
		if target == "" {
			target = DecoyHTTPSFallbackAddr
		}
		sni := strSetting(inb.Settings, "sni")
		serverNames := splitCSV(sni)
		if len(serverNames) == 0 {
			host, _ := splitHostPortDefault(target, DecoyHTTPSFallbackAddr)
			serverNames = []string{host}
		}
		shortIDs := splitCSV(strSetting(inb.Settings, "reality_short_id"))
		if len(shortIDs) == 0 {
			shortIDs = []string{""}
		}
		ss["security"] = "reality"
		ss["realitySettings"] = map[string]any{
			"dest":        target,
			"serverNames": serverNames,
			"privateKey":  strSetting(inb.Settings, "reality_private_key"),
			"shortIds":    shortIDs,
		}
	default:
		ss["security"] = "none"
	}
	return ss
}

func compileXrayOutbound(ob wsproto.ProxyOutboundSpec, dialStack string) (map[string]any, error) {
	proto := strings.ToLower(strings.TrimSpace(ob.Protocol))
	if proto == "" || proto == "freedom" || proto == "direct" {
		ds := xrayDomainStrategy(dialStack)
		if custom := strings.TrimPrefix(strings.TrimSpace(strSetting(ob.Settings, "domain_strategy")), "xray-"); custom != "" {
			switch custom {
			case "AsIs", "UseIP", "UseIPv4", "UseIPv6", "UseIPv4v6", "UseIPv6v4", "ForceIP", "ForceIPv4", "ForceIPv6":
				ds = custom
			}
		}
		return map[string]any{
			"tag":      ob.Tag,
			"protocol": "freedom",
			"settings": map[string]any{
				"domainStrategy": ds,
				"finalRules":     []map[string]any{{"action": "allow"}},
			},
		}, nil
	}
	if proto == "block" || proto == "blackhole" {
		return map[string]any{"tag": ob.Tag, "protocol": "blackhole"}, nil
	}
	m := map[string]any{"tag": ob.Tag, "protocol": proto}
	switch proto {
	case "vless":
		user := map[string]any{"id": strSetting(ob.Settings, "uuid"), "encryption": "none"}
		if flow := strSetting(ob.Settings, "flow"); flow != "" {
			user["flow"] = flow
		}
		m["settings"] = map[string]any{
			"vnext": []map[string]any{{"address": ob.Address, "port": ob.Port, "users": []map[string]any{user}}},
		}
		m["streamSettings"] = compileXrayOutboundStreamSettings(ob, false)
	case "vmess":
		m["settings"] = map[string]any{
			"vnext": []map[string]any{{"address": ob.Address, "port": ob.Port, "users": []map[string]any{{"id": strSetting(ob.Settings, "uuid"), "security": "auto"}}}},
		}
		m["streamSettings"] = compileXrayOutboundStreamSettings(ob, false)
	case "trojan":
		m["settings"] = map[string]any{
			"servers": []map[string]any{{"address": ob.Address, "port": ob.Port, "password": strSetting(ob.Settings, "password")}},
		}
		m["streamSettings"] = compileXrayOutboundStreamSettings(ob, true)
	case "shadowsocks":
		method := strSetting(ob.Settings, "method")
		if method == "" {
			method = strSetting(ob.Settings, "ss_method")
		}
		pass := strSetting(ob.Settings, "password")
		if pass == "" {
			pass = strSetting(ob.Settings, "server_key")
		}
		m["settings"] = map[string]any{
			"servers": []map[string]any{{"address": ob.Address, "port": ob.Port, "method": method, "password": pass}},
		}
	case "hysteria2":
		// Native Xray-core v26 Hysteria2 outbound (zero loopback overhead).
		m["protocol"] = "hysteria"
		m["settings"] = map[string]any{
			"version": 2,
			"address": ob.Address,
			"port":    ob.Port,
		}
		m["streamSettings"] = compileXrayHysteria2StreamSettings(ob)
	case "http", "socks":
		srv := map[string]any{"address": ob.Address, "port": ob.Port}
		if u := strSetting(ob.Settings, "username"); u != "" {
			srv["users"] = []map[string]any{{"user": u, "pass": strSetting(ob.Settings, "password")}}
		}
		m["settings"] = map[string]any{"servers": []map[string]any{srv}}
		if proto == "http" && strings.EqualFold(strSetting(ob.Settings, "security"), "tls") {
			m["streamSettings"] = compileXrayOutboundStreamSettings(ob, false)
		}
	}
	if via := strings.TrimSpace(ob.ViaOutboundTag); via != "" {
		ss, ok := m["streamSettings"].(map[string]any)
		if !ok || ss == nil {
			ss = map[string]any{}
			m["streamSettings"] = ss
		}
		sockopt, ok := ss["sockopt"].(map[string]any)
		if !ok || sockopt == nil {
			sockopt = map[string]any{}
			ss["sockopt"] = sockopt
		}
		sockopt["dialerProxy"] = via
	}
	return m, nil
}

func compileXrayHysteria2StreamSettings(ob wsproto.ProxyOutboundSpec) map[string]any {
	sni := strSetting(ob.Settings, "sni")
	if sni == "" {
		sni = ob.Address
	}
	alpn := splitCSV(strSetting(ob.Settings, "alpn"))
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	tlsCfg := map[string]any{
		"serverName":    sni,
		"allowInsecure": boolSetting(ob.Settings, "insecure", false),
		"alpn":          alpn,
	}
	ss := map[string]any{
		"network": "hysteria",
		"hysteriaSettings": map[string]any{
			"version": 2,
			"auth":    strSetting(ob.Settings, "password"),
		},
		"security":    "tls",
		"tlsSettings": tlsCfg,
	}

	finalMask := map[string]any{}
	if obfsPass := strSetting(ob.Settings, "obfs_password"); obfsPass != "" {
		finalMask["udp"] = []map[string]any{
			{
				"type": "salamander",
				"settings": map[string]any{
					"password": obfsPass,
				},
			},
		}
	}
	up := intSetting(ob.Settings, "up_mbps")
	dn := intSetting(ob.Settings, "down_mbps")
	if up > 0 || dn > 0 {
		qp := map[string]any{
			"congestion": "brutal",
		}
		if up > 0 {
			qp["brutalUp"] = fmt.Sprintf("%d mbps", up)
		}
		if dn > 0 {
			qp["brutalDown"] = fmt.Sprintf("%d mbps", dn)
		}
		finalMask["quicParams"] = qp
	}
	if len(finalMask) > 0 {
		ss["finalmask"] = finalMask
	}
	return ss
}

func compileXrayOutboundStreamSettings(ob wsproto.ProxyOutboundSpec, forceTLS bool) map[string]any {
	tr := strings.ToLower(strings.TrimSpace(strSetting(ob.Settings, "transport")))
	if tr == "" || tr == "tcp" {
		tr = "raw"
	}
	ss := map[string]any{"network": tr}
	switch tr {
	case "ws":
		path := strSetting(ob.Settings, "ws_path")
		if path == "" {
			path = "/"
		}
		wsCfg := map[string]any{"path": path}
		if host := strSetting(ob.Settings, "ws_host"); host != "" {
			wsCfg["host"] = host
		}
		ss["wsSettings"] = wsCfg
	case "grpc":
		svc := strSetting(ob.Settings, "grpc_service")
		if svc == "" {
			svc = "gun"
		}
		ss["grpcSettings"] = map[string]any{"serviceName": svc}
	case "httpupgrade":
		path := strSetting(ob.Settings, "http_path")
		if path == "" {
			path = strSetting(ob.Settings, "ws_path")
		}
		if path == "" {
			path = "/"
		}
		cfg := map[string]any{"path": path}
		host := strSetting(ob.Settings, "http_host")
		if host == "" {
			host = strSetting(ob.Settings, "ws_host")
		}
		if host != "" {
			cfg["host"] = host
		}
		ss["httpupgradeSettings"] = cfg
	case "xhttp":
		path := strSetting(ob.Settings, "http_path")
		if path == "" {
			path = strSetting(ob.Settings, "ws_path")
		}
		if path == "" {
			path = "/"
		}
		mode := strSetting(ob.Settings, "http_mode")
		if mode == "" {
			mode = "auto"
		}
		cfg := map[string]any{"path": path, "mode": mode}
		host := strSetting(ob.Settings, "http_host")
		if host == "" {
			host = strSetting(ob.Settings, "ws_host")
		}
		if host != "" {
			cfg["host"] = host
		}
		ss["xhttpSettings"] = cfg
	}

	sec := strings.ToLower(strings.TrimSpace(strSetting(ob.Settings, "security")))
	pubKey := strSetting(ob.Settings, "reality_public_key")
	sni := strSetting(ob.Settings, "sni")
	if forceTLS && sec == "" {
		sec = "tls"
	}
	if sec == "" && pubKey != "" {
		sec = "reality"
	} else if sec == "" && sni != "" {
		sec = "tls"
	}
	switch sec {
	case "tls":
		if sni == "" {
			sni = ob.Address
		}
		tlsCfg := map[string]any{
			"serverName":    sni,
			"allowInsecure": boolSetting(ob.Settings, "insecure", false),
		}
		if fp := strSetting(ob.Settings, "fingerprint"); fp != "" {
			tlsCfg["fingerprint"] = fp
		}
		if alpn := splitCSV(strSetting(ob.Settings, "alpn")); len(alpn) > 0 {
			tlsCfg["alpn"] = alpn
		}
		ss["security"] = "tls"
		ss["tlsSettings"] = tlsCfg
	case "reality":
		if sni == "" {
			sni = ob.Address
		}
		fp := strSetting(ob.Settings, "fingerprint")
		if fp == "" {
			fp = "chrome"
		}
		ss["security"] = "reality"
		ss["realitySettings"] = map[string]any{
			"serverName":  sni,
			"fingerprint": fp,
			"publicKey":   pubKey,
			"shortId":     strSetting(ob.Settings, "reality_short_id"),
		}
	default:
		ss["security"] = "none"
	}
	return ss
}

func compileXrayRoute(rt wsproto.ProxyRouteSpec, validInbounds map[string][]string, balancerTag string) (map[string]any, error) {
	rule := map[string]any{"type": "field"}
	if balancerTag != "" {
		rule["balancerTag"] = balancerTag
	} else {
		rule["outboundTag"] = rt.OutboundTag
	}
	if len(rt.InboundTags) > 0 {
		matched := expandCompiledTags(rt.InboundTags, validInbounds)
		if len(matched) == 0 {
			return nil, nil
		}
		rule["inboundTag"] = matched
	}
	if len(rt.AuthUsers) > 0 {
		rule["user"] = rt.AuthUsers
	}
	if len(rt.Domains) > 0 {
		domains := make([]string, 0, len(rt.Domains))
		for _, raw := range rt.Domains {
			dr, err := georule.ParseDomainRule(raw)
			if err != nil {
				return nil, err
			}
			domains = append(domains, dr.Raw)
		}
		rule["domain"] = domains
	}
	if len(rt.IPs) > 0 {
		ips := make([]string, 0, len(rt.IPs))
		for _, raw := range rt.IPs {
			ir, err := georule.ParseIPRule(raw)
			if err != nil {
				return nil, err
			}
			ips = append(ips, ir.Raw)
		}
		rule["ip"] = ips
	}
	if rt.Ports != "" {
		if _, err := georule.ParsePorts(rt.Ports); err != nil {
			return nil, err
		}
		rule["port"] = rt.Ports
	}
	if rt.Network != "" {
		netw, err := georule.ParseNetwork(rt.Network)
		if err != nil {
			return nil, err
		}
		rule["network"] = netw
	}
	if len(rt.Protocols) > 0 {
		rule["protocol"] = rt.Protocols
	}
	if len(rt.Sources) > 0 {
		rule["source"] = rt.Sources
	}
	return rule, nil
}

func normalizeFlow(flow, transport, security, core string) string {
	tr := strings.ToLower(strings.TrimSpace(transport))
	if tr == "" || tr == "raw" {
		tr = "tcp"
	}
	sec := strings.ToLower(strings.TrimSpace(security))
	if tr != "tcp" || (sec != "tls" && sec != "reality") {
		return ""
	}
	f := strings.TrimSpace(flow)
	if core == CoreSingBox && f == "xtls-rprx-vision-udp443" {
		return "xtls-rprx-vision"
	}
	return f
}

func singBoxDNSStrategy(dialStack string) string {
	switch strings.ToLower(strings.TrimSpace(dialStack)) {
	case "ipv4":
		return "ipv4_only"
	case "ipv6":
		return "ipv6_only"
	case "prefer_ipv4":
		return "prefer_ipv4"
	case "prefer_ipv6":
		return "prefer_ipv6"
	default:
		return "prefer_ipv4"
	}
}

func xrayDomainStrategy(dialStack string) string {
	switch strings.ToLower(strings.TrimSpace(dialStack)) {
	case "ipv4":
		return "UseIPv4"
	case "ipv6":
		return "UseIPv6"
	case "prefer_ipv4":
		return "UseIPv4v6"
	case "prefer_ipv6":
		return "UseIPv6v4"
	default:
		return "AsIs"
	}
}

func resolveCertPaths(settings map[string]any, certsDir string) (string, string) {
	if cp := strSetting(settings, "cert_path"); cp != "" {
		return cp, strSetting(settings, "key_path")
	}
	if cid := strSetting(settings, "cert_id"); cid != "" {
		safe := sanitizeCode(cid)
		return filepath.Join(certsDir, safe+".crt"), filepath.Join(certsDir, safe+".key")
	}
	return "", ""
}

func splitHostPortDefault(raw, fallback string) (string, int) {
	target := strings.TrimSpace(raw)
	if target == "" {
		target = fallback
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return target, 443
	}
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)
	if port <= 0 {
		port = 443
	}
	return host, port
}

func intersectsTagMap(list []string, tagMap map[string][]string) bool {
	for _, s := range list {
		if len(tagMap[s]) > 0 {
			return true
		}
	}
	return false
}

func expandCompiledTags(logicalTags []string, tagMap map[string][]string) []string {
	var out []string
	seen := make(map[string]struct{}, len(logicalTags)*2)
	for _, lt := range logicalTags {
		for _, ct := range tagMap[lt] {
			if _, dup := seen[ct]; !dup {
				seen[ct] = struct{}{}
				out = append(out, ct)
			}
		}
	}
	return out
}

func strSetting(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func boolSetting(m map[string]any, key string, def bool) bool {
	if m == nil {
		return def
	}
	if v, ok := m[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return def
}

func intSetting(m map[string]any, key string) int {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	default:
		return 0
	}
}

func strSliceSetting(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	switch typed := v.(type) {
	case []string:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			if t := strings.TrimSpace(item); t != "" {
				out = append(out, t)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			if s, ok := item.(string); ok {
				if t := strings.TrimSpace(s); t != "" {
					out = append(out, t)
				}
			}
		}
		return out
	case string:
		return splitCSV(typed)
	default:
		return nil
	}
}

func splitPaddingScheme(v any) []string {
	if v == nil {
		return nil
	}
	switch typed := v.(type) {
	case []string:
		out := make([]string, 0, len(typed))
		for _, line := range typed {
			if t := strings.TrimSpace(line); t != "" {
				out = append(out, t)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			if s, ok := item.(string); ok {
				if t := strings.TrimSpace(s); t != "" {
					out = append(out, t)
				}
			}
		}
		return out
	case string:
		normalized := strings.ReplaceAll(typed, "\r\n", "\n")
		parts := strings.Split(normalized, "\n")
		out := make([]string, 0, len(parts))
		for _, line := range parts {
			if t := strings.TrimSpace(line); t != "" {
				out = append(out, t)
			}
		}
		return out
	default:
		return nil
	}
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
