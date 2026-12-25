package diag

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	box "github.com/sagernet/sing-box"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	xnet "github.com/xtls/xray-core/common/net"
	xraycore "github.com/xtls/xray-core/core"
	confserial "github.com/xtls/xray-core/infra/conf/serial"

	"github.com/lite-plus/lite-plus-next/agent/internal/proxy"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	DefaultOutboundProbeURL     = "https://www.gstatic.com/generate_204"
	DefaultOutboundProbeTimeout = 8 * time.Second
	defaultEgressIPProbeURL     = "https://api.ipify.org"
)

var (
	errProxyAuthFailed  = errors.New("proxy authentication failed")
	errTLSHandshakeFail = errors.New("tls handshake failed")
	errHTTPProbeTimeout = errors.New("http probe timed out")
	errUnsupportedProto = errors.New("unsupported outbound protocol")
)

var supportedOutboundProtocols = map[string]struct{}{
	"freedom": {}, "direct": {}, "http": {}, "socks": {},
	"vless": {}, "vmess": {}, "trojan": {}, "shadowsocks": {},
	"hysteria2": {}, "tuic": {}, "anytls": {},
}

// RunOutboundProbe implements proxy.outbound.probe (Spec Section 7.2):
// Measures pure TCP RTT (for TCP protocols) AND performs a real end-to-end HTTP 204
// probe through an in-memory sing-box / xray-core outbound tunnel, returning egress_ip
// when available and one of the 8 standardized error_category values on failure.
func RunOutboundProbe(ctx context.Context, req wsproto.ProxyOutboundProbeRequest) wsproto.ProxyOutboundProbeResponse {
	proto := strings.ToLower(strings.TrimSpace(req.Outbound.Protocol))
	if proto == "" {
		proto = "freedom"
	}
	if _, ok := supportedOutboundProtocols[proto]; !ok {
		return wsproto.ProxyOutboundProbeResponse{
			OK:            false,
			ErrorCategory: wsproto.ProbeErrUnsupportedProtocol,
			ErrorDetail:   fmt.Sprintf("unsupported outbound protocol %q", proto),
		}
	}

	testURL := strings.TrimSpace(req.TestURL)
	if testURL == "" {
		testURL = DefaultOutboundProbeURL
	}
	timeout := time.Duration(req.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = DefaultOutboundProbeTimeout
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var tcpRTT *float64
	if proto != "freedom" && proto != "direct" {
		if req.Outbound.Address == "" || req.Outbound.Port <= 0 || req.Outbound.Port > 65535 {
			return wsproto.ProxyOutboundProbeResponse{
				OK:            false,
				ErrorCategory: wsproto.ProbeErrDNSFailed,
				ErrorDetail:   "invalid outbound address or port",
			}
		}
		// Measure pure TCP RTT for single-hop TCP-based protocols.
		// Skip for UDP-only QUIC protocols (hysteria2/tuic) and multi-hop chained outbounds
		// (where the landing server may only accept connections from the upstream hop).
		if len(req.Chain) == 0 && proto != "hysteria2" && proto != "tuic" {
			addr := net.JoinHostPort(req.Outbound.Address, fmt.Sprintf("%d", req.Outbound.Port))
			d := net.Dialer{Timeout: timeout}
			t0 := time.Now()
			c, err := d.DialContext(probeCtx, "tcp", addr)
			if err != nil {
				cat := ClassifyProbeError(err, true)
				return wsproto.ProxyOutboundProbeResponse{
					OK:            false,
					ErrorCategory: cat,
					ErrorDetail:   err.Error(),
				}
			}
			v := round2(float64(time.Since(t0).Microseconds()) / 1000.0)
			tcpRTT = &v
			_ = c.Close()
		}
	}

	// Build real in-memory outbound dialer (sing-box / xray-core for single-hop or multi-hop chains).
	var (
		dialFn  func(ctx context.Context, network, addr string) (net.Conn, error)
		cleanup func()
		err     error
	)
	if len(req.Chain) > 0 {
		dialFn, cleanup, err = buildChainedOutboundDialer(req.Chain, req.Outbound, timeout)
	} else {
		dialFn, cleanup, err = buildInMemoryOutboundDialer(proto, req.Outbound, timeout)
	}
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		return wsproto.ProxyOutboundProbeResponse{
			OK:            false,
			TCPRTTMs:      tcpRTT,
			ErrorCategory: ClassifyProbeError(err, false),
			ErrorDetail:   err.Error(),
		}
	}

	tr := &http.Transport{
		DialContext:           dialFn,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if boolVal(req.Outbound.Settings, "insecure", false) || boolVal(req.Outbound.Settings, "skip_target_tls_verify", false) {
		tr.TLSClientConfig.InsecureSkipVerify = true
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	httpReq, err := http.NewRequestWithContext(probeCtx, http.MethodGet, testURL, nil)
	if err != nil {
		return wsproto.ProxyOutboundProbeResponse{
			OK:            false,
			TCPRTTMs:      tcpRTT,
			ErrorCategory: wsproto.ProbeErrHTTPTimeout,
			ErrorDetail:   err.Error(),
		}
	}

	tHTTP := time.Now()
	resp, err := client.Do(httpReq)
	if err != nil {
		return wsproto.ProxyOutboundProbeResponse{
			OK:            false,
			TCPRTTMs:      tcpRTT,
			ErrorCategory: ClassifyProbeError(err, false),
			ErrorDetail:   err.Error(),
		}
	}
	httpVal := round2(float64(time.Since(tHTTP).Microseconds()) / 1000.0)
	httpRTT := &httpVal
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusProxyAuthRequired || resp.StatusCode == http.StatusUnauthorized {
		return wsproto.ProxyOutboundProbeResponse{
			OK:            false,
			TCPRTTMs:      tcpRTT,
			HTTPRTTMs:     httpRTT,
			ErrorCategory: wsproto.ProbeErrAuthFailed,
			ErrorDetail:   fmt.Sprintf("HTTP status %d", resp.StatusCode),
		}
	}

	ok := resp.StatusCode >= 200 && resp.StatusCode < 400
	egressIP := extractEgressIP(resp.Header, bodyBytes)
	if ok && egressIP == "" && !isLoopbackURL(testURL) {
		egressIP = bestEffortProbeEgressIP(probeCtx, client)
	}

	res := wsproto.ProxyOutboundProbeResponse{
		OK:        ok,
		TCPRTTMs:  tcpRTT,
		HTTPRTTMs: httpRTT,
		EgressIP:  egressIP,
	}
	if !ok {
		res.ErrorCategory = wsproto.ProbeErrHTTPTimeout
		res.ErrorDetail = fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode)
	}
	return res
}

// ClassifyProbeError maps any dial/TLS/proxy/HTTP error into one of the 8 locked error_category values:
// dns_failed | tcp_timeout | tcp_refused | tls_handshake_failed | auth_failed | http_timeout | unsupported_protocol | agent_offline
func ClassifyProbeError(err error, duringTCP bool) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, errUnsupportedProto) || errors.Is(err, C.ErrQUICNotIncluded) {
		return wsproto.ProbeErrUnsupportedProtocol
	}
	if errors.Is(err, errProxyAuthFailed) {
		return wsproto.ProbeErrAuthFailed
	}
	if errors.Is(err, errTLSHandshakeFail) {
		return wsproto.ProbeErrTLSHandshakeFailed
	}
	if errors.Is(err, errHTTPProbeTimeout) {
		return wsproto.ProbeErrHTTPTimeout
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return wsproto.ProbeErrDNSFailed
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "quic is not included") || strings.Contains(msg, "unsupported protocol") || strings.Contains(msg, "unknown outbound type"):
		return wsproto.ProbeErrUnsupportedProtocol
	case strings.Contains(msg, "no such host") || strings.Contains(msg, "lookup "):
		return wsproto.ProbeErrDNSFailed
	case strings.Contains(msg, "connection refused"):
		return wsproto.ProbeErrTCPRefused
	case strings.Contains(msg, "tls:") || strings.Contains(msg, "x509:") || strings.Contains(msg, "handshake") || strings.Contains(msg, "certificate") || strings.Contains(msg, "crypto_error") || strings.Contains(msg, "reality"):
		return wsproto.ProbeErrTLSHandshakeFailed
	case strings.Contains(msg, "auth") || strings.Contains(msg, "407") || strings.Contains(msg, "unauthorized") || strings.Contains(msg, "bad password") || strings.Contains(msg, "invalid password") || strings.Contains(msg, "invalid user") || strings.Contains(msg, "invalid uuid") || strings.Contains(msg, "message authentication failed") || strings.Contains(msg, "rejected"):
		return wsproto.ProbeErrAuthFailed
	}
	var netErr net.Error
	if (errors.As(err, &netErr) && netErr.Timeout()) || errors.Is(err, context.DeadlineExceeded) || strings.Contains(msg, "timeout") {
		if duringTCP {
			return wsproto.ProbeErrTCPTimeout
		}
		return wsproto.ProbeErrHTTPTimeout
	}
	if duringTCP {
		return wsproto.ProbeErrTCPTimeout
	}
	return wsproto.ProbeErrHTTPTimeout
}

func buildChainedOutboundDialer(chain []wsproto.ProxyOutboundSpec, target wsproto.ProxyOutboundSpec, timeout time.Duration) (func(ctx context.Context, network, addr string) (net.Conn, error), func(), error) {
	probeTarget := target
	probeTarget.Tag = "probe"
	if probeTarget.ViaOutboundTag == "" && len(chain) > 0 {
		probeTarget.ViaOutboundTag = chain[len(chain)-1].Tag
	}
	allHops := make([]wsproto.ProxyOutboundSpec, 0, len(chain)+1)
	allHops = append(allHops, chain...)
	allHops = append(allHops, probeTarget)

	hasXHTTP := false
	hasSingOnly := false
	for _, h := range allHops {
		p := strings.ToLower(strings.TrimSpace(h.Protocol))
		if p == "anytls" || p == "tuic" {
			hasSingOnly = true
		}
		tr := strings.ToLower(strVal(h.Settings, "transport"))
		if tr == "xhttp" || tr == "splithttp" {
			hasXHTTP = true
		}
	}

	// Fast path 1: All hops natively supported by sing-box (detour chain).
	if !hasXHTTP {
		return buildSingBoxChainedDialer(allHops)
	}
	// Fast path 2: All hops natively supported by xray-core (sockopt.dialerProxy chain, incl. XHTTP + Hysteria2).
	if !hasSingOnly {
		return buildXrayChainedDialer(allHops)
	}
	// Mixed-core chain (e.g. XHTTP + AnyTLS/TUIC): spin up ephemeral bridged sing-box + xray-core instances.
	return buildCrossCoreChainedDialer(allHops, timeout)
}

func buildSingBoxChainedDialer(hops []wsproto.ProxyOutboundSpec) (func(ctx context.Context, network, addr string) (net.Conn, error), func(), error) {
	compiled := make([]map[string]any, 0, len(hops)+1)
	compiled = append(compiled, map[string]any{"type": "direct", "tag": "direct"})
	for _, h := range hops {
		m, err := proxy.CompileSingBoxOutbound(h)
		if err != nil {
			return nil, nil, err
		}
		compiled = append(compiled, m)
	}
	cfg := map[string]any{
		"log":       map[string]any{"disabled": true},
		"outbounds": compiled,
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, nil, err
	}
	boxCtx, cancel := context.WithCancel(proxy.NewSingBoxContext(context.Background()))
	opts, err := singjson.UnmarshalExtendedContext[option.Options](boxCtx, raw)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	inst, err := box.New(box.Options{Context: boxCtx, Options: opts})
	if err != nil {
		cancel()
		return nil, nil, err
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		cancel()
		return nil, nil, err
	}
	out, loaded := inst.Outbound().Outbound("probe")
	if !loaded || out == nil {
		_ = inst.Close()
		cancel()
		return nil, nil, fmt.Errorf("in-memory sing-box chained probe outbound not loaded")
	}
	cleanup := func() {
		_ = inst.Close()
		cancel()
	}
	dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		netName := N.NetworkTCP
		if strings.HasPrefix(strings.ToLower(network), "udp") {
			netName = N.NetworkUDP
		}
		dest := M.ParseSocksaddr(addr)
		if !dest.IsValid() {
			return nil, fmt.Errorf("invalid target address %q", addr)
		}
		return out.DialContext(ctx, netName, dest)
	}
	return dialFn, cleanup, nil
}

func buildXrayChainedDialer(hops []wsproto.ProxyOutboundSpec) (func(ctx context.Context, network, addr string) (net.Conn, error), func(), error) {
	// Xray's core.Dial uses the FIRST outbound in the outbounds slice, so put "probe" first!
	compiled := make([]map[string]any, 0, len(hops))
	for i := len(hops) - 1; i >= 0; i-- {
		m, err := proxy.CompileXrayOutbound(hops[i], "prefer_ipv4")
		if err != nil {
			return nil, nil, err
		}
		compiled = append(compiled, m)
	}
	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "none"},
		"outbounds": compiled,
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, nil, err
	}
	pbConfig, err := confserial.LoadJSONConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, nil, err
	}
	inst, err := xraycore.New(pbConfig)
	if err != nil {
		return nil, nil, err
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, nil, err
	}
	cleanup := func() { _ = inst.Close() }
	dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var portNum uint16
		_, _ = fmt.Sscanf(portStr, "%d", &portNum)
		netType := xnet.Network_TCP
		if strings.HasPrefix(strings.ToLower(network), "udp") {
			netType = xnet.Network_UDP
		}
		dest := xnet.Destination{
			Network: netType,
			Address: xnet.ParseAddress(host),
			Port:    xnet.Port(portNum),
		}
		return xraycore.Dial(ctx, inst, dest)
	}
	return dialFn, cleanup, nil
}

func buildCrossCoreChainedDialer(hops []wsproto.ProxyOutboundSpec, timeout time.Duration) (func(ctx context.Context, network, addr string) (net.Conn, error), func(), error) {
	// Build a minimal virtual payload with an MTProto trigger pointing at "probe" so PlanCrossCoreBridges
	// allocates an internal SOCKS5 entry bridge in whichever core natively hosts the terminal "probe" hop.
	payload := wsproto.ProxyConfigApplyPayload{
		DialStack: "prefer_ipv4",
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID:       "probe-virtual",
				Tag:      "probe-virtual",
				Core:     proxy.CoreMTProto,
				Protocol: "mtproto",
				Port:     1,
				Settings: map[string]any{"mtproto_outbound_tag": "probe"},
			},
		},
		Outbounds: hops,
	}
	bridgePlan, err := proxy.PlanCrossCoreBridges(payload)
	if err != nil {
		return nil, nil, err
	}
	entryBridge := bridgePlan.MTProtoOutbounds["probe"]
	if entryBridge == nil {
		return nil, nil, fmt.Errorf("failed to plan cross-core probe bridge")
	}
	opts := proxy.CompileOptions{BridgePlan: bridgePlan}
	singCfg, hasSing, err := proxy.CompileSingBoxConfig(payload, opts)
	if err != nil {
		return nil, nil, err
	}
	xrayCfg, hasXray, err := proxy.CompileXrayConfig(payload, opts)
	if err != nil {
		return nil, nil, err
	}

	var singInst *box.Box
	var singCancel context.CancelFunc
	var xrayInst *xraycore.Instance
	cleanup := func() {
		if xrayInst != nil {
			_ = xrayInst.Close()
		}
		if singInst != nil {
			_ = singInst.Close()
		}
		if singCancel != nil {
			singCancel()
		}
	}

	if hasSing {
		boxCtx, cancel := context.WithCancel(proxy.NewSingBoxContext(context.Background()))
		sbOpts, err := singjson.UnmarshalExtendedContext[option.Options](boxCtx, singCfg)
		if err != nil {
			cancel()
			return nil, nil, err
		}
		inst, err := box.New(box.Options{Context: boxCtx, Options: sbOpts})
		if err != nil {
			cancel()
			return nil, nil, err
		}
		if err := inst.Start(); err != nil {
			_ = inst.Close()
			cancel()
			return nil, nil, err
		}
		singInst = inst
		singCancel = cancel
	}
	if hasXray {
		pbCfg, err := confserial.LoadJSONConfig(bytes.NewReader(xrayCfg))
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		inst, err := xraycore.New(pbCfg)
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		if err := inst.Start(); err != nil {
			_ = inst.Close()
			cleanup()
			return nil, nil, err
		}
		xrayInst = inst
	}

	proxyAddr := net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", entryBridge.Port))
	baseDialer := &net.Dialer{Timeout: timeout}
	dialFn := func(ctx context.Context, _, targetAddr string) (net.Conn, error) {
		conn, err := baseDialer.DialContext(ctx, "tcp", proxyAddr)
		if err != nil {
			return nil, err
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if err := socks5Handshake(conn, targetAddr, entryBridge.Username, entryBridge.Password); err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = conn.SetDeadline(time.Time{})
		return conn, nil
	}
	return dialFn, cleanup, nil
}

func buildInMemoryOutboundDialer(proto string, ob wsproto.ProxyOutboundSpec, timeout time.Duration) (func(ctx context.Context, network, addr string) (net.Conn, error), func(), error) {
	baseDialer := &net.Dialer{Timeout: timeout}
	proxyAddr := net.JoinHostPort(ob.Address, fmt.Sprintf("%d", ob.Port))

	switch proto {
	case "freedom", "direct":
		return baseDialer.DialContext, nil, nil

	case "http":
		user := strVal(ob.Settings, "username")
		pass := strVal(ob.Settings, "password")
		useTLS := strings.EqualFold(strVal(ob.Settings, "security"), "tls")
		sni := strVal(ob.Settings, "sni")
		if sni == "" {
			sni = ob.Address
		}
		insecure := boolVal(ob.Settings, "insecure", false)
		return func(ctx context.Context, _, targetAddr string) (net.Conn, error) {
			conn, err := baseDialer.DialContext(ctx, "tcp", proxyAddr)
			if err != nil {
				return nil, err
			}
			if useTLS {
				tc := tls.Client(conn, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure})
				if err := tc.HandshakeContext(ctx); err != nil {
					_ = conn.Close()
					return nil, fmt.Errorf("%w: %v", errTLSHandshakeFail, err)
				}
				conn = tc
			}
			req := &http.Request{
				Method: http.MethodConnect,
				URL:    &url.URL{Opaque: targetAddr},
				Host:   targetAddr,
				Header: make(http.Header),
			}
			if user != "" {
				cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
				req.Header.Set("Proxy-Authorization", "Basic "+cred)
			}
			_ = conn.SetDeadline(time.Now().Add(timeout))
			if err := req.Write(conn); err != nil {
				_ = conn.Close()
				return nil, err
			}
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, req)
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusProxyAuthRequired {
				_ = conn.Close()
				return nil, errProxyAuthFailed
			}
			if resp.StatusCode != http.StatusOK {
				_ = conn.Close()
				return nil, fmt.Errorf("http connect rejected: %s", resp.Status)
			}
			_ = conn.SetDeadline(time.Time{})
			return conn, nil
		}, nil, nil

	case "socks":
		user := strVal(ob.Settings, "username")
		pass := strVal(ob.Settings, "password")
		return func(ctx context.Context, _, targetAddr string) (net.Conn, error) {
			conn, err := baseDialer.DialContext(ctx, "tcp", proxyAddr)
			if err != nil {
				return nil, err
			}
			_ = conn.SetDeadline(time.Now().Add(timeout))
			if err := socks5Handshake(conn, targetAddr, user, pass); err != nil {
				_ = conn.Close()
				return nil, err
			}
			_ = conn.SetDeadline(time.Time{})
			return conn, nil
		}, nil, nil

	case "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls":
		tr := strings.ToLower(strVal(ob.Settings, "transport"))
		if tr == "xhttp" || tr == "splithttp" {
			return buildXrayInMemoryDialer(proto, ob)
		}
		return buildSingBoxInMemoryDialer(proto, ob)

	default:
		return nil, nil, errUnsupportedProto
	}
}

func buildSingBoxInMemoryDialer(proto string, ob wsproto.ProxyOutboundSpec) (func(ctx context.Context, network, addr string) (net.Conn, error), func(), error) {
	obMap, err := compileProbeSingBoxOutbound(proto, ob)
	if err != nil {
		return nil, nil, err
	}
	cfg := map[string]any{
		"log":       map[string]any{"disabled": true},
		"outbounds": []map[string]any{obMap},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, nil, err
	}

	boxCtx, cancel := context.WithCancel(proxy.NewSingBoxContext(context.Background()))
	opts, err := singjson.UnmarshalExtendedContext[option.Options](boxCtx, raw)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	inst, err := box.New(box.Options{
		Context: boxCtx,
		Options: opts,
	})
	if err != nil {
		cancel()
		return nil, nil, err
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		cancel()
		return nil, nil, err
	}

	out, loaded := inst.Outbound().Outbound("probe")
	if !loaded || out == nil {
		_ = inst.Close()
		cancel()
		return nil, nil, fmt.Errorf("in-memory sing-box probe outbound not loaded")
	}

	cleanup := func() {
		_ = inst.Close()
		cancel()
	}
	dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		netName := N.NetworkTCP
		if strings.HasPrefix(strings.ToLower(network), "udp") {
			netName = N.NetworkUDP
		}
		dest := M.ParseSocksaddr(addr)
		if !dest.IsValid() {
			return nil, fmt.Errorf("invalid target address %q", addr)
		}
		return out.DialContext(ctx, netName, dest)
	}
	return dialFn, cleanup, nil
}

func compileProbeSingBoxOutbound(proto string, ob wsproto.ProxyOutboundSpec) (map[string]any, error) {
	m := map[string]any{
		"type":        proto,
		"tag":         "probe",
		"server":      ob.Address,
		"server_port": ob.Port,
	}

	switch proto {
	case "vless":
		m["uuid"] = strVal(ob.Settings, "uuid")
		if flow := strVal(ob.Settings, "flow"); flow != "" {
			if flow == "xtls-rprx-vision-udp443" {
				flow = "xtls-rprx-vision"
			}
			m["flow"] = flow
		}
		applyProbeSingBoxTransport(m, ob.Settings)
		applyProbeSingBoxTLS(m, ob, false)

	case "vmess":
		m["uuid"] = strVal(ob.Settings, "uuid")
		sec := strVal(ob.Settings, "cipher")
		if sec == "" {
			sec = "auto"
		}
		m["security"] = sec
		m["alter_id"] = 0
		applyProbeSingBoxTransport(m, ob.Settings)
		applyProbeSingBoxTLS(m, ob, false)

	case "trojan":
		m["password"] = strVal(ob.Settings, "password")
		applyProbeSingBoxTransport(m, ob.Settings)
		applyProbeSingBoxTLS(m, ob, true)

	case "shadowsocks":
		method := strVal(ob.Settings, "method")
		if method == "" {
			method = strVal(ob.Settings, "ss_method")
		}
		if method == "" {
			method = "2022-blake3-aes-128-gcm"
		}
		m["method"] = method
		m["password"] = strVal(ob.Settings, "password")

	case "hysteria2":
		m["password"] = strVal(ob.Settings, "password")
		if up := intVal(ob.Settings, "up_mbps"); up > 0 {
			m["up_mbps"] = up
		}
		if dn := intVal(ob.Settings, "down_mbps"); dn > 0 {
			m["down_mbps"] = dn
		}
		if obfsPass := strVal(ob.Settings, "obfs_password"); obfsPass != "" {
			m["obfs"] = map[string]any{"type": "salamander", "password": obfsPass}
		}
		applyProbeSingBoxTLS(m, ob, true)

	case "tuic":
		m["uuid"] = strVal(ob.Settings, "uuid")
		m["password"] = strVal(ob.Settings, "password")
		cc := strVal(ob.Settings, "congestion_control")
		if cc == "" {
			cc = "bbr"
		}
		m["congestion_control"] = cc
		if boolVal(ob.Settings, "zero_rtt_handshake", false) {
			m["zero_rtt_handshake"] = true
		}
		applyProbeSingBoxTLS(m, ob, true)

	case "anytls":
		m["password"] = strVal(ob.Settings, "password")
		applyProbeSingBoxTLS(m, ob, true)
	}

	return m, nil
}

func applyProbeSingBoxTransport(m map[string]any, settings map[string]any) {
	tr := strings.ToLower(strVal(settings, "transport"))
	switch tr {
	case "ws":
		path := strVal(settings, "ws_path")
		if path == "" {
			path = "/"
		}
		wsCfg := map[string]any{"type": "ws", "path": path}
		if host := strVal(settings, "ws_host"); host != "" {
			wsCfg["headers"] = map[string]any{"Host": host}
		}
		m["transport"] = wsCfg
	case "grpc":
		svc := strVal(settings, "grpc_service")
		if svc == "" {
			svc = "gun"
		}
		m["transport"] = map[string]any{"type": "grpc", "service_name": svc}
	case "httpupgrade":
		path := strVal(settings, "http_path")
		if path == "" {
			path = strVal(settings, "ws_path")
		}
		if path == "" {
			path = "/"
		}
		cfg := map[string]any{"type": "httpupgrade", "path": path}
		host := strVal(settings, "http_host")
		if host == "" {
			host = strVal(settings, "ws_host")
		}
		if host != "" {
			cfg["host"] = host
		}
		m["transport"] = cfg
	}
}

func applyProbeSingBoxTLS(m map[string]any, ob wsproto.ProxyOutboundSpec, forceTLS bool) {
	sec := strings.ToLower(strVal(ob.Settings, "security"))
	if forceTLS && sec == "" {
		sec = "tls"
	}
	if sec != "tls" && sec != "reality" {
		if strVal(ob.Settings, "sni") == "" && strVal(ob.Settings, "reality_public_key") == "" {
			return
		}
		if strVal(ob.Settings, "reality_public_key") != "" {
			sec = "reality"
		} else {
			sec = "tls"
		}
	}

	sni := strVal(ob.Settings, "sni")
	if sni == "" {
		sni = ob.Address
	}
	tlsObj := map[string]any{
		"enabled":     true,
		"server_name": sni,
	}
	if boolVal(ob.Settings, "insecure", false) {
		tlsObj["insecure"] = true
	}
	if alpn := splitProbeCSV(strVal(ob.Settings, "alpn")); len(alpn) > 0 {
		tlsObj["alpn"] = alpn
	}
	fp := strVal(ob.Settings, "fingerprint")
	if sec == "reality" {
		if fp == "" {
			fp = "chrome"
		}
		tlsObj["reality"] = map[string]any{
			"enabled":    true,
			"public_key": strVal(ob.Settings, "reality_public_key"),
			"short_id":   strVal(ob.Settings, "reality_short_id"),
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

// buildXrayInMemoryDialer handles Xray-specific transports (such as xhttp/splithttp)
// via an in-memory xray-core Instance and core.Dial (zero listening ports).
func buildXrayInMemoryDialer(proto string, ob wsproto.ProxyOutboundSpec) (func(ctx context.Context, network, addr string) (net.Conn, error), func(), error) {
	obMap := map[string]any{
		"tag":      "probe",
		"protocol": proto,
	}
	switch proto {
	case "vless":
		user := map[string]any{"id": strVal(ob.Settings, "uuid"), "encryption": "none"}
		if flow := strVal(ob.Settings, "flow"); flow != "" {
			user["flow"] = flow
		}
		obMap["settings"] = map[string]any{
			"vnext": []map[string]any{{"address": ob.Address, "port": ob.Port, "users": []map[string]any{user}}},
		}
	case "vmess":
		obMap["settings"] = map[string]any{
			"vnext": []map[string]any{{"address": ob.Address, "port": ob.Port, "users": []map[string]any{{"id": strVal(ob.Settings, "uuid"), "security": "auto"}}}},
		}
	case "trojan":
		obMap["settings"] = map[string]any{
			"servers": []map[string]any{{"address": ob.Address, "port": ob.Port, "password": strVal(ob.Settings, "password")}},
		}
	default:
		return nil, nil, errUnsupportedProto
	}

	path := strVal(ob.Settings, "http_path")
	if path == "" {
		path = "/"
	}
	mode := strVal(ob.Settings, "http_mode")
	if mode == "" {
		mode = "auto"
	}
	xhttpCfg := map[string]any{"path": path, "mode": mode}
	if host := strVal(ob.Settings, "http_host"); host != "" {
		xhttpCfg["host"] = host
	}
	ss := map[string]any{
		"network":       "xhttp",
		"xhttpSettings": xhttpCfg,
	}
	sec := strings.ToLower(strVal(ob.Settings, "security"))
	switch sec {
	case "tls":
		sni := strVal(ob.Settings, "sni")
		if sni == "" {
			sni = ob.Address
		}
		ss["security"] = "tls"
		ss["tlsSettings"] = map[string]any{
			"serverName":    sni,
			"allowInsecure": boolVal(ob.Settings, "insecure", false),
		}
	case "reality":
		sni := strVal(ob.Settings, "sni")
		if sni == "" {
			sni = ob.Address
		}
		fp := strVal(ob.Settings, "fingerprint")
		if fp == "" {
			fp = "chrome"
		}
		ss["security"] = "reality"
		ss["realitySettings"] = map[string]any{
			"serverName":  sni,
			"fingerprint": fp,
			"publicKey":   strVal(ob.Settings, "reality_public_key"),
			"shortId":     strVal(ob.Settings, "reality_short_id"),
		}
	default:
		ss["security"] = "none"
	}
	obMap["streamSettings"] = ss

	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "none"},
		"outbounds": []map[string]any{obMap},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, nil, err
	}
	pbConfig, err := confserial.LoadJSONConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, nil, err
	}
	inst, err := xraycore.New(pbConfig)
	if err != nil {
		return nil, nil, err
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, nil, err
	}
	cleanup := func() { _ = inst.Close() }
	dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var portNum uint16
		_, _ = fmt.Sscanf(portStr, "%d", &portNum)
		netType := xnet.Network_TCP
		if strings.HasPrefix(strings.ToLower(network), "udp") {
			netType = xnet.Network_UDP
		}
		dest := xnet.Destination{
			Network: netType,
			Address: xnet.ParseAddress(host),
			Port:    xnet.Port(portNum),
		}
		return xraycore.Dial(ctx, inst, dest)
	}
	return dialFn, cleanup, nil
}

func extractEgressIP(hdr http.Header, body []byte) string {
	for _, k := range []string{"X-Egress-IP", "X-Client-IP", "X-Real-IP"} {
		if ip := parseValidIP(hdr.Get(k)); ip != "" {
			return ip
		}
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || len(trimmed) > 256 {
		return ""
	}
	if ip := parseValidIP(trimmed); ip != "" {
		return ip
	}
	var obj map[string]any
	if json.Unmarshal([]byte(trimmed), &obj) == nil {
		for _, k := range []string{"ip", "origin", "egress_ip"} {
			if s, ok := obj[k].(string); ok {
				if ip := parseValidIP(s); ip != "" {
					return ip
				}
			}
		}
	}
	return ""
}

func bestEffortProbeEgressIP(ctx context.Context, client *http.Client) string {
	ipCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ipCtx, http.MethodGet, defaultEgressIPProbeURL, nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	return extractEgressIP(resp.Header, b)
}

func parseValidIP(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, ','); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.IsLoopback() || addr.IsPrivate()
	}
	return false
}

func socks5Handshake(conn net.Conn, targetAddr, user, pass string) error {
	methods := []byte{0x00}
	if user != "" {
		methods = []byte{0x02, 0x00}
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return err
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("invalid socks5 version %d", resp[0])
	}
	if resp[1] == 0xFF {
		return errProxyAuthFailed
	}
	if resp[1] == 0x02 {
		if len(user) > 255 || len(pass) > 255 {
			return errProxyAuthFailed
		}
		authReq := make([]byte, 0, 3+len(user)+len(pass))
		authReq = append(authReq, 0x01, byte(len(user)))
		authReq = append(authReq, []byte(user)...)
		authReq = append(authReq, byte(len(pass)))
		authReq = append(authReq, []byte(pass)...)
		if _, err := conn.Write(authReq); err != nil {
			return err
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return err
		}
		if authResp[1] != 0x00 {
			return errProxyAuthFailed
		}
	}

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return err
	}
	var portNum uint16
	_, _ = fmt.Sscanf(portStr, "%d", &portNum)

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], portNum)
	req = append(req, portBuf[:]...)
	if _, err := conn.Write(req); err != nil {
		return err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed code=0x%02x", hdr[1])
	}
	var discardLen int
	switch hdr[3] {
	case 0x01:
		discardLen = 4 + 2
	case 0x04:
		discardLen = 16 + 2
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(conn, ln[:]); err != nil {
			return err
		}
		discardLen = int(ln[0]) + 2
	}
	if discardLen > 0 {
		if _, err := io.CopyN(io.Discard, conn, int64(discardLen)); err != nil {
			return err
		}
	}
	return nil
}

func strVal(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func boolVal(m map[string]any, key string, def bool) bool {
	if m == nil {
		return def
	}
	if b, ok := m[key].(bool); ok {
		return b
	}
	return def
}

func intVal(m map[string]any, key string) int {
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

func splitProbeCSV(raw string) []string {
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
