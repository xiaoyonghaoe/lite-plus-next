package diag

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/agent/internal/proxy"
	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestICMPPacketEncodeDecodeAndRetransmitSpikeFilter(t *testing.T) {
	pkt := BuildICMPEcho(false, 0x1234, 7, []byte("hello"))
	if len(pkt) != 13 || pkt[0] != icmpv4EchoRequest {
		t.Fatalf("unexpected icmpv4 packet: %x", pkt)
	}
	// Flip type to Echo Reply and recompute checksum for parse check.
	reply := append([]byte(nil), pkt...)
	reply[0] = icmpv4EchoReply
	kind, ok := ParseICMPReply(false, reply, 0x1234, 7)
	if !ok || kind != "reply" {
		t.Fatalf("expected icmpv4 reply match, got kind=%q ok=%v", kind, ok)
	}

	// Spike filter drops 1045ms TCP SYN retransmit outlier from ~20ms samples.
	filtered := FilterRetransmitSpikes([]float64{18.2, 20.1, 1045.0, 19.5})
	if len(filtered) != 3 {
		t.Fatalf("expected spike filtered out leaving 3 samples, got %v", filtered)
	}
}

func TestPingTCPAndHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	resHTTP := RunPing(context.Background(), wsproto.NetPingRequest{
		Target: srv.URL, Mode: "httping", Count: 3, TimeoutSec: 2,
	})
	if !resHTTP.OK || resHTTP.LossPct != 0 || resHTTP.AvgRTTMs < 0 {
		t.Fatalf("httping failed: %+v", resHTTP)
	}

	resTCP := RunPing(context.Background(), wsproto.NetPingRequest{
		Target: srv.Listener.Addr().String(), Mode: "tcping", Count: 3, TimeoutSec: 2,
	})
	if !resTCP.OK || resTCP.LossPct != 0 {
		t.Fatalf("tcping failed: %+v", resTCP)
	}
}

func TestRealityProbeTLS13ALPNSANs(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "reality.example.com"},
		DNSNames:     []string{"reality.example.com", "cdn.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	res := RunRealityProbe(context.Background(), wsproto.ProxyRealityProbeRequest{
		Target:     ln.Addr().String(),
		ServerName: "reality.example.com",
		TimeoutSec: 3,
	})
	if !res.OK || res.TLSVersion != "TLS 1.3" || res.ALPN != "h2" || len(res.CertSANs) != 2 {
		t.Fatalf("unexpected reality probe result: %+v", res)
	}
}

func TestOutboundProbeDirectHTTPConnectAndAllErrorCategories(t *testing.T) {
	// Local 204 test target.
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer targetSrv.Close()

	// 1. Direct outbound probe succeeds.
	resDirect := RunOutboundProbe(context.Background(), wsproto.ProxyOutboundProbeRequest{
		Outbound:   wsproto.ProxyOutboundSpec{Tag: "direct", Protocol: "freedom"},
		TestURL:    targetSrv.URL,
		TimeoutSec: 3,
	})
	if !resDirect.OK || resDirect.ErrorCategory != "" {
		t.Fatalf("expected direct outbound probe OK, got %+v", resDirect)
	}

	// 2. Local HTTP CONNECT proxy outbound probe succeeds.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	defer proxyLn.Close()
	go func() {
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodConnect {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				dest, err := net.DialTimeout("tcp", r.Host, 2*time.Second)
				if err != nil {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				hj, ok := w.(http.Hijacker)
				if !ok {
					dest.Close()
					return
				}
				clientConn, _, err := hj.Hijack()
				if err != nil {
					dest.Close()
					return
				}
				_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				go func() { _, _ = io.Copy(dest, clientConn); dest.Close() }()
				go func() { _, _ = io.Copy(clientConn, dest); clientConn.Close() }()
			}),
		}
		_ = srv.Serve(proxyLn)
	}()

	pAddr := proxyLn.Addr().(*net.TCPAddr)
	resHTTPProxy := RunOutboundProbe(context.Background(), wsproto.ProxyOutboundProbeRequest{
		Outbound: wsproto.ProxyOutboundSpec{
			Tag: "hp", Protocol: "http", Address: "127.0.0.1", Port: pAddr.Port,
		},
		TestURL:    targetSrv.URL,
		TimeoutSec: 3,
	})
	if !resHTTPProxy.OK || resHTTPProxy.TCPRTTMs == nil || *resHTTPProxy.TCPRTTMs < 0 || resHTTPProxy.HTTPRTTMs == nil || *resHTTPProxy.HTTPRTTMs < 0 {
		t.Fatalf("expected HTTP CONNECT outbound probe OK, got %+v", resHTTPProxy)
	}

	// 3. Unsupported protocol returns standardized unsupported_protocol and nil RTTs.
	resUnsup := RunOutboundProbe(context.Background(), wsproto.ProxyOutboundProbeRequest{
		Outbound: wsproto.ProxyOutboundSpec{Tag: "wg", Protocol: "wireguard", Address: "1.1.1.1", Port: 51820},
	})
	if resUnsup.OK || resUnsup.ErrorCategory != wsproto.ProbeErrUnsupportedProtocol || resUnsup.TCPRTTMs != nil || resUnsup.HTTPRTTMs != nil {
		t.Fatalf("expected unsupported_protocol with nil RTTs, got %+v", resUnsup)
	}

	// 4. Verify standardized error category mapping.
	if got := ClassifyProbeError(&net.DNSError{Err: "no such host"}, true); got != wsproto.ProbeErrDNSFailed {
		t.Fatalf("expected dns_failed, got %s", got)
	}
	if got := ClassifyProbeError(errors.New("dial tcp: connection refused"), true); got != wsproto.ProbeErrTCPRefused {
		t.Fatalf("expected tcp_refused, got %s", got)
	}
	if got := ClassifyProbeError(context.DeadlineExceeded, true); got != wsproto.ProbeErrTCPTimeout {
		t.Fatalf("expected tcp_timeout, got %s", got)
	}
	if got := ClassifyProbeError(context.DeadlineExceeded, false); got != wsproto.ProbeErrHTTPTimeout {
		t.Fatalf("expected http_timeout, got %s", got)
	}
	if got := ClassifyProbeError(errTLSHandshakeFail, false); got != wsproto.ProbeErrTLSHandshakeFailed {
		t.Fatalf("expected tls_handshake_failed, got %s", got)
	}
	if got := ClassifyProbeError(errProxyAuthFailed, false); got != wsproto.ProbeErrAuthFailed {
		t.Fatalf("expected auth_failed, got %s", got)
	}
}

func TestOutboundProbeRealTunnelDialingAgainstEmbeddedInbounds(t *testing.T) {
	// Local 204 target returning an X-Egress-IP header so we verify BOTH real tunnel traffic & egress_ip extraction.
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Egress-IP", "203.0.113.42")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer targetSrv.Close()

	// Helper to reserve free ephemeral TCP ports on 127.0.0.1.
	freePort := func() int {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		p := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return p
	}

	dir := t.TempDir()
	layout := agentrt.NewLayout(dir)
	if err := layout.EnsureDirs(); err != nil {
		t.Fatalf("ensure dirs: %v", err)
	}

	// Self-signed cert for AnyTLS inbound.
	certPath := filepath.Join(layout.CertsDir(), "probe-anytls.crt")
	keyPath := filepath.Join(layout.CertsDir(), "probe-anytls.key")
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(77),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o640)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)

	vlessPort := freePort()
	ssPort := freePort()
	anytlsPort := freePort()
	vlessUUID := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	ssKey := base64.StdEncoding.EncodeToString([]byte("abcdef0123456789"))
	anytlsPass := "probe-anytls-pass"

	mgr := proxy.NewManager(proxy.ManagerConfig{Layout: layout})
	defer mgr.Stop(context.Background())

	_, err = mgr.ApplyConfig(context.Background(), wsproto.ProxyConfigApplyPayload{
		Revision:  1,
		DialStack: "ipv4",
		Inbounds: []wsproto.ProxyInboundSpec{
			{
				ID: "p-vless", Tag: "p-vless", Core: proxy.CoreXray, Protocol: "vless",
				Listen: "127.0.0.1", Stack: "ipv4", Port: vlessPort, Transport: "tcp", Security: "none",
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", UUID: vlessUUID}},
			},
			{
				ID: "p-ss", Tag: "p-ss", Core: proxy.CoreSingBox, Protocol: "shadowsocks",
				Listen: "127.0.0.1", Stack: "ipv4", Port: ssPort,
				Settings:    map[string]any{"method": "2022-blake3-aes-128-gcm", "ss_network": "tcp"},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", Password: ssKey}},
			},
			{
				ID: "p-anytls", Tag: "p-anytls", Core: proxy.CoreSingBox, Protocol: "anytls",
				Listen: "127.0.0.1", Stack: "ipv4", Port: anytlsPort, Security: "tls",
				Settings:    map[string]any{"cert_path": certPath, "key_path": keyPath},
				Credentials: []wsproto.ExplicitCredential{{UserID: "u1", AuthUser: "u1", Password: anytlsPass}},
			},
		},
	})
	if err != nil {
		t.Fatalf("start embedded inbounds for probe: %v", err)
	}

	// 1. Real VLESS tunnel outbound probe against embedded Xray VLESS inbound.
	resVLESS := RunOutboundProbe(context.Background(), wsproto.ProxyOutboundProbeRequest{
		Outbound: wsproto.ProxyOutboundSpec{
			Tag: "ob-vless", Protocol: "vless", Address: "127.0.0.1", Port: vlessPort,
			Settings: map[string]any{"uuid": vlessUUID, "security": "none"},
		},
		TestURL:    targetSrv.URL,
		TimeoutSec: 5,
	})
	if !resVLESS.OK || resVLESS.EgressIP != "203.0.113.42" || resVLESS.ErrorCategory != "" {
		t.Fatalf("expected real VLESS outbound probe OK with egress_ip, got %+v", resVLESS)
	}

	// 2. Real Shadowsocks-2022 tunnel outbound probe against embedded sing-box inbound.
	resSS := RunOutboundProbe(context.Background(), wsproto.ProxyOutboundProbeRequest{
		Outbound: wsproto.ProxyOutboundSpec{
			Tag: "ob-ss", Protocol: "shadowsocks", Address: "127.0.0.1", Port: ssPort,
			Settings: map[string]any{"method": "2022-blake3-aes-128-gcm", "password": ssKey},
		},
		TestURL:    targetSrv.URL,
		TimeoutSec: 5,
	})
	if !resSS.OK || resSS.EgressIP != "203.0.113.42" || resSS.ErrorCategory != "" {
		t.Fatalf("expected real Shadowsocks-2022 outbound probe OK with egress_ip, got %+v", resSS)
	}

	// 3. Real AnyTLS+TLS tunnel outbound probe against embedded sing-box inbound.
	resAnyTLS := RunOutboundProbe(context.Background(), wsproto.ProxyOutboundProbeRequest{
		Outbound: wsproto.ProxyOutboundSpec{
			Tag: "ob-anytls", Protocol: "anytls", Address: "127.0.0.1", Port: anytlsPort,
			Settings: map[string]any{"password": anytlsPass, "sni": "localhost", "security": "tls", "insecure": true},
		},
		TestURL:    targetSrv.URL,
		TimeoutSec: 5,
	})
	if !resAnyTLS.OK || resAnyTLS.EgressIP != "203.0.113.42" || resAnyTLS.ErrorCategory != "" {
		t.Fatalf("expected real AnyTLS outbound probe OK with egress_ip, got %+v", resAnyTLS)
	}

	// 4. Negative check: AnyTLS with strict TLS verification against self-signed cert MUST fail with tls_handshake_failed!
	resBadTLS := RunOutboundProbe(context.Background(), wsproto.ProxyOutboundProbeRequest{
		Outbound: wsproto.ProxyOutboundSpec{
			Tag: "ob-anytls-badtls", Protocol: "anytls", Address: "127.0.0.1", Port: anytlsPort,
			Settings: map[string]any{"password": anytlsPass, "sni": "localhost", "security": "tls", "insecure": false},
		},
		TestURL:    targetSrv.URL,
		TimeoutSec: 5,
	})
	if resBadTLS.OK || resBadTLS.ErrorCategory != wsproto.ProbeErrTLSHandshakeFailed {
		t.Fatalf("expected tls_handshake_failed for untrusted self-signed cert, got %+v", resBadTLS)
	}
}

func makeIPv4TimeExceededPacket(withOuterIPv4 bool, innerProto byte, innerType byte, innerID, innerSeq uint16) []byte {
	innerIP := make([]byte, 20)
	innerIP[0] = 0x45 // version=4, IHL=5 (20B)
	innerIP[9] = innerProto
	innerICMP := make([]byte, 8)
	innerICMP[0] = innerType
	binary.BigEndian.PutUint16(innerICMP[4:6], innerID)
	binary.BigEndian.PutUint16(innerICMP[6:8], innerSeq)

	icmp := make([]byte, 8+len(innerIP)+len(innerICMP))
	icmp[0] = icmpv4TimeExceed
	copy(icmp[8:], innerIP)
	copy(icmp[8+len(innerIP):], innerICMP)

	if !withOuterIPv4 {
		return icmp
	}
	outerIP := make([]byte, 20)
	outerIP[0] = 0x45
	outerIP[9] = 1
	return append(outerIP, icmp...)
}

func makeIPv6TimeExceededPacket(innerNextHeader byte, innerType byte, innerID, innerSeq uint16) []byte {
	innerIP := make([]byte, 40)
	innerIP[0] = 0x60 // version=6
	innerIP[6] = innerNextHeader
	innerICMP := make([]byte, 8)
	innerICMP[0] = innerType
	binary.BigEndian.PutUint16(innerICMP[4:6], innerID)
	binary.BigEndian.PutUint16(innerICMP[6:8], innerSeq)

	icmp := make([]byte, 8+len(innerIP)+len(innerICMP))
	icmp[0] = icmpv6TimeExceed
	copy(icmp[8:], innerIP)
	copy(icmp[8+len(innerIP):], innerICMP)
	return icmp
}

func TestParseICMPReplyRejectsMismatchedAndTruncated(t *testing.T) {
	const wantID uint16 = 0x1234
	const wantSeq uint16 = 7

	// IPv4 Time Exceeded negative cases.
	v4Rejects := []struct {
		name string
		pkt  []byte
	}{
		{"wrong_id", makeIPv4TimeExceededPacket(false, 1, icmpv4EchoRequest, 0x9999, wantSeq)},
		{"wrong_seq", makeIPv4TimeExceededPacket(false, 1, icmpv4EchoRequest, wantID, wantSeq+1)},
		{"wrong_proto_tcp", makeIPv4TimeExceededPacket(false, 6, icmpv4EchoRequest, wantID, wantSeq)},
		{"wrong_inner_type_reply", makeIPv4TimeExceededPacket(false, 1, icmpv4EchoReply, wantID, wantSeq)},
		{"truncated_8b", []byte{icmpv4TimeExceed, 0, 0, 0, 0, 0, 0, 0}},
	}
	for _, tc := range v4Rejects {
		kind, ok := ParseICMPReply(false, tc.pkt, wantID, wantSeq)
		if ok || kind != "" {
			t.Fatalf("ipv4 %s: expected unmatched, got kind=%q ok=%v", tc.name, kind, ok)
		}
	}

	// IPv4 Time Exceeded positive cases (with and without outer 20B IPv4 header).
	for _, withOuter := range []bool{false, true} {
		pkt := makeIPv4TimeExceededPacket(withOuter, 1, icmpv4EchoRequest, wantID, wantSeq)
		kind, ok := ParseICMPReply(false, pkt, wantID, wantSeq)
		if !ok || kind != "time_exceeded" {
			t.Fatalf("ipv4 match (withOuter=%v): expected (time_exceeded, true), got kind=%q ok=%v", withOuter, kind, ok)
		}
	}

	// IPv6 Time Exceeded negative cases.
	v6Rejects := []struct {
		name string
		pkt  []byte
	}{
		{"wrong_id", makeIPv6TimeExceededPacket(58, icmpv6EchoRequest, 0x9999, wantSeq)},
		{"wrong_seq", makeIPv6TimeExceededPacket(58, icmpv6EchoRequest, wantID, wantSeq+1)},
		{"wrong_next_header_tcp", makeIPv6TimeExceededPacket(6, icmpv6EchoRequest, wantID, wantSeq)},
		{"wrong_inner_type_reply", makeIPv6TimeExceededPacket(58, icmpv6EchoReply, wantID, wantSeq)},
		{"truncated_8b", []byte{icmpv6TimeExceed, 0, 0, 0, 0, 0, 0, 0}},
	}
	for _, tc := range v6Rejects {
		kind, ok := ParseICMPReply(true, tc.pkt, wantID, wantSeq)
		if ok || kind != "" {
			t.Fatalf("ipv6 %s: expected unmatched, got kind=%q ok=%v", tc.name, kind, ok)
		}
	}

	// IPv6 Time Exceeded positive case.
	v6OK := makeIPv6TimeExceededPacket(58, icmpv6EchoRequest, wantID, wantSeq)
	if kind, ok := ParseICMPReply(true, v6OK, wantID, wantSeq); !ok || kind != "time_exceeded" {
		t.Fatalf("ipv6 match: expected (time_exceeded, true), got kind=%q ok=%v", kind, ok)
	}
}

func TestTraceIDAndHostNormalizeAndClamp(t *testing.T) {
	// Wrap-around across 0xFFFF boundary: ensure non-zero and never consecutively duplicated.
	traceIDCounter.Store(0xFFFD)
	var prev uint16
	for i := 0; i < 6; i++ {
		id := nextTraceID()
		if id == 0 {
			t.Fatalf("nextTraceID returned 0 at step %d", i)
		}
		if id == prev {
			t.Fatalf("nextTraceID returned duplicate %d at step %d", id, i)
		}
		prev = id
	}

	hostCases := []struct {
		in   string
		want string
	}{
		{"bj-ct-v4.ip.zstaticcdn.com", "bj-ct-v4.ip.zstaticcdn.com"},
		{"bj-ct-v4.ip.zstaticcdn.com:80", "bj-ct-v4.ip.zstaticcdn.com"},
		{"http://example.com:8080/path?x=1", "example.com"},
		{"https://[2001:db8::1]:443/test", "2001:db8::1"},
		{"2001:db8::1", "2001:db8::1"},
		{"[::1]:80", "::1"},
	}
	for _, tc := range hostCases {
		if got := normalizeTraceHost(tc.in); got != tc.want {
			t.Fatalf("normalizeTraceHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	timeoutCases := []struct {
		raw  int
		want int
	}{
		{0, DefaultTraceTimeoutMs},
		{-1, DefaultTraceTimeoutMs},
		{50, 100},
		{900, 900},
		{5000, 2000},
	}
	for _, tc := range timeoutCases {
		if got := clampTraceTimeoutMs(tc.raw); got != tc.want {
			t.Fatalf("clampTraceTimeoutMs(%d) = %d, want %d", tc.raw, got, tc.want)
		}
	}

	hopCases := []struct {
		raw  int
		want int
	}{
		{0, DefaultTraceMaxHops},
		{10, 10},
		{64, 30},
	}
	for _, tc := range hopCases {
		if got := clampTraceMaxHops(tc.raw); got != tc.want {
			t.Fatalf("clampTraceMaxHops(%d) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}
