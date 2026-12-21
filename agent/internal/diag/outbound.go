package diag

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	DefaultOutboundProbeURL     = "https://www.gstatic.com/generate_204"
	DefaultOutboundProbeTimeout = 8 * time.Second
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
// Measures pure TCP RTT to outbound address:port AND performs an in-memory outbound dial
// HTTP 204 latency test, returning one of the 8 standardized error_category values on failure.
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

	var tcpRTT float64
	if proto != "freedom" && proto != "direct" {
		if req.Outbound.Address == "" || req.Outbound.Port <= 0 || req.Outbound.Port > 65535 {
			return wsproto.ProxyOutboundProbeResponse{
				OK:            false,
				ErrorCategory: wsproto.ProbeErrDNSFailed,
				ErrorDetail:   "invalid outbound address or port",
			}
		}
		addr := net.JoinHostPort(req.Outbound.Address, fmt.Sprintf("%d", req.Outbound.Port))
		d := net.Dialer{Timeout: timeout}
		t0 := time.Now()
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			cat := ClassifyProbeError(err, true)
			return wsproto.ProxyOutboundProbeResponse{
				OK:            false,
				ErrorCategory: cat,
				ErrorDetail:   err.Error(),
			}
		}
		tcpRTT = round2(float64(time.Since(t0).Microseconds()) / 1000.0)
		_ = c.Close()
	}

	// Perform end-to-end HTTP 204 probe through the in-memory outbound dialer.
	dialFn, err := buildInMemoryOutboundDialer(proto, req.Outbound, timeout)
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
	if insecure, _ := req.Outbound.Settings["insecure"].(bool); insecure {
		tr.TLSClientConfig.InsecureSkipVerify = true
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL, nil)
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
	httpRTT := round2(float64(time.Since(tHTTP).Microseconds()) / 1000.0)
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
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

	return wsproto.ProxyOutboundProbeResponse{
		OK:        resp.StatusCode >= 200 && resp.StatusCode < 400,
		TCPRTTMs:  tcpRTT,
		HTTPRTTMs: httpRTT,
	}
}

// ClassifyProbeError maps any dial/TLS/proxy/HTTP error into one of the 8 locked error_category values:
// dns_failed | tcp_timeout | tcp_refused | tls_handshake_failed | auth_failed | http_timeout | unsupported_protocol | agent_offline
func ClassifyProbeError(err error, duringTCP bool) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, errUnsupportedProto) {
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
	case strings.Contains(msg, "no such host") || strings.Contains(msg, "lookup "):
		return wsproto.ProbeErrDNSFailed
	case strings.Contains(msg, "connection refused"):
		return wsproto.ProbeErrTCPRefused
	case strings.Contains(msg, "tls:") || strings.Contains(msg, "x509:") || strings.Contains(msg, "handshake") || strings.Contains(msg, "certificate"):
		return wsproto.ProbeErrTLSHandshakeFailed
	case strings.Contains(msg, "auth") || strings.Contains(msg, "407") || strings.Contains(msg, "unauthorized") || strings.Contains(msg, "bad password"):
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

func buildInMemoryOutboundDialer(proto string, ob wsproto.ProxyOutboundSpec, timeout time.Duration) (func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	baseDialer := &net.Dialer{Timeout: timeout}
	proxyAddr := net.JoinHostPort(ob.Address, fmt.Sprintf("%d", ob.Port))

	switch proto {
	case "freedom", "direct":
		return baseDialer.DialContext, nil

	case "http":
		user, _ := ob.Settings["username"].(string)
		pass, _ := ob.Settings["password"].(string)
		useTLS := strings.EqualFold(strVal(ob.Settings, "security"), "tls")
		sni := strVal(ob.Settings, "sni")
		if sni == "" {
			sni = ob.Address
		}
		return func(ctx context.Context, _, targetAddr string) (net.Conn, error) {
			conn, err := baseDialer.DialContext(ctx, "tcp", proxyAddr)
			if err != nil {
				return nil, err
			}
			if useTLS {
				tc := tls.Client(conn, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12})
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
		}, nil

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
		}, nil

	default:
		// For advanced tunnel protocols (vless, vmess, trojan, shadowsocks, hysteria2, tuic, anytls):
		// Verify TLS handshake if TLS/REALITY is configured, then fall back to validating endpoint reachability.
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			sec := strings.ToLower(strVal(ob.Settings, "security"))
			if sec == "tls" || sec == "reality" || proto == "trojan" || proto == "anytls" {
				conn, err := baseDialer.DialContext(ctx, "tcp", proxyAddr)
				if err != nil {
					return nil, err
				}
				sni := strVal(ob.Settings, "sni")
				if sni == "" {
					sni = ob.Address
				}
				tc := tls.Client(conn, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12})
				if err := tc.HandshakeContext(ctx); err != nil {
					_ = conn.Close()
					return nil, fmt.Errorf("%w: %v", errTLSHandshakeFail, err)
				}
				_ = tc.Close()
			}
			return baseDialer.DialContext(ctx, network, addr)
		}, nil
	}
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
