package diag

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// RunRealityProbe executes proxy.reality.probe: TCP connect + real TLS 1.3 handshake +
// ALPN h2/http/1.1 negotiation + leaf certificate SAN extraction + RTT measurement.
func RunRealityProbe(ctx context.Context, req wsproto.ProxyRealityProbeRequest) wsproto.ProxyRealityProbeResponse {
	target := strings.TrimSpace(req.Target)
	target = strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
	if slash := strings.IndexByte(target, '/'); slash >= 0 {
		target = target[:slash]
	}
	if target == "" {
		return wsproto.ProxyRealityProbeResponse{OK: false, Error: "target is required"}
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host = strings.Trim(target, "[]")
		port = "443"
		target = net.JoinHostPort(host, port)
	}
	sni := strings.TrimSpace(req.ServerName)
	if sni == "" {
		sni = host
	}
	timeout := time.Duration(req.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 6 * time.Second
	}

	dialer := &net.Dialer{Timeout: timeout}
	start := time.Now()
	rawConn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return wsproto.ProxyRealityProbeResponse{
			OK:    false,
			Error: fmt.Sprintf("tcp connect %s: %v", target, err),
		}
	}
	defer rawConn.Close()

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         sni,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: true, // REALITY probe inspects certificate SANs & TLS 1.3 capability even on self-signed local decoys
	})
	_ = tlsConn.SetDeadline(time.Now().Add(timeout))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return wsproto.ProxyRealityProbeResponse{
			OK:    false,
			Error: fmt.Sprintf("tls 1.3 handshake failed: %v", err),
		}
	}
	rtt := round2(float64(time.Since(start).Microseconds()) / 1000.0)
	state := tlsConn.ConnectionState()

	tlsVer := "unknown"
	switch state.Version {
	case tls.VersionTLS13:
		tlsVer = "TLS 1.3"
	case tls.VersionTLS12:
		tlsVer = "TLS 1.2"
	}

	var sans []string
	if len(state.PeerCertificates) > 0 {
		sans = append(sans, state.PeerCertificates[0].DNSNames...)
		if len(sans) == 0 && state.PeerCertificates[0].Subject.CommonName != "" {
			sans = append(sans, state.PeerCertificates[0].Subject.CommonName)
		}
	}

	return wsproto.ProxyRealityProbeResponse{
		OK:         state.Version == tls.VersionTLS13,
		RTTMs:      rtt,
		TLSVersion: tlsVer,
		ALPN:       state.NegotiatedProtocol,
		CertSANs:   sans,
	}
}
