package diag

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	DefaultTraceMaxHops   = 30
	DefaultTraceTimeoutMs = 900
)

// RunTraceroute executes pure-Go ICMP/ICMPv6 Traceroute (default 30 hops, 900ms/hop, Spec Section 4.4).
func RunTraceroute(ctx context.Context, req wsproto.NetTracerouteRequest) wsproto.NetTracerouteResponse {
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return wsproto.NetTracerouteResponse{Target: target, Hops: []wsproto.TracerouteHop{}, Error: "target is required"}
	}
	maxHops := req.MaxHops
	if maxHops <= 0 || maxHops > 64 {
		maxHops = DefaultTraceMaxHops
	}
	hopTimeout := time.Duration(req.TimeoutMs) * time.Millisecond
	if hopTimeout <= 0 {
		hopTimeout = DefaultTraceTimeoutMs * time.Millisecond
	}

	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	dstIP, ipv6, err := resolveTargetIP(ctx, host, req.IPVersion)
	if err != nil {
		return wsproto.NetTracerouteResponse{Target: target, Hops: []wsproto.TracerouteHop{}, Error: formatProbeErr("dns resolve", err)}
	}

	network := "ip4:icmp"
	listenAddr := "0.0.0.0"
	if ipv6 {
		network = "ip6:ipv6-icmp"
		listenAddr = "::"
	}
	conn, err := net.ListenPacket(network, listenAddr)
	if err != nil {
		return wsproto.NetTracerouteResponse{
			Target: target,
			Hops:   []wsproto.TracerouteHop{},
			Error:  fmt.Sprintf("open raw icmp socket (requires CAP_NET_RAW): %v", err),
		}
	}
	defer conn.Close()

	id := uint16(os.Getpid() & 0xffff)
	buf := make([]byte, 1500)
	hops := make([]wsproto.TracerouteHop, 0, maxHops)
	reached := false

	for ttl := 1; ttl <= maxHops; ttl++ {
		if ctx.Err() != nil {
			break
		}
		if err := setPacketTTL(conn, ipv6, ttl); err != nil {
			return wsproto.NetTracerouteResponse{Target: target, Hops: hops, Error: fmt.Sprintf("set ttl %d: %v", ttl, err)}
		}
		seq := uint16(ttl)
		pkt := BuildICMPEcho(ipv6, id, seq, []byte("lite-plus-trace"))
		deadline := time.Now().Add(hopTimeout)
		_ = conn.SetDeadline(deadline)

		start := time.Now()
		if _, err := conn.WriteTo(pkt, &net.IPAddr{IP: dstIP}); err != nil {
			hops = append(hops, wsproto.TracerouteHop{TTL: ttl})
			continue
		}

		hop := wsproto.TracerouteHop{TTL: ttl}
		for time.Now().Before(deadline) {
			n, peer, err := conn.ReadFrom(buf)
			if err != nil {
				break
			}
			kind, matched := ParseICMPReply(ipv6, buf[:n], id, seq)
			if !matched {
				continue
			}
			hop.RTTMs = round2(float64(time.Since(start).Microseconds()) / 1000.0)
			if peer != nil {
				peerIP := peer.String()
				if ipAddr, ok := peer.(*net.IPAddr); ok {
					peerIP = ipAddr.IP.String()
				}
				hop.IP = peerIP
			}
			if kind == "reply" || hop.IP == dstIP.String() {
				reached = true
			}
			break
		}
		hops = append(hops, hop)
		if reached {
			break
		}
	}

	return wsproto.NetTracerouteResponse{
		Target:  target,
		Reached: reached,
		Hops:    hops,
	}
}

func resolveTargetIP(ctx context.Context, host string, ipVersion int) (net.IP, bool, error) {
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() != nil {
			if ipVersion == 6 {
				return nil, false, fmt.Errorf("target %s is IPv4 but ip_version=6 requested", host)
			}
			return ip.To4(), false, nil
		}
		if ipVersion == 4 {
			return nil, false, fmt.Errorf("target %s is IPv6 but ip_version=4 requested", host)
		}
		return ip, true, nil
	}

	network := "ip"
	if ipVersion == 4 {
		network = "ip4"
	} else if ipVersion == 6 {
		network = "ip6"
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, network, host)
	if err != nil || len(ips) == 0 {
		return nil, false, fmt.Errorf("lookup %s: %w", host, err)
	}
	ip := ips[0]
	if ip.To4() != nil {
		return ip.To4(), false, nil
	}
	return ip, true, nil
}
