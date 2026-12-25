package diag

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	DefaultTraceMaxHops                = 30
	DefaultTraceMaxHopsLimit           = 30
	DefaultTraceTimeoutMs              = 900
	DefaultTraceMinTimeoutMs           = 100
	DefaultTraceMaxTimeoutMs           = 2000
	DefaultTraceProbesPerHop           = 2
	DefaultTraceRetryTimeoutMs         = 500
	DefaultTraceTotalBudget            = 32 * time.Second
	DefaultTraceConsecutiveTimeoutStop = 5
)

var traceIDCounter atomic.Uint32

func nextTraceID() uint16 {
	for {
		id := uint16(traceIDCounter.Add(1) & 0xffff)
		if id != 0 {
			return id
		}
	}
}

func clampTraceTimeoutMs(raw int) int {
	if raw <= 0 {
		return DefaultTraceTimeoutMs
	}
	if raw < DefaultTraceMinTimeoutMs {
		return DefaultTraceMinTimeoutMs
	}
	if raw > DefaultTraceMaxTimeoutMs {
		return DefaultTraceMaxTimeoutMs
	}
	return raw
}

func clampTraceMaxHops(raw int) int {
	if raw <= 0 {
		return DefaultTraceMaxHops
	}
	if raw > DefaultTraceMaxHopsLimit {
		return DefaultTraceMaxHopsLimit
	}
	return raw
}

func normalizeTraceHost(target string) string {
	s := strings.TrimSpace(target)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	} else {
		if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
			s = s[:idx]
		}
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		}
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

// RunTraceroute executes pure-Go ICMP/ICMPv6 Traceroute (default 30 hops, 900ms/hop, Spec Section 4.4).
func RunTraceroute(ctx context.Context, req wsproto.NetTracerouteRequest) wsproto.NetTracerouteResponse {
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return wsproto.NetTracerouteResponse{Target: target, Hops: []wsproto.TracerouteHop{}, Error: "target is required"}
	}
	maxHops := clampTraceMaxHops(req.MaxHops)
	hopTimeout := time.Duration(clampTraceTimeoutMs(req.TimeoutMs)) * time.Millisecond

	host := normalizeTraceHost(target)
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

	id := nextTraceID()
	totalDeadline := time.Now().Add(DefaultTraceTotalBudget)
	if dl, ok := ctx.Deadline(); ok && dl.Before(totalDeadline) {
		totalDeadline = dl
	}

	buf := make([]byte, 1500)
	hops := make([]wsproto.TracerouteHop, 0, maxHops)
	reached := false
	consecutiveTimeouts := 0

	for ttl := 1; ttl <= maxHops; ttl++ {
		if ctx.Err() != nil || !time.Now().Before(totalDeadline) {
			break
		}
		if err := setPacketTTL(conn, ipv6, ttl); err != nil {
			return wsproto.NetTracerouteResponse{Target: target, Hops: hops, Error: fmt.Sprintf("set ttl %d: %v", ttl, err)}
		}

		hop := wsproto.TracerouteHop{TTL: ttl}
		gotReply := false
		budgetStoppedBeforeProbe := false

		for attempt := 0; attempt < DefaultTraceProbesPerHop; attempt++ {
			if ctx.Err() != nil || !time.Now().Before(totalDeadline) {
				if attempt == 0 {
					budgetStoppedBeforeProbe = true
				}
				break
			}
			probeTimeout := hopTimeout
			if attempt > 0 {
				retryTimeout := DefaultTraceRetryTimeoutMs * time.Millisecond
				if retryTimeout < probeTimeout {
					probeTimeout = retryTimeout
				}
			}
			deadline := time.Now().Add(probeTimeout)
			if totalDeadline.Before(deadline) {
				deadline = totalDeadline
			}
			seq := uint16((ttl-1)*DefaultTraceProbesPerHop + attempt + 1)
			pkt := BuildICMPEcho(ipv6, id, seq, []byte("lite-plus-trace"))
			_ = conn.SetDeadline(deadline)

			start := time.Now()
			if _, err := conn.WriteTo(pkt, &net.IPAddr{IP: dstIP}); err != nil {
				continue
			}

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
				gotReply = true
				break
			}
			if gotReply {
				break
			}
		}

		if budgetStoppedBeforeProbe {
			break
		}
		hops = append(hops, hop)
		if reached {
			break
		}
		if gotReply {
			consecutiveTimeouts = 0
		} else if ttl >= 4 {
			consecutiveTimeouts++
			if consecutiveTimeouts >= DefaultTraceConsecutiveTimeoutStop {
				break
			}
		}
		if ctx.Err() != nil || !time.Now().Before(totalDeadline) {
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
