package diag

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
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
	DefaultTraceLargePacketSize        = 1400
	MinTracePacketSize                 = 48
	MaxTracePacketSizeIPv4             = 1472
	MaxTracePacketSizeIPv6             = 1452
	DefaultTraceTCPPort                = 80
	DefaultTraceAutoTCPMinRemain       = 6 * time.Second
	defaultTracePayloadText            = "lite-plus-trace"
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

func normalizeTraceProtocol(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "icmp":
		return "icmp"
	case "tcp":
		return "tcp"
	case "auto":
		return "auto"
	default:
		return "icmp"
	}
}

func resolveTracePort(target string, rawPort int) int {
	if rawPort >= 1 && rawPort <= 65535 {
		return rawPort
	}
	s := strings.TrimSpace(target)
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			if pStr := u.Port(); pStr != "" {
				if p, err := strconv.Atoi(pStr); err == nil && p >= 1 && p <= 65535 {
					return p
				}
			}
			if strings.EqualFold(u.Scheme, "https") {
				return 443
			}
		}
		return DefaultTraceTCPPort
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if _, pStr, err := net.SplitHostPort(s); err == nil {
		if p, err := strconv.Atoi(pStr); err == nil && p >= 1 && p <= 65535 {
			return p
		}
	}
	return DefaultTraceTCPPort
}

func clampTracePacketSize(raw int, ipv6 bool) int {
	if raw <= 0 {
		return 0
	}
	maxSize := MaxTracePacketSizeIPv4
	if ipv6 {
		maxSize = MaxTracePacketSizeIPv6
	}
	if raw < MinTracePacketSize {
		return MinTracePacketSize
	}
	if raw > maxSize {
		return maxSize
	}
	return raw
}

func buildTracePayload(packetSize int, ipv6 bool) []byte {
	sz := clampTracePacketSize(packetSize, ipv6)
	if sz == 0 {
		return []byte(defaultTracePayloadText)
	}
	buf := make([]byte, sz-8)
	n := copy(buf, defaultTracePayloadText)
	for i := n; i < len(buf); i++ {
		buf[i] = 'A' + byte(i%26)
	}
	return buf
}

func hasEmptyHop(hops []wsproto.TracerouteHop) bool {
	for _, h := range hops {
		if strings.TrimSpace(h.IP) == "" {
			return true
		}
	}
	return false
}

func mergeMissingHops(icmpHops, tcpHops []wsproto.TracerouteHop) []wsproto.TracerouteHop {
	tcpByTTL := make(map[int]wsproto.TracerouteHop, len(tcpHops))
	for _, h := range tcpHops {
		if strings.TrimSpace(h.IP) != "" {
			tcpByTTL[h.TTL] = h
		}
	}

	out := make([]wsproto.TracerouteHop, len(icmpHops))
	copy(out, icmpHops)

	maxICMPTTL := 0
	for i, h := range out {
		if h.TTL > maxICMPTTL {
			maxICMPTTL = h.TTL
		}
		if strings.TrimSpace(h.IP) == "" {
			if th, ok := tcpByTTL[h.TTL]; ok {
				out[i] = th
			}
		}
	}

	var extra []wsproto.TracerouteHop
	for ttl, th := range tcpByTTL {
		if ttl > maxICMPTTL {
			extra = append(extra, th)
		}
	}
	if len(extra) > 0 {
		sort.Slice(extra, func(i, j int) bool { return extra[i].TTL < extra[j].TTL })
		out = append(out, extra...)
	}
	return out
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

// RunTraceroute executes pure-Go ICMP/ICMPv6 Traceroute with optional TCP fallback and packet sizing.
func RunTraceroute(ctx context.Context, req wsproto.NetTracerouteRequest) wsproto.NetTracerouteResponse {
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return wsproto.NetTracerouteResponse{Target: target, Hops: []wsproto.TracerouteHop{}, Error: "target is required"}
	}
	maxHops := clampTraceMaxHops(req.MaxHops)
	hopTimeout := time.Duration(clampTraceTimeoutMs(req.TimeoutMs)) * time.Millisecond
	protocol := normalizeTraceProtocol(req.Protocol)
	port := resolveTracePort(target, req.Port)

	host := normalizeTraceHost(target)
	dstIP, ipv6, err := resolveTargetIP(ctx, host, req.IPVersion)
	if err != nil {
		return wsproto.NetTracerouteResponse{Target: target, Hops: []wsproto.TracerouteHop{}, Error: formatProbeErr("dns resolve", err)}
	}

	totalDeadline := time.Now().Add(DefaultTraceTotalBudget)
	if dl, ok := ctx.Deadline(); ok && dl.Before(totalDeadline) {
		totalDeadline = dl
	}

	if protocol == "tcp" {
		hops, reached, tcpErr := runTCPTraceroute(ctx, dstIP, ipv6, port, maxHops, hopTimeout, totalDeadline, nil)
		if hops == nil {
			hops = []wsproto.TracerouteHop{}
		}
		resp := wsproto.NetTracerouteResponse{
			Target:       target,
			Reached:      reached,
			Hops:         hops,
			ProtocolUsed: "tcp",
		}
		if tcpErr != nil {
			resp.Error = tcpErr.Error()
		}
		return resp
	}

	payload := buildTracePayload(req.PacketSize, ipv6)
	packetSizeUsed := 8 + len(payload)

	resp := runICMPTraceroute(ctx, target, dstIP, ipv6, maxHops, hopTimeout, totalDeadline, payload)
	resp.ProtocolUsed = "icmp"
	resp.PacketSizeUsed = packetSizeUsed

	if protocol != "auto" {
		return resp
	}
	if resp.Error != "" && len(resp.Hops) == 0 {
		return resp
	}
	if !resp.Reached && (hasEmptyHop(resp.Hops) || len(resp.Hops) < maxHops) && time.Until(totalDeadline) >= DefaultTraceAutoTCPMinRemain && ctx.Err() == nil {
		probeTTLs := make([]int, 0, maxHops)
		lastTTL := 0
		for _, h := range resp.Hops {
			if h.TTL > lastTTL {
				lastTTL = h.TTL
			}
			if strings.TrimSpace(h.IP) == "" {
				probeTTLs = append(probeTTLs, h.TTL)
			}
		}
		if !resp.Reached && len(resp.Hops) < maxHops {
			for ttl := lastTTL + 1; ttl <= maxHops; ttl++ {
				probeTTLs = append(probeTTLs, ttl)
			}
		}
		if len(probeTTLs) > 0 {
			tcpHops, tcpReached, tcpErr := runTCPTraceroute(ctx, dstIP, ipv6, port, maxHops, hopTimeout, totalDeadline, probeTTLs)
			hasValidTCPHop := false
			for _, h := range tcpHops {
				if strings.TrimSpace(h.IP) != "" {
					hasValidTCPHop = true
					break
				}
			}
			if tcpErr == nil && (hasValidTCPHop || tcpReached) {
				resp.Hops = mergeMissingHops(resp.Hops, tcpHops)
				resp.Reached = resp.Reached || tcpReached
				resp.ProtocolUsed = "icmp+tcp"
			}
		}
	}
	return resp
}

func runICMPTraceroute(ctx context.Context, target string, dstIP net.IP, ipv6 bool, maxHops int, hopTimeout time.Duration, totalDeadline time.Time, payload []byte) wsproto.NetTracerouteResponse {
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
	buf := make([]byte, 2048)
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
			pkt := BuildICMPEcho(ipv6, id, seq, payload)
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
