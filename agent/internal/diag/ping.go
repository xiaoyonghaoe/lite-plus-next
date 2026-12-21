package diag

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// RunPing executes net.ping supporting icmp, tcping (with retransmit spike filtering), and httping.
func RunPing(ctx context.Context, req wsproto.NetPingRequest) wsproto.NetPingResponse {
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return wsproto.NetPingResponse{Target: target, OK: false, LossPct: 100, Error: "target is required"}
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "tcping"
	}
	count := req.Count
	if count <= 0 {
		count = 4
	}
	if count > 20 {
		count = 20
	}
	timeout := time.Duration(req.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	var samples []float64
	var lastErr error

	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		var rtt float64
		var err error
		switch mode {
		case "icmp":
			rtt, err = pingICMPOnce(ctx, target, uint16(i+1), timeout)
		case "httping", "http":
			rtt, err = pingHTTPOnce(ctx, target, timeout)
		case "tcping", "tcp":
			rtt, err = pingTCPOnce(ctx, target, timeout)
		default:
			return wsproto.NetPingResponse{Target: target, OK: false, LossPct: 100, Error: fmt.Sprintf("unsupported ping mode %q", mode)}
		}
		if err != nil {
			lastErr = err
		} else {
			samples = append(samples, rtt)
		}
	}

	lossPct := float64(count-len(samples)) / float64(count) * 100.0
	if len(samples) == 0 {
		errMsg := "all probes failed"
		if lastErr != nil {
			errMsg = lastErr.Error()
		}
		return wsproto.NetPingResponse{Target: target, OK: false, LossPct: 100, Error: errMsg}
	}

	filtered := FilterRetransmitSpikes(samples)
	var sum, minV, maxV float64
	minV = math.MaxFloat64
	for _, s := range filtered {
		sum += s
		if s < minV {
			minV = s
		}
		if s > maxV {
			maxV = s
		}
	}
	avg := sum / float64(len(filtered))

	return wsproto.NetPingResponse{
		Target:   target,
		OK:       true,
		AvgRTTMs: round2(avg),
		MinRTTMs: round2(minV),
		MaxRTTMs: round2(maxV),
		LossPct:  round2(lossPct),
	}
}

// FilterRetransmitSpikes removes TCP SYN retransmit outlier spikes (e.g., >=1000ms jump
// exceeding 3x median RTT when at least 3 samples exist) while preserving genuine samples.
func FilterRetransmitSpikes(samples []float64) []float64 {
	if len(samples) < 3 {
		return samples
	}
	sorted := append([]float64(nil), samples...)
	sort.Float64s(sorted)
	median := sorted[len(sorted)/2]
	// Linux/BSD initial TCP SYN retransmit occurs at ~1000ms.
	threshold := math.Max(median*3.0, median+900.0)
	out := make([]float64, 0, len(samples))
	for _, s := range samples {
		if s <= threshold {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return samples
	}
	return out
}

func pingTCPOnce(ctx context.Context, target string, timeout time.Duration) (float64, error) {
	addr := target
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "80")
	}
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, err
	}
	rtt := float64(time.Since(start).Microseconds()) / 1000.0
	_ = conn.Close()
	return rtt, nil
}

func pingHTTPOnce(ctx context.Context, target string, timeout time.Duration) (float64, error) {
	u := target
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		u = "http://" + u
	}
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	rtt := float64(time.Since(start).Microseconds()) / 1000.0
	_ = resp.Body.Close()
	return rtt, nil
}

func pingICMPOnce(ctx context.Context, target string, seq uint16, timeout time.Duration) (float64, error) {
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return 0, fmt.Errorf("resolve %s: %w", host, err)
	}
	dstIP := ips[0].IP
	for _, cand := range ips {
		if cand.IP.To4() != nil {
			dstIP = cand.IP.To4()
			break
		}
	}
	ipv6 := dstIP.To4() == nil

	network := "ip4:icmp"
	listenAddr := "0.0.0.0"
	if ipv6 {
		network = "ip6:ipv6-icmp"
		listenAddr = "::"
	}
	conn, err := net.ListenPacket(network, listenAddr)
	if err != nil {
		return 0, fmt.Errorf("open icmp socket (requires CAP_NET_RAW): %w", err)
	}
	defer conn.Close()

	id := uint16(os.Getpid() & 0xffff)
	pkt := BuildICMPEcho(ipv6, id, seq, []byte("lite-plus-ping"))
	_ = conn.SetDeadline(time.Now().Add(timeout))
	start := time.Now()
	if _, err := conn.WriteTo(pkt, &net.IPAddr{IP: dstIP}); err != nil {
		return 0, err
	}

	buf := make([]byte, 1500)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return 0, err
		}
		if kind, ok := ParseICMPReply(ipv6, buf[:n], id, seq); ok && kind == "reply" {
			return float64(time.Since(start).Microseconds()) / 1000.0, nil
		}
	}
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
