//go:build unix

package diag

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func runTCPTraceroute(ctx context.Context, dstIP net.IP, ipv6 bool, port, maxHops int, hopTimeout time.Duration, totalDeadline time.Time, onlyTTLs []int) (hops []wsproto.TracerouteHop, reached bool, err error) {
	network := "ip4:icmp"
	listenAddr := "0.0.0.0"
	if ipv6 {
		network = "ip6:ipv6-icmp"
		listenAddr = "::"
	}
	icmpConn, err := net.ListenPacket(network, listenAddr)
	if err != nil {
		return nil, false, fmt.Errorf("open raw icmp socket (requires CAP_NET_RAW): %w", err)
	}
	defer icmpConn.Close()

	selective := len(onlyTTLs) > 0
	ttls := onlyTTLs
	if !selective {
		ttls = make([]int, maxHops)
		for i := 0; i < maxHops; i++ {
			ttls[i] = i + 1
		}
	}

	buf := make([]byte, 2048)
	hops = make([]wsproto.TracerouteHop, 0, len(ttls))
	consecutiveTimeouts := 0

	for _, ttl := range ttls {
		if ctx.Err() != nil || !time.Now().Before(totalDeadline) {
			break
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
			probeDeadline := time.Now().Add(probeTimeout)
			if totalDeadline.Before(probeDeadline) {
				probeDeadline = totalDeadline
			}

			peerIP, rtt, isReached, ok := probeTCPHopOnce(ctx, icmpConn, buf, dstIP, ipv6, port, ttl, probeDeadline)
			if !ok {
				continue
			}
			hop.IP = peerIP
			hop.RTTMs = rtt
			if isReached || peerIP == dstIP.String() {
				reached = true
			}
			gotReply = true
			break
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
		} else if !selective && ttl >= 4 {
			consecutiveTimeouts++
			if consecutiveTimeouts >= DefaultTraceConsecutiveTimeoutStop {
				break
			}
		}
		if ctx.Err() != nil || !time.Now().Before(totalDeadline) {
			break
		}
	}

	return hops, reached, nil
}

// checkTCPConnectDone polls a non-blocking TCP connect state by calling Connect again.
// Must NOT call GetsockoptInt(SO_ERROR) beforehand because reading SO_ERROR clears a
// pending ECONNREFUSED and would misclassify RST replies as timeouts.
func checkTCPConnectDone(fd int, remoteSA syscall.Sockaddr) (done bool, reached bool) {
	err := syscall.Connect(fd, remoteSA)
	if err == nil || errors.Is(err, syscall.EISCONN) || errors.Is(err, syscall.ECONNREFUSED) {
		return true, true
	}
	if errors.Is(err, syscall.EALREADY) || errors.Is(err, syscall.EINPROGRESS) {
		return false, false
	}
	return true, false
}

func probeTCPHopOnce(ctx context.Context, icmpConn net.PacketConn, buf []byte, dstIP net.IP, ipv6 bool, port, ttl int, probeDeadline time.Time) (peerIP string, rtt float64, reached bool, ok bool) {
	domain := syscall.AF_INET
	if ipv6 {
		domain = syscall.AF_INET6
	}
	fd, err := syscall.Socket(domain, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		return "", 0, false, false
	}
	defer syscall.Close(fd)

	if err := syscall.SetNonblock(fd, true); err != nil {
		return "", 0, false, false
	}
	syscall.CloseOnExec(fd)

	_ = syscall.SetsockoptLinger(fd, syscall.SOL_SOCKET, syscall.SO_LINGER, &syscall.Linger{Onoff: 1, Linger: 0})

	if ipv6 {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, ttl); err != nil {
			return "", 0, false, false
		}
	} else {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TTL, ttl); err != nil {
			return "", 0, false, false
		}
	}

	var localSA syscall.Sockaddr
	var remoteSA syscall.Sockaddr
	if ipv6 {
		ip16 := dstIP.To16()
		if ip16 == nil || dstIP.To4() != nil {
			return "", 0, false, false
		}
		localSA = &syscall.SockaddrInet6{Port: 0}
		r := &syscall.SockaddrInet6{Port: port}
		copy(r.Addr[:], ip16)
		remoteSA = r
	} else {
		ip4 := dstIP.To4()
		if ip4 == nil {
			return "", 0, false, false
		}
		localSA = &syscall.SockaddrInet4{Port: 0}
		r := &syscall.SockaddrInet4{Port: port}
		copy(r.Addr[:], ip4)
		remoteSA = r
	}

	if err := syscall.Bind(fd, localSA); err != nil {
		return "", 0, false, false
	}
	boundSA, err := syscall.Getsockname(fd)
	if err != nil {
		return "", 0, false, false
	}
	var localPort int
	switch sa := boundSA.(type) {
	case *syscall.SockaddrInet4:
		localPort = sa.Port
	case *syscall.SockaddrInet6:
		localPort = sa.Port
	default:
		return "", 0, false, false
	}
	if localPort <= 0 {
		return "", 0, false, false
	}

	start := time.Now()
	err = syscall.Connect(fd, remoteSA)
	if err == nil || errors.Is(err, syscall.ECONNREFUSED) {
		return dstIP.String(), round2(float64(time.Since(start).Microseconds()) / 1000.0), true, true
	}
	if !errors.Is(err, syscall.EINPROGRESS) {
		return "", 0, false, false
	}

	const slice = 25 * time.Millisecond
	for time.Now().Before(probeDeadline) {
		if ctx.Err() != nil {
			return "", 0, false, false
		}
		done, isReached := checkTCPConnectDone(fd, remoteSA)
		if done {
			if isReached {
				return dstIP.String(), round2(float64(time.Since(start).Microseconds()) / 1000.0), true, true
			}
			return "", 0, false, false
		}

		sliceDeadline := time.Now().Add(slice)
		if probeDeadline.Before(sliceDeadline) {
			sliceDeadline = probeDeadline
		}
		_ = icmpConn.SetReadDeadline(sliceDeadline)
		for time.Now().Before(sliceDeadline) {
			if ctx.Err() != nil {
				return "", 0, false, false
			}
			n, peer, rerr := icmpConn.ReadFrom(buf)
			if rerr != nil {
				break
			}
			if !ParseICMPForTCP(ipv6, buf[:n], dstIP, uint16(localPort), uint16(port)) {
				continue
			}
			ip := ""
			if peer != nil {
				ip = peer.String()
				if ipAddr, ok := peer.(*net.IPAddr); ok {
					ip = ipAddr.IP.String()
				}
			}
			return ip, round2(float64(time.Since(start).Microseconds()) / 1000.0), false, true
		}
	}
	return "", 0, false, false
}
