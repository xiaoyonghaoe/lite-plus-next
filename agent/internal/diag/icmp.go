package diag

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
)

const (
	icmpv4EchoRequest = 8
	icmpv4EchoReply   = 0
	icmpv4TimeExceed  = 11

	icmpv6EchoRequest = 128
	icmpv6EchoReply   = 129
	icmpv6TimeExceed  = 3
)

// BuildICMPEcho constructs an ICMPv4 or ICMPv6 Echo Request packet with RFC 1071 checksum.
func BuildICMPEcho(ipv6 bool, id, seq uint16, payload []byte) []byte {
	pkt := make([]byte, 8+len(payload))
	if ipv6 {
		pkt[0] = icmpv6EchoRequest
	} else {
		pkt[0] = icmpv4EchoRequest
	}
	pkt[1] = 0 // code
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], seq)
	copy(pkt[8:], payload)
	if !ipv6 {
		csum := icmpChecksum(pkt)
		binary.BigEndian.PutUint16(pkt[2:4], csum)
	}
	return pkt
}

// ParseICMPReply inspects an incoming raw ICMPv4/ICMPv6 packet and classifies it as
// echo reply ("reply"), time exceeded ("time_exceeded"), or unmatched ("").
func ParseICMPReply(ipv6 bool, pkt []byte, wantID, wantSeq uint16) (kind string, matched bool) {
	if len(pkt) < 8 {
		return "", false
	}
	// On IPv4 raw sockets on some OSes, the IPv4 header (0x45...) may be included; strip if present.
	if !ipv6 && (pkt[0]>>4) == 4 && len(pkt) >= 28 {
		ihl := int(pkt[0]&0x0f) * 4
		if ihl >= 20 && len(pkt) >= ihl+8 {
			pkt = pkt[ihl:]
		}
	}

	msgType := pkt[0]
	if ipv6 {
		switch msgType {
		case icmpv6EchoReply:
			id := binary.BigEndian.Uint16(pkt[4:6])
			seq := binary.BigEndian.Uint16(pkt[6:8])
			if (id == wantID || wantID == 0) && seq == wantSeq {
				return "reply", true
			}
		case icmpv6TimeExceed:
			// Embedded IPv6 header (40B) + inner ICMPv6 header (8B) starts at offset 8.
			if len(pkt) < 8+40+8 {
				return "", false
			}
			innerIP := pkt[8:]
			if (innerIP[0]>>4) != 6 || innerIP[6] != 58 {
				return "", false
			}
			inner := pkt[8+40:]
			if inner[0] != icmpv6EchoRequest {
				return "", false
			}
			innerID := binary.BigEndian.Uint16(inner[4:6])
			innerSeq := binary.BigEndian.Uint16(inner[6:8])
			if (wantID == 0 || innerID == wantID) && innerSeq == wantSeq {
				return "time_exceeded", true
			}
			return "", false
		}
		return "", false
	}

	switch msgType {
	case icmpv4EchoReply:
		id := binary.BigEndian.Uint16(pkt[4:6])
		seq := binary.BigEndian.Uint16(pkt[6:8])
		if (id == wantID || wantID == 0) && seq == wantSeq {
			return "reply", true
		}
	case icmpv4TimeExceed:
		// Embedded IPv4 header + inner ICMPv4 header starts at offset 8.
		if len(pkt) < 8+20+8 {
			return "", false
		}
		innerIP := pkt[8:]
		innerIHL := int(innerIP[0]&0x0f) * 4
		if innerIHL < 20 || (innerIP[0]>>4) != 4 || innerIP[9] != 1 || len(pkt) < 8+innerIHL+8 {
			return "", false
		}
		inner := pkt[8+innerIHL:]
		if inner[0] != icmpv4EchoRequest {
			return "", false
		}
		innerID := binary.BigEndian.Uint16(inner[4:6])
		innerSeq := binary.BigEndian.Uint16(inner[6:8])
		if (wantID == 0 || innerID == wantID) && innerSeq == wantSeq {
			return "time_exceeded", true
		}
		return "", false
	}
	return "", false
}

// ParseICMPForTCP checks whether pkt is an ICMPv4/ICMPv6 Time Exceeded message
// whose embedded IP/TCP header matches the given destination IP and TCP ports.
func ParseICMPForTCP(ipv6 bool, pkt []byte, dstIP net.IP, srcPort, dstPort uint16) bool {
	if dstIP == nil || len(pkt) < 8 {
		return false
	}
	// On IPv4 raw sockets on some OSes, the IPv4 header (0x45...) may be included; strip if present.
	if !ipv6 && (pkt[0]>>4) == 4 && len(pkt) >= 28 {
		ihl := int(pkt[0]&0x0f) * 4
		if ihl >= 20 && len(pkt) >= ihl+8 {
			pkt = pkt[ihl:]
		}
	}

	if ipv6 {
		wantIP := dstIP.To16()
		if dstIP.To4() != nil || wantIP == nil {
			return false
		}
		if pkt[0] != icmpv6TimeExceed || len(pkt) < 8+40+8 {
			return false
		}
		innerIP := pkt[8:]
		if (innerIP[0]>>4) != 6 || innerIP[6] != 6 {
			return false
		}
		if !bytes.Equal(innerIP[24:40], wantIP) {
			return false
		}
		innerTCP := pkt[8+40:]
		gotSrc := binary.BigEndian.Uint16(innerTCP[0:2])
		gotDst := binary.BigEndian.Uint16(innerTCP[2:4])
		return gotSrc == srcPort && gotDst == dstPort
	}

	wantIP := dstIP.To4()
	if wantIP == nil {
		return false
	}
	if pkt[0] != icmpv4TimeExceed || len(pkt) < 8+20+8 {
		return false
	}
	innerIP := pkt[8:]
	innerIHL := int(innerIP[0]&0x0f) * 4
	if innerIHL < 20 || (innerIP[0]>>4) != 4 || innerIP[9] != 6 || len(pkt) < 8+innerIHL+8 {
		return false
	}
	if !bytes.Equal(innerIP[16:20], wantIP) {
		return false
	}
	innerTCP := pkt[8+innerIHL:]
	gotSrc := binary.BigEndian.Uint16(innerTCP[0:2])
	gotDst := binary.BigEndian.Uint16(innerTCP[2:4])
	return gotSrc == srcPort && gotDst == dstPort
}

// icmpChecksum computes the standard RFC 1071 one's-complement checksum.
func icmpChecksum(data []byte) uint16 {
	var sum uint32
	n := len(data)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(data[n-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func formatProbeErr(prefix string, err error) string {
	if err == nil {
		return ""
	}
	return fmt.Sprintf("%s: %v", prefix, err)
}
