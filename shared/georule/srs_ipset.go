package georule

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"sort"
	"strings"
)

const (
	srsRuleTypeDefault uint8 = 0
	srsRuleTypeLogical uint8 = 1

	srsItemQueryType             uint8 = 0
	srsItemNetwork               uint8 = 1
	srsItemDomain                uint8 = 2
	srsItemDomainKeyword         uint8 = 3
	srsItemDomainRegex           uint8 = 4
	srsItemSourceIPCIDR          uint8 = 5
	srsItemIPCIDR                uint8 = 6
	srsItemSourcePort            uint8 = 7
	srsItemSourcePortRange       uint8 = 8
	srsItemPort                  uint8 = 9
	srsItemPortRange             uint8 = 10
	srsItemProcessName           uint8 = 11
	srsItemProcessPath           uint8 = 12
	srsItemPackageName           uint8 = 13
	srsItemWIFISSID              uint8 = 14
	srsItemWIFIBSSID             uint8 = 15
	srsItemAdGuardDomain         uint8 = 16
	srsItemProcessPathRegex      uint8 = 17
	srsItemNetworkType           uint8 = 18
	srsItemNetworkIsExpensive    uint8 = 19
	srsItemNetworkIsConstrained  uint8 = 20
	srsItemNetworkInterfaceAddrs uint8 = 21
	srsItemDefaultInterfaceAddr  uint8 = 22
	srsItemFinal                 uint8 = 0xFF
)

// SRSIPRange represents an inclusive [From, To] IP range decoded from a sing-box .srs IPSet.
type SRSIPRange struct {
	From netip.Addr
	To   netip.Addr
}

// SanitizeGeoSetIdent converts a geodata code (e.g. "cn", "lan", "cf-edge") into a safe
// nftables set identifier fragment containing only [a-z0-9_].
func SanitizeGeoSetIdent(code string) string {
	s := strings.ToLower(strings.TrimSpace(code))
	if s == "" {
		return "default"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		case r == '!':
			b.WriteString("not_")
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "default"
	}
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

// ExtractSRSIPSet parses a sing-box binary (.srs v1/v2/v3) or JSON rule-set and extracts
// deduplicated, sorted IPv4 and IPv6 interval elements (CIDR prefixes or inclusive "from-to" ranges)
// suitable for loading directly into nftables interval sets.
func ExtractSRSIPSet(data []byte) (v4 []string, v6 []string, err error) {
	if len(data) == 0 {
		return nil, nil, errors.New("empty srs data")
	}
	var ranges []SRSIPRange
	var prefixes []netip.Prefix

	if len(data) >= 4 && data[0] == 'S' && data[1] == 'R' && data[2] == 'S' {
		ranges, err = extractBinarySRSIPRanges(data)
		if err != nil {
			return nil, nil, err
		}
	} else {
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			prefixes, err = extractJSONSRSIPPrefixes(trimmed)
			if err != nil {
				return nil, nil, err
			}
		} else {
			return nil, nil, errors.New("unrecognized srs format (expected 'SRS' magic or JSON rule-set)")
		}
	}

	v4Set := make(map[string]struct{})
	v6Set := make(map[string]struct{})
	addElem := func(isV6 bool, elem string) {
		if elem == "" {
			return
		}
		if isV6 {
			v6Set[elem] = struct{}{}
		} else {
			v4Set[elem] = struct{}{}
		}
	}

	for _, pfx := range prefixes {
		pfx = pfx.Masked()
		addElem(pfx.Addr().Is6(), pfx.String())
	}
	for _, rg := range ranges {
		from := rg.From.Unmap()
		to := rg.To.Unmap()
		if !from.IsValid() || !to.IsValid() || from.Is4() != to.Is4() || from.Compare(to) > 0 {
			continue
		}
		if pfxs := IPRangeToPrefixes(from, to); len(pfxs) > 0 {
			for _, pfx := range pfxs {
				addElem(pfx.Addr().Is6(), pfx.Masked().String())
			}
		} else {
			addElem(from.Is6(), from.String()+"-"+to.String())
		}
	}

	v4 = make([]string, 0, len(v4Set))
	for s := range v4Set {
		v4 = append(v4, s)
	}
	sort.Strings(v4)

	v6 = make([]string, 0, len(v6Set))
	for s := range v6Set {
		v6 = append(v6, s)
	}
	sort.Strings(v6)
	return v4, v6, nil
}

// IPRangeToPrefixes decomposes an inclusive IPv4/IPv6 [from, to] range into exact minimal CIDR prefixes.
func IPRangeToPrefixes(from, to netip.Addr) []netip.Prefix {
	from = from.Unmap()
	to = to.Unmap()
	if !from.IsValid() || !to.IsValid() || from.Is4() != to.Is4() || from.Compare(to) > 0 {
		return nil
	}
	if from == to {
		return []netip.Prefix{netip.PrefixFrom(from, from.BitLen())}
	}
	if from.Is4() {
		start := binary.BigEndian.Uint32(from.AsSlice())
		end := binary.BigEndian.Uint32(to.AsSlice())
		var out []netip.Prefix
		for {
			tz := bits.TrailingZeros32(start)
			if start == 0 {
				tz = 32
			}
			maxBits := tz
			for maxBits > 0 {
				span := uint64(1) << uint(maxBits)
				if uint64(start)+span-1 <= uint64(end) {
					break
				}
				maxBits--
			}
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], start)
			out = append(out, netip.PrefixFrom(netip.AddrFrom4(b), 32-maxBits))
			next := uint64(start) + (uint64(1) << uint(maxBits))
			if next > uint64(end) {
				break
			}
			start = uint32(next)
		}
		return out
	}
	// IPv6 single-prefix fast path; non-aligned ranges fall back to "from-to" interval syntax in nftables.
	a := from.As16()
	b := to.As16()
	diff := 0
	for i := 0; i < 16; i++ {
		if a[i] != b[i] {
			diff = i*8 + bits.LeadingZeros8(a[i]^b[i])
			break
		}
	}
	cand := netip.PrefixFrom(from, diff).Masked()
	cf, ct := prefixToRange(cand)
	if cf == from && ct == to {
		return []netip.Prefix{cand}
	}
	return nil
}

func prefixToRange(pfx netip.Prefix) (netip.Addr, netip.Addr) {
	pfx = pfx.Masked()
	from := pfx.Addr().Unmap()
	if from.Is4() {
		a := from.As4()
		v := binary.BigEndian.Uint32(a[:])
		hostBits := uint(32 - pfx.Bits())
		var mask uint32
		if hostBits == 32 {
			mask = 0xFFFFFFFF
		} else {
			mask = (uint32(1) << hostBits) - 1
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], v|mask)
		return from, netip.AddrFrom4(b)
	}
	a := from.As16()
	hi := binary.BigEndian.Uint64(a[:8])
	lo := binary.BigEndian.Uint64(a[8:])
	hostBits := 128 - pfx.Bits()
	if hostBits >= 64 {
		lo = ^uint64(0)
		rem := hostBits - 64
		if rem == 64 {
			hi = ^uint64(0)
		} else if rem > 0 {
			hi |= (uint64(1) << uint(rem)) - 1
		}
	} else if hostBits > 0 {
		lo |= (uint64(1) << uint(hostBits)) - 1
	}
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], hi)
	binary.BigEndian.PutUint64(b[8:], lo)
	return from, netip.AddrFrom16(b)
}

func extractBinarySRSIPRanges(data []byte) ([]SRSIPRange, error) {
	if len(data) < 5 {
		return nil, errors.New("truncated srs header")
	}
	version := data[3]
	if version < 1 || version > 3 {
		return nil, fmt.Errorf("unsupported srs version %d", version)
	}
	zr, err := zlib.NewReader(bytes.NewReader(data[4:]))
	if err != nil {
		return nil, fmt.Errorf("zlib open srs: %w", err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(io.LimitReader(zr, 32*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("zlib read srs: %w", err)
	}

	r := bytes.NewReader(raw)
	ruleCount, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, fmt.Errorf("read srs rule count: %w", err)
	}
	if ruleCount > 100_000 {
		return nil, errors.New("srs rule count exceeds limit")
	}
	var out []SRSIPRange
	for i := uint64(0); i < ruleCount; i++ {
		if err := readSRSRuleForIP(r, version, &out, 0); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func readSRSRuleForIP(r *bytes.Reader, version uint8, out *[]SRSIPRange, depth int) error {
	if depth > 16 {
		return errors.New("srs logical rule nesting too deep")
	}
	ruleType, err := r.ReadByte()
	if err != nil {
		return err
	}
	switch ruleType {
	case srsRuleTypeDefault:
		return readSRSDefaultRuleForIP(r, version, out)
	case srsRuleTypeLogical:
		if _, err := r.ReadByte(); err != nil {
			return err
		}
		subCount, err := binary.ReadUvarint(r)
		if err != nil {
			return err
		}
		if subCount > 100_000 {
			return errors.New("srs logical sub-rule count exceeds limit")
		}
		for i := uint64(0); i < subCount; i++ {
			if err := readSRSRuleForIP(r, version, out, depth+1); err != nil {
				return err
			}
		}
		_, _ = r.ReadByte() // invert flag
		return nil
	default:
		return fmt.Errorf("unknown srs rule type %d", ruleType)
	}
}

func readSRSDefaultRuleForIP(r *bytes.Reader, version uint8, out *[]SRSIPRange) error {
	for {
		itemType, err := r.ReadByte()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch itemType {
		case srsItemFinal:
			_, _ = r.ReadByte()
			return nil
		case srsItemQueryType, srsItemSourcePort, srsItemPort:
			if err := skipUint16Slice(r); err != nil {
				return err
			}
		case srsItemNetwork, srsItemDomainKeyword, srsItemDomainRegex, srsItemSourcePortRange, srsItemPortRange,
			srsItemProcessName, srsItemProcessPath, srsItemPackageName, srsItemWIFISSID, srsItemWIFIBSSID, srsItemProcessPathRegex:
			if err := skipStringSlice(r); err != nil {
				return err
			}
		case srsItemDomain, srsItemAdGuardDomain:
			if itemType == srsItemAdGuardDomain && version < 2 {
				return fmt.Errorf("adguard domain requires srs v2+ (got %d)", version)
			}
			if err := skipSuccinctDomainMatcher(r); err != nil {
				return err
			}
		case srsItemSourceIPCIDR:
			if _, err := readSRSIPSet(r); err != nil {
				return err
			}
		case srsItemIPCIDR:
			rgs, err := readSRSIPSet(r)
			if err != nil {
				return err
			}
			*out = append(*out, rgs...)
		case srsItemNetworkType:
			cnt, err := binary.ReadUvarint(r)
			if err != nil {
				return err
			}
			if cnt > 1024 {
				return errors.New("network_type slice too large")
			}
			if _, err := io.CopyN(io.Discard, r, int64(cnt)); err != nil {
				return err
			}
		case srsItemNetworkIsExpensive, srsItemNetworkIsConstrained:
			// presence-only
		case srsItemNetworkInterfaceAddrs:
			cnt, err := binary.ReadUvarint(r)
			if err != nil {
				return err
			}
			for i := uint64(0); i < cnt; i++ {
				if _, err := r.ReadByte(); err != nil {
					return err
				}
				if _, err := readSRSIPSet(r); err != nil {
					return err
				}
			}
		case srsItemDefaultInterfaceAddr:
			if _, err := readSRSIPSet(r); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported srs item type 0x%02x", itemType)
		}
	}
}

func readSRSIPSet(r *bytes.Reader) ([]SRSIPRange, error) {
	ver, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if ver != 1 {
		return nil, fmt.Errorf("unsupported ipset version %d", ver)
	}
	var length uint64
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	if length > 2_000_000 {
		return nil, errors.New("srs ipset range count exceeds limit")
	}
	out := make([]SRSIPRange, 0, length)
	for i := uint64(0); i < length; i++ {
		from, err := readSRSIPBytes(r)
		if err != nil {
			return nil, err
		}
		to, err := readSRSIPBytes(r)
		if err != nil {
			return nil, err
		}
		out = append(out, SRSIPRange{From: from, To: to})
	}
	return out, nil
}

func readSRSIPBytes(r *bytes.Reader) (netip.Addr, error) {
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return netip.Addr{}, err
	}
	if n != 4 && n != 16 {
		return netip.Addr{}, fmt.Errorf("invalid ip byte length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return netip.Addr{}, err
	}
	addr, ok := netip.AddrFromSlice(buf)
	if !ok {
		return netip.Addr{}, errors.New("invalid ip bytes")
	}
	return addr.Unmap(), nil
}

func skipSuccinctDomainMatcher(r *bytes.Reader) error {
	if _, err := r.ReadByte(); err != nil {
		return err
	}
	if err := skipUint64Slice(r); err != nil {
		return err
	}
	if err := skipUint64Slice(r); err != nil {
		return err
	}
	labelLen, err := binary.ReadUvarint(r)
	if err != nil {
		return err
	}
	if labelLen > 32*1024*1024 {
		return errors.New("domain matcher labels length exceeds limit")
	}
	_, err = io.CopyN(io.Discard, r, int64(labelLen))
	return err
}

func skipStringSlice(r *bytes.Reader) error {
	cnt, err := binary.ReadUvarint(r)
	if err != nil {
		return err
	}
	if cnt > 1_000_000 {
		return errors.New("srs slice length exceeds limit")
	}
	for i := uint64(0); i < cnt; i++ {
		slen, err := binary.ReadUvarint(r)
		if err != nil {
			return err
		}
		if slen > 65536 {
			return errors.New("srs string length exceeds limit")
		}
		if _, err := io.CopyN(io.Discard, r, int64(slen)); err != nil {
			return err
		}
	}
	return nil
}

func skipUint16Slice(r *bytes.Reader) error {
	cnt, err := binary.ReadUvarint(r)
	if err != nil {
		return err
	}
	if cnt > 1_000_000 {
		return errors.New("srs uint16 slice length exceeds limit")
	}
	_, err = io.CopyN(io.Discard, r, int64(cnt)*2)
	return err
}

func skipUint64Slice(r *bytes.Reader) error {
	cnt, err := binary.ReadUvarint(r)
	if err != nil {
		return err
	}
	if cnt > 2_000_000 {
		return errors.New("srs uint64 slice length exceeds limit")
	}
	_, err = io.CopyN(io.Discard, r, int64(cnt)*8)
	return err
}

type jsonSRSIPRule struct {
	IPCIDR []string        `json:"ip_cidr"`
	Rules  []jsonSRSIPRule `json:"rules"`
}

func extractJSONSRSIPPrefixes(data []byte) ([]netip.Prefix, error) {
	var doc struct {
		Rules []jsonSRSIPRule `json:"rules"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse json srs: %w", err)
	}
	var out []netip.Prefix
	var walk func(rules []jsonSRSIPRule)
	walk = func(rules []jsonSRSIPRule) {
		for _, r := range rules {
			for _, raw := range r.IPCIDR {
				if pfx, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
					out = append(out, pfx.Masked())
				} else if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
					addr = addr.Unmap()
					out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
				}
			}
			if len(r.Rules) > 0 {
				walk(r.Rules)
			}
		}
	}
	walk(doc.Rules)
	return out, nil
}
