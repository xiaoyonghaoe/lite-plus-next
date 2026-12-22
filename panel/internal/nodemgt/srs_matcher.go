package nodemgt

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

// SRSIPRange represents an inclusive [From, To] IP range decoded from a sing-box binary IPSet.
type SRSIPRange struct {
	From netip.Addr
	To   netip.Addr
}

// SRSMatcher evaluates domain, IP, and headless rule matchers decoded from an official
// sing-box .srs binary (v1/v2/v3) or JSON rule-set.
type SRSMatcher struct {
	Domains          map[string]struct{}
	DomainSuffixes   []string
	DomainKeywords   []string
	DomainRegexps    []*regexp.Regexp
	IPPrefixes       []netip.Prefix
	IPRanges         []SRSIPRange
	SourceIPPrefixes []netip.Prefix
	SourceIPRanges   []SRSIPRange
	Networks         []string
	Protocols        []string
	Ports            []uint16
	PortRanges       []string
	SourcePorts      []uint16
	SourcePortRanges []string
	Invert           bool
}

// GeoRuleItem represents a single human-readable rule entry extracted from an .srs rule-set.
type GeoRuleItem struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// ExportRuleItems returns a deterministic, human-readable list of all rule entries in the matcher.
func (m *SRSMatcher) ExportRuleItems() []GeoRuleItem {
	if m == nil {
		return nil
	}
	var out []GeoRuleItem

	if len(m.DomainSuffixes) > 0 {
		sfx := make([]string, 0, len(m.DomainSuffixes))
		seen := make(map[string]struct{}, len(m.DomainSuffixes))
		for _, v := range m.DomainSuffixes {
			if _, ok := seen[v]; !ok && v != "" {
				seen[v] = struct{}{}
				sfx = append(sfx, v)
			}
		}
		sort.Strings(sfx)
		for _, v := range sfx {
			out = append(out, GeoRuleItem{Type: "domain", Value: v})
		}
	}

	if len(m.Domains) > 0 {
		doms := make([]string, 0, len(m.Domains))
		for k := range m.Domains {
			if k != "" {
				doms = append(doms, k)
			}
		}
		sort.Strings(doms)
		for _, v := range doms {
			out = append(out, GeoRuleItem{Type: "full", Value: v})
		}
	}

	if len(m.DomainKeywords) > 0 {
		kws := make([]string, 0, len(m.DomainKeywords))
		seen := make(map[string]struct{}, len(m.DomainKeywords))
		for _, v := range m.DomainKeywords {
			if _, ok := seen[v]; !ok && v != "" {
				seen[v] = struct{}{}
				kws = append(kws, v)
			}
		}
		sort.Strings(kws)
		for _, v := range kws {
			out = append(out, GeoRuleItem{Type: "keyword", Value: v})
		}
	}

	if len(m.DomainRegexps) > 0 {
		res := make([]string, 0, len(m.DomainRegexps))
		seen := make(map[string]struct{}, len(m.DomainRegexps))
		for _, re := range m.DomainRegexps {
			if re == nil {
				continue
			}
			v := re.String()
			if _, ok := seen[v]; !ok && v != "" {
				seen[v] = struct{}{}
				res = append(res, v)
			}
		}
		sort.Strings(res)
		for _, v := range res {
			out = append(out, GeoRuleItem{Type: "regexp", Value: v})
		}
	}

	if len(m.IPPrefixes) > 0 || len(m.IPRanges) > 0 {
		seenCIDR := make(map[string]struct{}, len(m.IPPrefixes)+len(m.IPRanges))
		cidrs := make([]string, 0, len(m.IPPrefixes)+len(m.IPRanges))
		ranges := make([]string, 0)
		for _, pfx := range m.IPPrefixes {
			s := pfx.Masked().String()
			if _, ok := seenCIDR[s]; !ok {
				seenCIDR[s] = struct{}{}
				cidrs = append(cidrs, s)
			}
		}
		for _, rg := range m.IPRanges {
			pfxs := ipRangeToPrefixes(rg.From, rg.To)
			if len(pfxs) > 0 {
				for _, pfx := range pfxs {
					s := pfx.Masked().String()
					if _, ok := seenCIDR[s]; !ok {
						seenCIDR[s] = struct{}{}
						cidrs = append(cidrs, s)
					}
				}
			} else if rg.From.IsValid() && rg.To.IsValid() {
				ranges = append(ranges, rg.From.String()+"-"+rg.To.String())
			}
		}
		sort.Strings(cidrs)
		for _, c := range cidrs {
			out = append(out, GeoRuleItem{Type: "ip_cidr", Value: c})
		}
		sort.Strings(ranges)
		for _, r := range ranges {
			out = append(out, GeoRuleItem{Type: "ip_range", Value: r})
		}
	}

	return out
}

type cachedSRS struct {
	matcher   *SRSMatcher
	sha256    string
	source    string
	expiresAt time.Time
}

// MatchDomain reports whether domain matches any domain/suffix/keyword/regexp rule in this rule-set.
func (m *SRSMatcher) MatchDomain(domain string) bool {
	if m == nil || domain == "" {
		return false
	}
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	matched := false
	if _, ok := m.Domains[d]; ok {
		matched = true
	}
	if !matched {
		for _, sfx := range m.DomainSuffixes {
			if d == sfx || strings.HasSuffix(d, "."+sfx) {
				matched = true
				break
			}
		}
	}
	if !matched {
		for _, kw := range m.DomainKeywords {
			if strings.Contains(d, kw) {
				matched = true
				break
			}
		}
	}
	if !matched {
		for _, re := range m.DomainRegexps {
			if re.MatchString(d) {
				matched = true
				break
			}
		}
	}
	if m.Invert {
		return !matched
	}
	return matched
}

// MatchIP reports whether addr falls within any CIDR prefix or IPSet range in this rule-set.
func (m *SRSMatcher) MatchIP(addr netip.Addr) bool {
	if m == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	matched := false
	for _, pfx := range m.IPPrefixes {
		if pfx.Contains(addr) {
			matched = true
			break
		}
	}
	if !matched {
		for _, r := range m.IPRanges {
			if r.From.Is4() == addr.Is4() && addr.Compare(r.From) >= 0 && addr.Compare(r.To) <= 0 {
				matched = true
				break
			}
		}
	}
	if m.Invert {
		return !matched
	}
	return matched
}

// Official sing-box .srs binary rule-set constants (sagernet/sing-box/common/srs).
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
	srsItemAdGuardDomain         uint8 = 16 // v2+
	srsItemProcessPathRegex      uint8 = 17 // v3+
	srsItemNetworkType           uint8 = 18 // v3+
	srsItemNetworkIsExpensive    uint8 = 19 // v3+
	srsItemNetworkIsConstrained  uint8 = 20 // v3+
	srsItemNetworkInterfaceAddrs uint8 = 21 // v3+
	srsItemDefaultInterfaceAddr  uint8 = 22 // v3+
	srsItemFinal                 uint8 = 0xFF

	srsDomainPrefixLabel byte = '\r' // 0x0D in sagernet/sing/common/domain
	srsDomainRootLabel   byte = '\n' // 0x0A in sagernet/sing/common/domain
)

// ParseSRS decodes either:
// 1. Official sing-box binary rule-set (.srs v1/v2/v3: magic "SRS" + uint8 version + zlib-compressed headless rules), or
// 2. sing-box JSON rule-set format ({ "version": 1..3, "rules": [...] }).
func ParseSRS(data []byte) (*SRSMatcher, error) {
	if len(data) == 0 {
		return nil, errors.New("empty srs data")
	}
	if len(data) >= 4 && data[0] == 'S' && data[1] == 'R' && data[2] == 'S' {
		return parseBinarySRS(data)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return parseJSONSRS(trimmed)
	}
	return nil, errors.New("unrecognized srs format (expected 'SRS' magic or JSON rule-set)")
}

// SRSRuleBuilderInput allows tests and callers to encode full official sing-box .srs rules.
type SRSRuleBuilderInput struct {
	Version          uint8
	Domains          []string
	DomainSuffixes   []string
	DomainKeywords   []string
	DomainRegexps    []string
	IPCIDRs          []string
	SourceIPCIDRs    []string
	Networks         []string
	Ports            []uint16
	PortRanges       []string
	SourcePorts      []uint16
	SourcePortRanges []string
	Invert           bool
}

// EncodeOfficialSRS encodes an official sing-box v1/v2/v3 binary .srs rule-set.
func EncodeOfficialSRS(in SRSRuleBuilderInput) ([]byte, error) {
	ver := in.Version
	if ver == 0 {
		ver = 1
	}
	if ver < 1 || ver > 3 {
		return nil, fmt.Errorf("unsupported srs version %d", ver)
	}

	var body bytes.Buffer
	writeUvarint(&body, 1) // 1 headless rule
	body.WriteByte(srsRuleTypeDefault)

	if len(in.Networks) > 0 {
		body.WriteByte(srsItemNetwork)
		writeStringSlice(&body, in.Networks)
	}
	if len(in.Domains) > 0 || len(in.DomainSuffixes) > 0 {
		body.WriteByte(srsItemDomain)
		if err := writeSuccinctDomainMatcher(&body, in.Domains, in.DomainSuffixes); err != nil {
			return nil, err
		}
	}
	if len(in.DomainKeywords) > 0 {
		body.WriteByte(srsItemDomainKeyword)
		writeStringSlice(&body, in.DomainKeywords)
	}
	if len(in.DomainRegexps) > 0 {
		body.WriteByte(srsItemDomainRegex)
		writeStringSlice(&body, in.DomainRegexps)
	}
	if len(in.SourceIPCIDRs) > 0 {
		body.WriteByte(srsItemSourceIPCIDR)
		if err := writeIPSet(&body, in.SourceIPCIDRs); err != nil {
			return nil, err
		}
	}
	if len(in.IPCIDRs) > 0 {
		body.WriteByte(srsItemIPCIDR)
		if err := writeIPSet(&body, in.IPCIDRs); err != nil {
			return nil, err
		}
	}
	if len(in.SourcePorts) > 0 {
		body.WriteByte(srsItemSourcePort)
		writeUint16Slice(&body, in.SourcePorts)
	}
	if len(in.SourcePortRanges) > 0 {
		body.WriteByte(srsItemSourcePortRange)
		writeStringSlice(&body, in.SourcePortRanges)
	}
	if len(in.Ports) > 0 {
		body.WriteByte(srsItemPort)
		writeUint16Slice(&body, in.Ports)
	}
	if len(in.PortRanges) > 0 {
		body.WriteByte(srsItemPortRange)
		writeStringSlice(&body, in.PortRanges)
	}
	body.WriteByte(srsItemFinal)
	if in.Invert {
		body.WriteByte(1)
	} else {
		body.WriteByte(0)
	}

	var out bytes.Buffer
	out.WriteString("SRS")
	out.WriteByte(ver)
	zw := zlib.NewWriter(&out)
	if _, err := zw.Write(body.Bytes()); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// EncodeBinarySRS encodes domain/suffix/keyword/regexp/cidr rules into official sing-box v1 binary .srs format.
func EncodeBinarySRS(domains, suffixes, keywords, regexps, cidrs []string) ([]byte, error) {
	return EncodeOfficialSRS(SRSRuleBuilderInput{
		Version:        1,
		Domains:        domains,
		DomainSuffixes: suffixes,
		DomainKeywords: keywords,
		DomainRegexps:  regexps,
		IPCIDRs:        cidrs,
	})
}

func parseBinarySRS(data []byte) (*SRSMatcher, error) {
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

	m := &SRSMatcher{Domains: make(map[string]struct{})}
	r := bytes.NewReader(raw)
	ruleCount, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, fmt.Errorf("read srs rule count: %w", err)
	}
	if ruleCount > 100_000 {
		return nil, errors.New("srs rule count exceeds limit")
	}
	for i := uint64(0); i < ruleCount; i++ {
		if err := readSRSRule(r, version, m, 0); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func readSRSRule(r *bytes.Reader, version uint8, m *SRSMatcher, depth int) error {
	if depth > 16 {
		return errors.New("srs logical rule nesting too deep")
	}
	ruleType, err := r.ReadByte()
	if err != nil {
		return fmt.Errorf("read srs rule type: %w", err)
	}
	switch ruleType {
	case srsRuleTypeDefault:
		return readSRSDefaultRule(r, version, m)
	case srsRuleTypeLogical:
		// Logical rule: mode (uint8: 0=and, 1=or) + subRuleCount (uvarint) + subRules + invert (uint8)
		if _, err := r.ReadByte(); err != nil {
			return fmt.Errorf("read logical mode: %w", err)
		}
		subCount, err := binary.ReadUvarint(r)
		if err != nil {
			return fmt.Errorf("read logical sub-rule count: %w", err)
		}
		if subCount > 100_000 {
			return errors.New("srs logical sub-rule count exceeds limit")
		}
		for i := uint64(0); i < subCount; i++ {
			if err := readSRSRule(r, version, m, depth+1); err != nil {
				return err
			}
		}
		inv, err := r.ReadByte()
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("read logical invert: %w", err)
		}
		if inv != 0 {
			m.Invert = true
		}
		return nil
	default:
		return fmt.Errorf("unknown srs rule type %d", ruleType)
	}
}

func readSRSDefaultRule(r *bytes.Reader, version uint8, m *SRSMatcher) error {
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
			inv, ierr := r.ReadByte()
			if ierr != nil && !errors.Is(ierr, io.EOF) {
				return fmt.Errorf("read srs invert flag: %w", ierr)
			}
			if inv != 0 {
				m.Invert = true
			}
			return nil

		case srsItemQueryType:
			if _, err := readUint16Slice(r); err != nil {
				return fmt.Errorf("read query_type: %w", err)
			}

		case srsItemNetwork:
			list, err := readStringSlice(r)
			if err != nil {
				return fmt.Errorf("read network: %w", err)
			}
			m.Networks = append(m.Networks, list...)

		case srsItemDomain:
			domains, suffixes, err := readSuccinctDomainMatcher(r)
			if err != nil {
				return fmt.Errorf("read domain matcher: %w", err)
			}
			for _, d := range domains {
				m.Domains[d] = struct{}{}
			}
			m.DomainSuffixes = append(m.DomainSuffixes, suffixes...)

		case srsItemDomainKeyword:
			list, err := readStringSlice(r)
			if err != nil {
				return fmt.Errorf("read domain_keyword: %w", err)
			}
			for _, kw := range list {
				m.DomainKeywords = append(m.DomainKeywords, strings.ToLower(kw))
			}

		case srsItemDomainRegex:
			list, err := readStringSlice(r)
			if err != nil {
				return fmt.Errorf("read domain_regex: %w", err)
			}
			for _, expr := range list {
				if re, rerr := regexp.Compile(expr); rerr == nil {
					m.DomainRegexps = append(m.DomainRegexps, re)
				}
			}

		case srsItemSourceIPCIDR:
			ranges, err := readIPSet(r)
			if err != nil {
				return fmt.Errorf("read source_ip_cidr: %w", err)
			}
			m.SourceIPRanges = append(m.SourceIPRanges, ranges...)
			for _, rg := range ranges {
				m.SourceIPPrefixes = append(m.SourceIPPrefixes, ipRangeToPrefixes(rg.From, rg.To)...)
			}

		case srsItemIPCIDR:
			ranges, err := readIPSet(r)
			if err != nil {
				return fmt.Errorf("read ip_cidr: %w", err)
			}
			m.IPRanges = append(m.IPRanges, ranges...)
			for _, rg := range ranges {
				m.IPPrefixes = append(m.IPPrefixes, ipRangeToPrefixes(rg.From, rg.To)...)
			}

		case srsItemSourcePort:
			ports, err := readUint16Slice(r)
			if err != nil {
				return fmt.Errorf("read source_port: %w", err)
			}
			m.SourcePorts = append(m.SourcePorts, ports...)

		case srsItemSourcePortRange:
			list, err := readStringSlice(r)
			if err != nil {
				return fmt.Errorf("read source_port_range: %w", err)
			}
			m.SourcePortRanges = append(m.SourcePortRanges, list...)

		case srsItemPort:
			ports, err := readUint16Slice(r)
			if err != nil {
				return fmt.Errorf("read port: %w", err)
			}
			m.Ports = append(m.Ports, ports...)

		case srsItemPortRange:
			list, err := readStringSlice(r)
			if err != nil {
				return fmt.Errorf("read port_range: %w", err)
			}
			m.PortRanges = append(m.PortRanges, list...)

		case srsItemProcessName, srsItemProcessPath, srsItemPackageName, srsItemWIFISSID, srsItemWIFIBSSID, srsItemProcessPathRegex:
			if _, err := readStringSlice(r); err != nil {
				return fmt.Errorf("read string slice item 0x%02x: %w", itemType, err)
			}

		case srsItemAdGuardDomain:
			if version < 2 {
				return fmt.Errorf("adguard domain item requires srs version >= 2 (got %d)", version)
			}
			domains, suffixes, err := readSuccinctDomainMatcher(r)
			if err != nil {
				return fmt.Errorf("read adguard domain matcher: %w", err)
			}
			for _, d := range domains {
				m.Domains[d] = struct{}{}
			}
			m.DomainSuffixes = append(m.DomainSuffixes, suffixes...)

		case srsItemNetworkType:
			cnt, err := binary.ReadUvarint(r)
			if err != nil {
				return fmt.Errorf("read network_type len: %w", err)
			}
			if cnt > 1024 {
				return errors.New("network_type slice too large")
			}
			if _, err := io.CopyN(io.Discard, r, int64(cnt)); err != nil {
				return fmt.Errorf("read network_type bytes: %w", err)
			}

		case srsItemNetworkIsExpensive, srsItemNetworkIsConstrained:
			// Presence-only boolean items in sing-box v3.

		case srsItemNetworkInterfaceAddrs:
			cnt, err := binary.ReadUvarint(r)
			if err != nil {
				return fmt.Errorf("read network_interface_address len: %w", err)
			}
			for i := uint64(0); i < cnt; i++ {
				if _, err := r.ReadByte(); err != nil {
					return err
				}
				if _, err := readIPSet(r); err != nil {
					return err
				}
			}

		case srsItemDefaultInterfaceAddr:
			if _, err := readIPSet(r); err != nil {
				return fmt.Errorf("read default_interface_address: %w", err)
			}

		default:
			return fmt.Errorf("unsupported srs item type 0x%02x", itemType)
		}
	}
}

// ============================================================================
// Official sing-box Succinct Domain Matcher (sagernet/sing/common/domain)
// Wire format: version(uint8=1) + leaves([]uint64 BE) + labelBitmap([]uint64 BE) + labels([]byte)
// ============================================================================

func writeSuccinctDomainMatcher(w *bytes.Buffer, domains, suffixes []string) error {
	keySet := make(map[string]struct{}, len(domains)+len(suffixes)*2)
	for _, d := range domains {
		norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if norm == "" {
			continue
		}
		keySet[reverseBytes(norm)] = struct{}{}
	}
	for _, s := range suffixes {
		norm := strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(s), "."), "."))
		if norm == "" {
			continue
		}
		// Match both apex domain ("example.com") and any subdomain ("*.example.com" via ".\r").
		rev := reverseBytes(norm)
		keySet[rev] = struct{}{}
		keySet[rev+"."+string(srsDomainPrefixLabel)] = struct{}{}
	}

	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	leaves, labelBitmap, labels := buildSuccinctTrie(keys)

	w.WriteByte(0) // official sagernet/sing succinctSet version 0
	writeUint64Slice(w, leaves)
	writeUint64Slice(w, labelBitmap)
	writeUvarint(w, uint64(len(labels)))
	w.Write(labels)
	return nil
}

func buildSuccinctTrie(sortedKeys []string) (leaves []uint64, labelBitmap []uint64, labels []byte) {
	if len(sortedKeys) == 0 {
		return nil, []uint64{1}, nil
	}
	type queueItem struct {
		start int
		end   int
		depth int
	}
	queue := []queueItem{{start: 0, end: len(sortedKeys), depth: 0}}
	bmIdx := 0

	setBit := func(arr *[]uint64, idx int) {
		word := idx >> 6
		for len(*arr) <= word {
			*arr = append(*arr, 0)
		}
		(*arr)[word] |= uint64(1) << uint(idx&63)
	}

	for nodeID := 0; nodeID < len(queue); nodeID++ {
		item := queue[nodeID]
		i := item.start
		if i < item.end && len(sortedKeys[i]) == item.depth {
			setBit(&leaves, nodeID)
			i++
		}
		for i < item.end {
			b := sortedKeys[i][item.depth]
			j := i + 1
			for j < item.end && sortedKeys[j][item.depth] == b {
				j++
			}
			labels = append(labels, b)
			// 0-bit in labelBitmap for each outgoing label edge
			bmIdx++
			queue = append(queue, queueItem{start: i, end: j, depth: item.depth + 1})
			i = j
		}
		// 1-bit terminates this node's outgoing label list
		setBit(&labelBitmap, bmIdx)
		bmIdx++
	}
	return leaves, labelBitmap, labels
}

func readSuccinctDomainMatcher(r *bytes.Reader) (domains []string, suffixes []string, err error) {
	ver, err := r.ReadByte()
	if err != nil {
		return nil, nil, err
	}
	if ver != 0 && ver != 1 {
		return nil, nil, fmt.Errorf("unsupported domain matcher version %d", ver)
	}
	leaves, err := readUint64Slice(r)
	if err != nil {
		return nil, nil, fmt.Errorf("read leaves: %w", err)
	}
	labelBitmap, err := readUint64Slice(r)
	if err != nil {
		return nil, nil, fmt.Errorf("read labelBitmap: %w", err)
	}
	labelLen, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, nil, fmt.Errorf("read labels len: %w", err)
	}
	if labelLen > 32*1024*1024 {
		return nil, nil, errors.New("domain matcher labels length exceeds limit")
	}
	labels := make([]byte, labelLen)
	if _, err := io.ReadFull(r, labels); err != nil {
		return nil, nil, fmt.Errorf("read labels: %w", err)
	}

	// Precompute positions of every 1-bit in labelBitmap (node i terminates at onePos[i]).
	var onePos []int
	for wIdx, word := range labelBitmap {
		for word != 0 {
			tz := bits.TrailingZeros64(word)
			onePos = append(onePos, wIdx*64+tz)
			word &= word - 1
		}
	}
	if len(onePos) == 0 {
		return nil, nil, nil
	}

	isLeaf := func(nodeID int) bool {
		word := nodeID >> 6
		if word >= len(leaves) {
			return false
		}
		return (leaves[word] & (uint64(1) << uint(nodeID&63))) != 0
	}

	domainSet := make(map[string]struct{})
	suffixSet := make(map[string]struct{})

	type frame struct {
		nodeID int
		prefix []byte
	}
	stack := []frame{{nodeID: 0, prefix: nil}}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		if isLeaf(cur.nodeID) && len(cur.prefix) > 0 {
			addDecodedDomainKey(cur.prefix, domainSet, suffixSet)
		}
		if cur.nodeID >= len(onePos) {
			continue
		}
		startBM := 0
		if cur.nodeID > 0 {
			startBM = onePos[cur.nodeID-1] + 1
		}
		endBM := onePos[cur.nodeID]
		// Number of 0-bits before startBM is startBM - cur.nodeID.
		labelStart := startBM - cur.nodeID
		labelEnd := endBM - cur.nodeID
		if labelStart < 0 || labelEnd < labelStart || labelEnd > len(labels) {
			return nil, nil, errors.New("corrupt succinct domain trie bitmap")
		}
		for idx := labelEnd - 1; idx >= labelStart; idx-- {
			b := labels[idx]
			nextBuf := make([]byte, len(cur.prefix)+1)
			copy(nextBuf, cur.prefix)
			nextBuf[len(cur.prefix)] = b
			stack = append(stack, frame{
				nodeID: idx + 1,
				prefix: nextBuf,
			})
		}
	}

	// Legacy v1 encoders emit both bare apex ("example.com") and prefix (".example.com\r")
	// for a domain_suffix rule; deduplicate so suffixes aren't also listed as exact domains.
	for s := range suffixSet {
		delete(domainSet, s)
	}

	domains = make([]string, 0, len(domainSet))
	for d := range domainSet {
		domains = append(domains, d)
	}
	suffixes = make([]string, 0, len(suffixSet))
	for s := range suffixSet {
		suffixes = append(suffixes, s)
	}
	return domains, suffixes, nil
}

func addDecodedDomainKey(revKey []byte, domainSet, suffixSet map[string]struct{}) {
	n := len(revKey)
	if n == 0 {
		return
	}
	last := revKey[n-1]
	if last == srsDomainPrefixLabel || last == srsDomainRootLabel || last == 0x01 {
		base := reverseBytes(string(revKey[:n-1]))
		base = strings.ToLower(strings.Trim(base, "."))
		if base != "" {
			suffixSet[base] = struct{}{}
		}
		return
	}
	base := strings.ToLower(reverseBytes(string(revKey)))
	if strings.HasPrefix(base, ".") {
		trimmed := strings.Trim(base, ".")
		if trimmed != "" {
			suffixSet[trimmed] = struct{}{}
		}
		return
	}
	base = strings.TrimSuffix(base, ".")
	if base != "" {
		domainSet[base] = struct{}{}
	}
}

func reverseBytes(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

// ============================================================================
// Official sing-box Binary IPSet (sagernet/sing-box/common/srs/ip_set.go)
// Wire format: version(uint8=1) + length(uint64 BE) + [from([]byte), to([]byte)] * length
// ============================================================================

func writeIPSet(w *bytes.Buffer, cidrs []string) error {
	ranges := make([]SRSIPRange, 0, len(cidrs))
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(raw); err == nil {
			from, to := prefixToRange(pfx.Masked())
			ranges = append(ranges, SRSIPRange{From: from, To: to})
		} else if addr, err := netip.ParseAddr(raw); err == nil {
			addr = addr.Unmap()
			ranges = append(ranges, SRSIPRange{From: addr, To: addr})
		}
	}
	w.WriteByte(1) // IPSet version 1
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(ranges)))
	w.Write(lenBuf[:])
	for _, rg := range ranges {
		fb := rg.From.AsSlice()
		tb := rg.To.AsSlice()
		writeUvarint(w, uint64(len(fb)))
		w.Write(fb)
		writeUvarint(w, uint64(len(tb)))
		w.Write(tb)
	}
	return nil
}

func readIPSet(r *bytes.Reader) ([]SRSIPRange, error) {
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
		from, err := readIPBytes(r)
		if err != nil {
			return nil, err
		}
		to, err := readIPBytes(r)
		if err != nil {
			return nil, err
		}
		out = append(out, SRSIPRange{From: from, To: to})
	}
	return out, nil
}

func readIPBytes(r *bytes.Reader) (netip.Addr, error) {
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

// ipRangeToPrefixes decomposes an inclusive IPv4/IPv6 [from, to] range into exact minimal CIDR prefixes.
func ipRangeToPrefixes(from, to netip.Addr) []netip.Prefix {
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
	// IPv6 single-prefix fast path (most GeoIP entries are single CIDR blocks);
	// non-aligned arbitrary IPv6 ranges are still matched exactly via SRSMatcher.IPRanges.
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

// ============================================================================
// Primitive varbin helpers
// ============================================================================

func writeUvarint(w *bytes.Buffer, v uint64) {
	var buf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(buf[:], v)
	w.Write(buf[:n])
}

func writeStringSlice(w *bytes.Buffer, list []string) {
	writeUvarint(w, uint64(len(list)))
	for _, s := range list {
		writeUvarint(w, uint64(len(s)))
		w.WriteString(s)
	}
}

func writeUint16Slice(w *bytes.Buffer, list []uint16) {
	writeUvarint(w, uint64(len(list)))
	var buf [2]byte
	for _, v := range list {
		binary.BigEndian.PutUint16(buf[:], v)
		w.Write(buf[:])
	}
}

func writeUint64Slice(w *bytes.Buffer, list []uint64) {
	writeUvarint(w, uint64(len(list)))
	var buf [8]byte
	for _, v := range list {
		binary.BigEndian.PutUint64(buf[:], v)
		w.Write(buf[:])
	}
}

func readStringSlice(r *bytes.Reader) ([]string, error) {
	cnt, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, err
	}
	if cnt > 1_000_000 {
		return nil, errors.New("srs slice length exceeds limit")
	}
	out := make([]string, 0, cnt)
	for i := uint64(0); i < cnt; i++ {
		slen, err := binary.ReadUvarint(r)
		if err != nil {
			return nil, err
		}
		if slen > 65536 {
			return nil, errors.New("srs string length exceeds limit")
		}
		buf := make([]byte, slen)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		out = append(out, string(buf))
	}
	return out, nil
}

func readUint16Slice(r *bytes.Reader) ([]uint16, error) {
	cnt, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, err
	}
	if cnt > 1_000_000 {
		return nil, errors.New("srs uint16 slice length exceeds limit")
	}
	out := make([]uint16, 0, cnt)
	for i := uint64(0); i < cnt; i++ {
		var v uint16
		if err := binary.Read(r, binary.BigEndian, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func readUint64Slice(r *bytes.Reader) ([]uint64, error) {
	cnt, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, err
	}
	if cnt > 2_000_000 {
		return nil, errors.New("srs uint64 slice length exceeds limit")
	}
	out := make([]uint64, 0, cnt)
	for i := uint64(0); i < cnt; i++ {
		var v uint64
		if err := binary.Read(r, binary.BigEndian, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

type jsonSRSRule struct {
	Domain          []string      `json:"domain"`
	DomainSuffix    []string      `json:"domain_suffix"`
	DomainKeyword   []string      `json:"domain_keyword"`
	DomainRegex     []string      `json:"domain_regex"`
	IPCIDR          []string      `json:"ip_cidr"`
	SourceIPCIDR    []string      `json:"source_ip_cidr"`
	Network         []string      `json:"network"`
	Protocol        []string      `json:"protocol"`
	Port            []uint16      `json:"port"`
	PortRange       []string      `json:"port_range"`
	SourcePort      []uint16      `json:"source_port"`
	SourcePortRange []string      `json:"source_port_range"`
	Invert          bool          `json:"invert"`
	Rules           []jsonSRSRule `json:"rules"`
}

func parseJSONSRS(data []byte) (*SRSMatcher, error) {
	var doc struct {
		Version int           `json:"version"`
		Rules   []jsonSRSRule `json:"rules"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse json srs: %w", err)
	}
	m := &SRSMatcher{Domains: make(map[string]struct{})}
	var apply func(rules []jsonSRSRule)
	apply = func(rules []jsonSRSRule) {
		for _, rule := range rules {
			for _, d := range rule.Domain {
				m.Domains[strings.ToLower(strings.TrimSuffix(d, "."))] = struct{}{}
			}
			for _, d := range rule.DomainSuffix {
				m.DomainSuffixes = append(m.DomainSuffixes, strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(d, "."), ".")))
			}
			for _, kw := range rule.DomainKeyword {
				m.DomainKeywords = append(m.DomainKeywords, strings.ToLower(kw))
			}
			for _, expr := range rule.DomainRegex {
				if re, err := regexp.Compile(expr); err == nil {
					m.DomainRegexps = append(m.DomainRegexps, re)
				}
			}
			for _, c := range rule.IPCIDR {
				if pfx, err := netip.ParsePrefix(c); err == nil {
					m.IPPrefixes = append(m.IPPrefixes, pfx.Masked())
				} else if addr, err := netip.ParseAddr(c); err == nil {
					addr = addr.Unmap()
					m.IPPrefixes = append(m.IPPrefixes, netip.PrefixFrom(addr, addr.BitLen()))
				}
			}
			for _, c := range rule.SourceIPCIDR {
				if pfx, err := netip.ParsePrefix(c); err == nil {
					m.SourceIPPrefixes = append(m.SourceIPPrefixes, pfx.Masked())
				} else if addr, err := netip.ParseAddr(c); err == nil {
					addr = addr.Unmap()
					m.SourceIPPrefixes = append(m.SourceIPPrefixes, netip.PrefixFrom(addr, addr.BitLen()))
				}
			}
			m.Networks = append(m.Networks, rule.Network...)
			m.Protocols = append(m.Protocols, rule.Protocol...)
			m.Ports = append(m.Ports, rule.Port...)
			m.PortRanges = append(m.PortRanges, rule.PortRange...)
			m.SourcePorts = append(m.SourcePorts, rule.SourcePort...)
			m.SourcePortRanges = append(m.SourcePortRanges, rule.SourcePortRange...)
			if rule.Invert {
				m.Invert = true
			}
			if len(rule.Rules) > 0 {
				apply(rule.Rules)
			}
		}
	}
	apply(doc.Rules)
	return m, nil
}

// ClearSRSCache flushes the 6h in-memory .srs rule-set cache (called when geo-rules manifest updates).
func (s *Service) ClearSRSCache() {
	s.srsCacheMu.Lock()
	defer s.srsCacheMu.Unlock()
	s.srsCache = make(map[string]*cachedSRS)
}

// PutSRSCache stores a pre-compiled matcher in memory for 6 hours (also useful for tests).
func (s *Service) PutSRSCache(kind, code string, matcher *SRSMatcher, sha string) {
	s.putSRSCacheWithSource(kind, code, matcher, sha, "srs")
}

func (s *Service) putSRSCacheWithSource(kind, code string, matcher *SRSMatcher, sha, source string) {
	key := kind + ":" + strings.ToLower(code)
	s.srsCacheMu.Lock()
	defer s.srsCacheMu.Unlock()
	s.srsCache[key] = &cachedSRS{
		matcher:   matcher,
		sha256:    sha,
		source:    source,
		expiresAt: s.now().Add(6 * time.Hour),
	}
}

// LoadSRSMatcher loads a geosite/geoip .srs rule-set from cache, remote manifest URL (with SHA256 verification),
// or built-in fallback rules for core codes (private, lan, cn, openai, claude, etc.).
func (s *Service) LoadSRSMatcher(ctx context.Context, kind, code string) (*SRSMatcher, error) {
	m, _, err := s.LoadSRSMatcherWithSource(ctx, kind, code)
	return m, err
}

// LoadSRSMatcherWithSource returns the parsed matcher along with its provenance ("srs" or "builtin").
func (s *Service) LoadSRSMatcherWithSource(ctx context.Context, kind, code string) (*SRSMatcher, string, error) {
	code = strings.ToLower(strings.TrimSpace(code))
	key := kind + ":" + code

	s.srsCacheMu.RLock()
	cached, ok := s.srsCache[key]
	s.srsCacheMu.RUnlock()
	if ok && cached.expiresAt.After(s.now()) {
		src := cached.source
		if src == "" {
			src = "srs"
		}
		return cached.matcher, src, nil
	}

	// Attempt to fetch from configured geo-rules manifest if available.
	if asset, found := s.findManifestAsset(ctx, kind+"_srs", code); found && asset.URL != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, asset.URL, nil)
		if err == nil {
			resp, err := s.httpClient.Do(req)
			if err == nil {
				defer resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					body, rerr := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
					if rerr == nil {
						if asset.SHA256 != "" {
							sum := sha256.Sum256(body)
							if !strings.EqualFold(hex.EncodeToString(sum[:]), asset.SHA256) {
								return nil, "", fmt.Errorf("srs sha256 mismatch for %s:%s", kind, code)
							}
						}
						if m, perr := ParseSRS(body); perr == nil {
							s.putSRSCacheWithSource(kind, code, m, asset.SHA256, "srs")
							return m, "srs", nil
						}
					}
				}
			}
		}
	}

	// Fallback built-in matcher so offline route testing works out of the box for common sets.
	m := builtinFallbackMatcher(kind, code)
	if m != nil {
		s.putSRSCacheWithSource(kind, code, m, "", "builtin")
		return m, "builtin", nil
	}
	return &SRSMatcher{Domains: map[string]struct{}{}}, "builtin", nil
}

func builtinFallbackMatcher(kind, code string) *SRSMatcher {
	m := &SRSMatcher{Domains: map[string]struct{}{}}
	if kind == "geoip" {
		switch code {
		case "private", "lan":
			for _, c := range []string{
				"10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
				"192.168.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10",
			} {
				if p, err := netip.ParsePrefix(c); err == nil {
					m.IPPrefixes = append(m.IPPrefixes, p)
				}
			}
			return m
		case "telegram":
			for _, c := range []string{"91.108.4.0/22", "91.108.8.0/22", "91.108.56.0/22", "149.154.160.0/20"} {
				if p, err := netip.ParsePrefix(c); err == nil {
					m.IPPrefixes = append(m.IPPrefixes, p)
				}
			}
			return m
		}
		return nil
	}
	switch code {
	case "openai":
		m.DomainSuffixes = []string{"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"}
	case "claude":
		m.DomainSuffixes = []string{"anthropic.com", "claude.ai"}
	case "gemini":
		m.DomainSuffixes = []string{"gemini.google.com", "generativelanguage.googleapis.com", "aistudio.google.com"}
	case "copilot":
		m.DomainSuffixes = []string{"githubcopilot.com", "copilot.microsoft.com"}
	case "ai":
		m.DomainSuffixes = []string{"openai.com", "chatgpt.com", "anthropic.com", "claude.ai", "gemini.google.com", "githubcopilot.com"}
	case "youtube":
		m.DomainSuffixes = []string{"youtube.com", "youtu.be", "googlevideo.com", "ytimg.com"}
	case "netflix":
		m.DomainSuffixes = []string{"netflix.com", "nflxvideo.net", "nflximg.net"}
	case "disney":
		m.DomainSuffixes = []string{"disneyplus.com", "bamgrid.com"}
	case "telegram":
		m.DomainSuffixes = []string{"t.me", "telegram.org", "telegram.me"}
	case "crypto":
		m.DomainSuffixes = []string{"binance.com", "okx.com", "bybit.com", "coinbase.com"}
	case "binance":
		m.DomainSuffixes = []string{"binance.com", "binance.me", "bnbstatic.com"}
	case "okx":
		m.DomainSuffixes = []string{"okx.com", "okex.com"}
	case "cn":
		m.DomainSuffixes = []string{"cn", "baidu.com", "qq.com", "weixin.qq.com", "taobao.com", "jd.com", "bilibili.com", "aliyun.com"}
	case "lan":
		m.DomainSuffixes = []string{"local", "lan", "localhost", "home.arpa"}
	case "advertising":
		m.DomainSuffixes = []string{"doubleclick.net", "googlesyndication.com", "adservice.google.com"}
	default:
		return nil
	}
	return m
}
