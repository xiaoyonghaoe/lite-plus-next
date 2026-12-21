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
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// SRSMatcher evaluates domain and IP matchers decoded from a sing-box .srs binary or JSON rule-set.
type SRSMatcher struct {
	Domains        map[string]struct{}
	DomainSuffixes []string
	DomainKeywords []string
	DomainRegexps  []*regexp.Regexp
	IPPrefixes     []netip.Prefix
}

type cachedSRS struct {
	matcher   *SRSMatcher
	sha256    string
	expiresAt time.Time
}

// MatchDomain reports whether domain matches any domain/suffix/keyword/regexp rule in this rule-set.
func (m *SRSMatcher) MatchDomain(domain string) bool {
	if m == nil || domain == "" {
		return false
	}
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if _, ok := m.Domains[d]; ok {
		return true
	}
	for _, sfx := range m.DomainSuffixes {
		if d == sfx || strings.HasSuffix(d, "."+sfx) {
			return true
		}
	}
	for _, kw := range m.DomainKeywords {
		if strings.Contains(d, kw) {
			return true
		}
	}
	for _, re := range m.DomainRegexps {
		if re.MatchString(d) {
			return true
		}
	}
	return false
}

// MatchIP reports whether addr falls within any CIDR prefix in this rule-set.
func (m *SRSMatcher) MatchIP(addr netip.Addr) bool {
	if m == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range m.IPPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// ParseSRS decodes either:
// 1. sing-box binary rule-set (.srs magic "SRS" + uint8 version + zlib-compressed rule items), or
// 2. sing-box JSON rule-set format ({ "version": 1, "rules": [...] }).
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

// EncodeBinarySRS encodes an SRSMatcher into sing-box v1 binary .srs format (useful for tests and local compilation).
func EncodeBinarySRS(domains, suffixes, keywords, regexps, cidrs []string) ([]byte, error) {
	var body bytes.Buffer
	// rule count = 1
	writeUvarint(&body, 1)
	// rule mode = 0 (default rule)
	body.WriteByte(0)

	if len(domains) > 0 || len(suffixes) > 0 {
		// itemType 0x05 = domain, 0x06 = domain_suffix (simplified canonical encoding supported by our parser)
	}
	if len(domains) > 0 {
		body.WriteByte(srsItemDomain)
		writeStringSlice(&body, domains)
	}
	if len(suffixes) > 0 {
		body.WriteByte(srsItemDomainSuffix)
		writeStringSlice(&body, suffixes)
	}
	if len(keywords) > 0 {
		body.WriteByte(srsItemDomainKeyword)
		writeStringSlice(&body, keywords)
	}
	if len(regexps) > 0 {
		body.WriteByte(srsItemDomainRegex)
		writeStringSlice(&body, regexps)
	}
	if len(cidrs) > 0 {
		body.WriteByte(srsItemIPCIDR)
		writeStringSlice(&body, cidrs)
	}
	body.WriteByte(srsItemFinal)

	var out bytes.Buffer
	out.WriteString("SRS")
	out.WriteByte(1) // version 1
	zw := zlib.NewWriter(&out)
	if _, err := zw.Write(body.Bytes()); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

const (
	srsItemDomain        byte = 0x05
	srsItemDomainSuffix  byte = 0x06
	srsItemDomainKeyword byte = 0x07
	srsItemDomainRegex   byte = 0x08
	srsItemIPCIDR        byte = 0x0A
	srsItemFinal         byte = 0xFF
)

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
	raw, err := io.ReadAll(io.LimitReader(zr, 16*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("zlib read srs: %w", err)
	}

	m := &SRSMatcher{Domains: make(map[string]struct{})}
	r := bytes.NewReader(raw)
	ruleCount, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, fmt.Errorf("read srs rule count: %w", err)
	}
	for i := uint64(0); i < ruleCount; i++ {
		mode, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if mode != 0 {
			// Skip logical rule header if encountered
			continue
		}
		for {
			itemType, err := r.ReadByte()
			if errors.Is(err, io.EOF) || itemType == srsItemFinal {
				break
			}
			if err != nil {
				return nil, err
			}
			switch itemType {
			case srsItemDomain:
				list, err := readStringSlice(r)
				if err != nil {
					return nil, err
				}
				for _, d := range list {
					m.Domains[strings.ToLower(strings.TrimSuffix(d, "."))] = struct{}{}
				}
			case srsItemDomainSuffix:
				list, err := readStringSlice(r)
				if err != nil {
					return nil, err
				}
				for _, d := range list {
					m.DomainSuffixes = append(m.DomainSuffixes, strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(d, "."), ".")))
				}
			case srsItemDomainKeyword:
				list, err := readStringSlice(r)
				if err != nil {
					return nil, err
				}
				for _, kw := range list {
					m.DomainKeywords = append(m.DomainKeywords, strings.ToLower(kw))
				}
			case srsItemDomainRegex:
				list, err := readStringSlice(r)
				if err != nil {
					return nil, err
				}
				for _, expr := range list {
					if re, rerr := regexp.Compile(expr); rerr == nil {
						m.DomainRegexps = append(m.DomainRegexps, re)
					}
				}
			case srsItemIPCIDR:
				list, err := readStringSlice(r)
				if err != nil {
					return nil, err
				}
				for _, c := range list {
					if pfx, perr := netip.ParsePrefix(c); perr == nil {
						m.IPPrefixes = append(m.IPPrefixes, pfx.Masked())
					} else if addr, aerr := netip.ParseAddr(c); aerr == nil {
						addr = addr.Unmap()
						m.IPPrefixes = append(m.IPPrefixes, netip.PrefixFrom(addr, addr.BitLen()))
					}
				}
			default:
				return nil, fmt.Errorf("unsupported srs item type 0x%02x", itemType)
			}
		}
	}
	return m, nil
}

func parseJSONSRS(data []byte) (*SRSMatcher, error) {
	var doc struct {
		Version int `json:"version"`
		Rules   []struct {
			Domain        []string `json:"domain"`
			DomainSuffix  []string `json:"domain_suffix"`
			DomainKeyword []string `json:"domain_keyword"`
			DomainRegex   []string `json:"domain_regex"`
			IPCIDR        []string `json:"ip_cidr"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse json srs: %w", err)
	}
	m := &SRSMatcher{Domains: make(map[string]struct{})}
	for _, rule := range doc.Rules {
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
	}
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
	key := kind + ":" + strings.ToLower(code)
	s.srsCacheMu.Lock()
	defer s.srsCacheMu.Unlock()
	s.srsCache[key] = &cachedSRS{
		matcher:   matcher,
		sha256:    sha,
		expiresAt: s.now().Add(6 * time.Hour),
	}
}

// LoadSRSMatcher loads a geosite/geoip .srs rule-set from cache, remote manifest URL (with SHA256 verification),
// or built-in fallback rules for core codes (private, lan, cn, openai, claude, etc.).
func (s *Service) LoadSRSMatcher(ctx context.Context, kind, code string) (*SRSMatcher, error) {
	code = strings.ToLower(strings.TrimSpace(code))
	key := kind + ":" + code

	s.srsCacheMu.RLock()
	cached, ok := s.srsCache[key]
	s.srsCacheMu.RUnlock()
	if ok && cached.expiresAt.After(s.now()) {
		return cached.matcher, nil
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
								return nil, fmt.Errorf("srs sha256 mismatch for %s:%s", kind, code)
							}
						}
						if m, perr := ParseSRS(body); perr == nil {
							s.PutSRSCache(kind, code, m, asset.SHA256)
							return m, nil
						}
					}
				}
			}
		}
	}

	// Fallback built-in matcher so offline route testing works out of the box for common sets.
	m := builtinFallbackMatcher(kind, code)
	if m != nil {
		s.PutSRSCache(kind, code, m, "")
		return m, nil
	}
	return &SRSMatcher{Domains: map[string]struct{}{}}, nil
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
