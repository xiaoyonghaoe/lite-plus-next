package proxy

import (
	"net/netip"
	"strings"
)

// multiPartTLDs contains 50+ well-known multi-label public suffixes for accurate eTLD+1 extraction.
var multiPartTLDs = map[string]struct{}{
	"co.uk":         {},
	"org.uk":        {},
	"ac.uk":         {},
	"gov.uk":        {},
	"me.uk":         {},
	"net.uk":        {},
	"ltd.uk":        {},
	"plc.uk":        {},
	"com.cn":        {},
	"net.cn":        {},
	"org.cn":        {},
	"gov.cn":        {},
	"edu.cn":        {},
	"ac.cn":         {},
	"com.hk":        {},
	"org.hk":        {},
	"edu.hk":        {},
	"gov.hk":        {},
	"com.tw":        {},
	"org.tw":        {},
	"edu.tw":        {},
	"gov.tw":        {},
	"net.tw":        {},
	"co.jp":         {},
	"ne.jp":         {},
	"or.jp":         {},
	"ac.jp":         {},
	"go.jp":         {},
	"ed.jp":         {},
	"co.kr":         {},
	"or.kr":         {},
	"ne.kr":         {},
	"go.kr":         {},
	"com.au":        {},
	"net.au":        {},
	"org.au":        {},
	"edu.au":        {},
	"gov.au":        {},
	"co.nz":         {},
	"org.nz":        {},
	"net.nz":        {},
	"com.sg":        {},
	"com.my":        {},
	"com.br":        {},
	"com.mx":        {},
	"com.tr":        {},
	"com.ru":        {},
	"co.in":         {},
	"net.in":        {},
	"org.in":        {},
	"co.id":         {},
	"co.th":         {},
	"co.za":         {},
	"co.il":         {},
	"com.ar":        {},
	"com.ua":        {},
	"com.vn":        {},
	"com.ph":        {},
	"com.pk":        {},
	"com.ng":        {},
	"com.eg":        {},
	"eu.org":        {},
	"github.io":     {},
	"pages.dev":     {},
	"workers.dev":   {},
	"appspot.com":   {},
	"amazonaws.com": {},
}

// NormalizeRootDomain normalizes a hostname or host:port into its eTLD+1 root domain.
// IP addresses are returned as canonical IP strings. Empty/invalid hosts return "".
func NormalizeRootDomain(raw string) string {
	h := strings.TrimSpace(strings.ToLower(raw))
	if h == "" {
		return ""
	}
	// Strip scheme if present.
	if idx := strings.Index(h, "://"); idx >= 0 {
		h = h[idx+3:]
	}
	if idx := strings.IndexByte(h, '/'); idx >= 0 {
		h = h[:idx]
	}
	// Strip brackets / port.
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end > 0 {
			h = h[1:end]
		}
	} else if colon := strings.LastIndexByte(h, ':'); colon > 0 && strings.Count(h, ":") == 1 {
		h = h[:colon]
	}
	h = strings.Trim(h, ".")
	if h == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().String()
	}

	labels := strings.Split(h, ".")
	if len(labels) <= 2 {
		return h
	}
	lastTwo := labels[len(labels)-2] + "." + labels[len(labels)-1]
	if _, ok := multiPartTLDs[lastTwo]; ok {
		if len(labels) >= 3 {
			return labels[len(labels)-3] + "." + lastTwo
		}
		return lastTwo
	}
	return lastTwo
}
