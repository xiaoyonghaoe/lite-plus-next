package sub

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

// All 25 locked reserved IPv4 & IPv6 CIDR ranges blocked by SSRF defense (Spec Section 2.8.B).
var reservedSSRFPrefixes []netip.Prefix

func init() {
	cidrs := []string{
		// 15 IPv4 reserved/private/CGNAT/link-local/multicast/benchmark/documentation ranges
		"0.0.0.0/8",          // 1. Current network (RFC 1122)
		"10.0.0.0/8",         // 2. Private-Use (RFC 1918)
		"100.64.0.0/10",      // 3. Shared Address Space / CGNAT (RFC 6598)
		"127.0.0.0/8",        // 4. Loopback (RFC 1122)
		"169.254.0.0/16",     // 5. Link-Local / Cloud metadata (RFC 3927)
		"172.16.0.0/12",      // 6. Private-Use (RFC 1918)
		"192.0.0.0/24",       // 7. IETF Protocol Assignments (RFC 6890)
		"192.0.2.0/24",       // 8. TEST-NET-1 (RFC 5737)
		"192.88.99.0/24",     // 9. 6to4 Relay Anycast (RFC 3068)
		"192.168.0.0/16",     // 10. Private-Use (RFC 1918)
		"198.18.0.0/15",      // 11. Benchmarking (RFC 2544)
		"198.51.100.0/24",    // 12. TEST-NET-2 (RFC 5737)
		"203.0.113.0/24",     // 13. TEST-NET-3 (RFC 5737)
		"224.0.0.0/4",        // 14. Multicast (RFC 5771)
		"240.0.0.0/4",        // 15. Reserved / Broadcast 255.255.255.255/32 (RFC 1112)

		// 10 IPv6 reserved/loopback/ULA/link-local/mapped/multicast/documentation ranges
		"::/128",        // 16. Unspecified
		"::1/128",       // 17. Loopback
		"::ffff:0:0/96", // 18. IPv4-mapped IPv6
		"64:ff9b::/96",  // 19. IPv4/IPv6 NAT64 translation (RFC 6052)
		"100::/64",      // 20. Discard-Only (RFC 6666)
		"2001::/32",     // 21. Teredo tunneling (RFC 4380)
		"2001:db8::/32", // 22. Documentation (RFC 3849)
		"fc00::/7",      // 23. Unique Local Address (RFC 4193)
		"fe80::/10",     // 24. Link-Local Unicast (RFC 4291)
		"ff00::/8",      // 25. Multicast (RFC 4291)
	}
	reservedSSRFPrefixes = make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		reservedSSRFPrefixes = append(reservedSSRFPrefixes, netip.MustParsePrefix(c))
	}
}

// ReservedSSRFPrefixCount returns the count of blocked CIDR ranges (25).
func ReservedSSRFPrefixCount() int {
	return len(reservedSSRFPrefixes)
}

// IsBlockedSSRFIP checks whether addr hits any of the 25 reserved IPv4/IPv6 ranges.
func IsBlockedSSRFIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	// Check both raw (catches ::ffff:0:0/96) and unmapped IPv4 form.
	for _, pfx := range reservedSSRFPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	unmapped := addr.Unmap()
	if unmapped != addr {
		for _, pfx := range reservedSSRFPrefixes {
			if pfx.Contains(unmapped) {
				return true
			}
		}
	}
	return false
}

// HostResolver abstracts DNS resolution for SSRF validation (mockable in tests).
type HostResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type netHostResolver struct{}

func (netHostResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

// ValidateUpstreamURL validates scheme (http/https only), host (non-localhost), and every resolved IP
// against all 25 SSRF reserved ranges, returning the validated public IPs.
func ValidateUpstreamURL(ctx context.Context, rawURL string, resolver HostResolver) (*url.URL, []netip.Addr, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, nil, apierr.BadRequest(apierr.CodeSSRFBlocked, "invalid upstream URL: "+err.Error())
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, nil, apierr.BadRequest(apierr.CodeSSRFBlocked,
			fmt.Sprintf("upstream scheme %q is forbidden; only http and https are allowed", u.Scheme)).
			WithAllowedValues("http", "https")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return nil, nil, apierr.BadRequest(apierr.CodeSSRFBlocked, "upstream URL missing host")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return nil, nil, apierr.Forbidden(apierr.CodeSSRFBlocked, fmt.Sprintf("upstream host %q is blocked by SSRF policy", host))
	}

	// Literal IP check
	if addr, err := netip.ParseAddr(host); err == nil {
		if IsBlockedSSRFIP(addr) {
			return nil, nil, apierr.Forbidden(apierr.CodeSSRFBlocked, fmt.Sprintf("upstream IP %s is in a reserved/private SSRF range", addr.String()))
		}
		return u, []netip.Addr{addr.Unmap()}, nil
	}

	if resolver == nil {
		resolver = netHostResolver{}
	}
	addrs, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return nil, nil, apierr.BadRequest(apierr.CodeSSRFBlocked, fmt.Sprintf("failed to resolve upstream host %q", host))
	}
	safeAddrs := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if IsBlockedSSRFIP(addr) {
			return nil, nil, apierr.Forbidden(apierr.CodeSSRFBlocked,
				fmt.Sprintf("upstream host %q resolved to blocked SSRF IP %s", host, addr.String()))
		}
		safeAddrs = append(safeAddrs, addr.Unmap())
	}
	return u, safeAddrs, nil
}

const (
	upstreamTimeout       = 6 * time.Second
	upstreamMaxBodyBytes  = 2 * 1024 * 1024 // 2 MiB
	upstreamMaxRedirects  = 3
	upstreamPosCacheTTL   = 5 * time.Minute
	upstreamNegCacheTTL   = 30 * time.Second
)

type upstreamCacheEntry struct {
	body        []byte
	err         error
	expiresAt   time.Time
	hasStale    bool
	staleBody   []byte
}

type flightCall struct {
	done      chan struct{}
	body      []byte
	usedStale bool
	err       error
}

// UpstreamFetcher fetches remote extra-link subscriptions with full 25-range SSRF defense,
// no-proxy transport, <=3 checked redirects, 6s timeout, 2 MiB cap, singleflight,
// and 5m positive / 30s negative cache with stale-while-error fallback.
type UpstreamFetcher struct {
	resolver   HostResolver
	dialFunc   func(ctx context.Context, network, addr string) (net.Conn, error)
	now        func() time.Time
	posTTL     time.Duration
	negTTL     time.Duration
	maxBody    int64

	mu       sync.Mutex
	cache    map[string]*upstreamCacheEntry
	inflight map[string]*flightCall
}

// NewUpstreamFetcher constructs an SSRF-hardened upstream subscription fetcher.
func NewUpstreamFetcher() *UpstreamFetcher {
	return &UpstreamFetcher{
		resolver: netHostResolver{},
		now:      func() time.Time { return time.Now().UTC() },
		posTTL:   upstreamPosCacheTTL,
		negTTL:   upstreamNegCacheTTL,
		maxBody:  upstreamMaxBodyBytes,
		cache:    make(map[string]*upstreamCacheEntry),
		inflight: make(map[string]*flightCall),
	}
}

// Fetch retrieves rawURL with SSRF checks, singleflight deduplication, caching, and stale fallback.
// Returns (body, usedStale, err).
func (f *UpstreamFetcher) Fetch(ctx context.Context, rawURL string) ([]byte, bool, error) {
	now := f.now()

	f.mu.Lock()
	if ent, ok := f.cache[rawURL]; ok && ent.expiresAt.After(now) {
		if ent.err == nil {
			cp := append([]byte(nil), ent.body...)
			f.mu.Unlock()
			return cp, false, nil
		}
		if ent.hasStale {
			cp := append([]byte(nil), ent.staleBody...)
			err := ent.err
			f.mu.Unlock()
			return cp, true, err
		}
		err := ent.err
		f.mu.Unlock()
		return nil, false, err
	}

	// Singleflight deduplication for concurrent fetches of the same URL.
	if call, running := f.inflight[rawURL]; running {
		f.mu.Unlock()
		select {
		case <-call.done:
			return append([]byte(nil), call.body...), call.usedStale, call.err
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
	call := &flightCall{done: make(chan struct{})}
	f.inflight[rawURL] = call
	f.mu.Unlock()

	body, err := f.doFetchWithSSRF(ctx, rawURL)

	f.mu.Lock()
	delete(f.inflight, rawURL)
	prev := f.cache[rawURL]
	if err == nil {
		f.cache[rawURL] = &upstreamCacheEntry{
			body:      append([]byte(nil), body...),
			expiresAt: f.now().Add(f.posTTL),
			hasStale:  true,
			staleBody: append([]byte(nil), body...),
		}
		call.body = body
		call.err = nil
		close(call.done)
		f.mu.Unlock()
		return body, false, nil
	}

	// Negative cache (30s) preserving any prior stale body for graceful degradation!
	ent := &upstreamCacheEntry{
		err:       err,
		expiresAt: f.now().Add(f.negTTL),
	}
	usedStale := false
	var staleOut []byte
	if prev != nil && prev.hasStale {
		ent.hasStale = true
		ent.staleBody = prev.staleBody
		usedStale = true
		staleOut = append([]byte(nil), prev.staleBody...)
	}
	f.cache[rawURL] = ent
	call.body = staleOut
	call.usedStale = usedStale
	call.err = err
	close(call.done)
	f.mu.Unlock()

	return staleOut, usedStale, err
}

func (f *UpstreamFetcher) doFetchWithSSRF(ctx context.Context, rawURL string) ([]byte, error) {
	fetchCtx, cancel := context.WithTimeout(ctx, upstreamTimeout)
	defer cancel()

	// Pre-validate initial URL before building transport.
	if _, _, err := ValidateUpstreamURL(fetchCtx, rawURL, f.resolver); err != nil {
		return nil, err
	}

	dialer := &net.Dialer{Timeout: 4 * time.Second}
	transport := &http.Transport{
		Proxy: nil, // Strictly NO proxy!
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			// Re-validate host & pin resolved IP right at dial time to prevent DNS rebinding.
			_, safeIPs, verr := ValidateUpstreamURL(dctx, "http://"+net.JoinHostPort(host, port), f.resolver)
			if verr != nil {
				return nil, verr
			}
			targetAddr := net.JoinHostPort(safeIPs[0].String(), port)
			if f.dialFunc != nil {
				return f.dialFunc(dctx, network, targetAddr)
			}
			return dialer.DialContext(dctx, network, targetAddr)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   upstreamTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > upstreamMaxRedirects {
				return apierr.BadRequest(apierr.CodeSSRFBlocked, "upstream exceeded maximum 3 redirects")
			}
			if _, _, err := ValidateUpstreamURL(req.Context(), req.URL.String(), f.resolver); err != nil {
				return err
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Lite-Plus-Next/2.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("upstream subscription returned HTTP %d", resp.StatusCode)
	}
	limit := f.maxBody
	if limit <= 0 {
		limit = upstreamMaxBodyBytes
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, apierr.BadRequest(apierr.CodeValidationFailed, "upstream subscription exceeded 2 MiB size cap")
	}
	return body, nil
}
