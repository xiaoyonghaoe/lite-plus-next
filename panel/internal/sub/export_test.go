package sub

import (
	"context"
	"net"
	"time"
)

// ConfigureFetcherForTest overrides resolver, dialer, and clock during tests.
func ConfigureFetcherForTest(f *UpstreamFetcher, r HostResolver, dial func(ctx context.Context, network, addr string) (net.Conn, error), now func() time.Time) {
	if r != nil {
		f.resolver = r
	}
	if dial != nil {
		f.dialFunc = dial
	}
	if now != nil {
		f.now = now
	}
}
