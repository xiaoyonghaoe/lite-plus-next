package proxy

import (
	"net"
	"testing"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestInterceptorKickUserDisconnectsWithoutBlacklisting(t *testing.T) {
	layout := agentrt.NewLayout(t.TempDir())
	_ = layout.EnsureDirs()
	in := NewInterceptor(layout)
	in.ApplyCredentials([]wsproto.ProxyInboundSpec{
		{
			ID:       "inb-1",
			Tag:      "inb-1",
			Protocol: "vless",
			Credentials: []wsproto.ExplicitCredential{
				{UserID: "u-active", AuthUser: "u-active", QuotaBytes: 1024 * 1024},
			},
		},
	})

	c1, c2 := net.Pipe()
	defer c2.Close()

	wrapped, err := in.InterceptConn(c1, ConnMeta{
		UserID:    "u-active",
		InboundID: "inb-1",
		ClientIP:  "203.0.113.10",
	})
	if err != nil {
		t.Fatalf("InterceptConn active user before kick failed: %v", err)
	}

	// KickUser must close active session WITHOUT blacklisting user in denied.json.
	kicked := in.KickUser("u-active")
	if kicked != 1 {
		t.Fatalf("expected 1 kicked session, got %d", kicked)
	}
	_ = wrapped.Close()

	// Immediate reconnect MUST succeed (NOT denied!).
	c3, c4 := net.Pipe()
	defer c3.Close()
	defer c4.Close()
	wrapped2, err := in.InterceptConn(c3, ConnMeta{
		UserID:    "u-active",
		InboundID: "inb-1",
		ClientIP:  "203.0.113.10",
	})
	if err != nil {
		t.Fatalf("expected active user to reconnect immediately after KickUser, got err=%v", err)
	}
	_ = wrapped2.Close()

	// By contrast, RevokeUser MUST deny subsequent connections.
	in.RevokeUser("u-active")
	c5, c6 := net.Pipe()
	defer c5.Close()
	defer c6.Close()
	if _, err := in.InterceptConn(c5, ConnMeta{UserID: "u-active", InboundID: "inb-1", ClientIP: "203.0.113.10"}); err == nil {
		t.Fatalf("expected RevokeUser to reject subsequent connections")
	}
}
