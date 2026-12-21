package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lite-plus/lite-plus-next/agent/internal/wsclient"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestAgentRuntimeEndToEndWSSRPCWiring(t *testing.T) {
	replies := make(chan wsproto.Frame, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "done")
		ctx := r.Context()

		// Send 3 representative RPCs: firewall.snapshot, proxy.cert.csr, agent.config.apply.
		reqs := []wsproto.Frame{}
		f1, _ := wsproto.NewFrame(wsproto.TypeFirewallSnapshot, "req-fw-1", 1, nil)
		f2, _ := wsproto.NewFrame(wsproto.TypeProxyCertCSR, "req-csr-2", 2, wsproto.ProxyCertCSRRequest{CertID: "c1", Domains: []string{"edge.example.com"}})
		f3, _ := wsproto.NewFrame(wsproto.TypeAgentConfigApply, "req-cfg-3", 3, wsproto.AgentConfigApplyPayload{Revision: 1, ReportIntervalSec: 10})
		reqs = append(reqs, f1, f2, f3)
		for _, rf := range reqs {
			b, _ := wsproto.MarshalFrame(rf)
			_ = conn.Write(ctx, websocket.MessageText, b)
		}

		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			f, err := wsproto.UnmarshalFrame(data)
			if err != nil {
				continue
			}
			if f.RequestID != "" {
				replies <- f
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/agent/ws"
	rt, err := NewAgentRuntime(wsclient.Config{
		Endpoint:     wsURL,
		BearerToken:  "agent-tok",
		ReadTimeout:  5 * time.Second,
		PingInterval: 2 * time.Second,
	}, t.TempDir())
	if err != nil {
		t.Fatalf("NewAgentRuntime failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- rt.Client.Run(ctx) }()

	got := make(map[string]wsproto.Frame)
	deadline := time.After(4 * time.Second)
	for len(got) < 3 {
		select {
		case rep := <-replies:
			got[rep.RequestID] = rep
		case <-deadline:
			t.Fatalf("timed out waiting for 3 RPC replies, got %d", len(got))
		}
	}

	if got["req-fw-1"].Error != nil || got["req-csr-2"].Error != nil || got["req-cfg-3"].Error != nil {
		t.Fatalf("unexpected RPC errors: %+v", got)
	}
	var csrResp wsproto.ProxyCertCSRResponse
	if err := got["req-csr-2"].DecodePayload(&csrResp); err != nil || !strings.Contains(csrResp.CSRPEM, "CERTIFICATE REQUEST") {
		t.Fatalf("unexpected CSR reply: %+v err=%v", csrResp, err)
	}

	cancel()
	<-done
	rt.Shutdown(context.Background())
}
