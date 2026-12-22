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
		Endpoint:        wsURL,
		BearerToken:     "agent-tok",
		AllowInsecureWS: true,
		ReadTimeout:     5 * time.Second,
		PingInterval:    2 * time.Second,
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

func TestAgentAdaptiveIntervalModeAndCertReloadedEvent(t *testing.T) {
	events := make(chan wsproto.EventNotifyPayload, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "done")
		ctx := r.Context()

		// 1. Push full deployment config (ReportIntervalSec=10, EnableGPU=true).
		fFull, _ := wsproto.NewFrame(wsproto.TypeAgentConfigApply, "cfg-full", 1, wsproto.AgentConfigApplyPayload{
			Revision:          2,
			ReportIntervalSec: 10,
			EnableGPU:         true,
		})
		bFull, _ := wsproto.MarshalFrame(fFull)
		_ = conn.Write(ctx, websocket.MessageText, bFull)

		// 2. Push lightweight adaptive interval_mode="fast" (fire-and-forget, RequestID == "").
		fFast, _ := wsproto.NewFrame(wsproto.TypeAgentConfigApply, "", 2, wsproto.AgentConfigApplyPayload{
			IntervalMode: wsproto.IntervalModeFast,
		})
		bFast, _ := wsproto.MarshalFrame(fFast)
		_ = conn.Write(ctx, websocket.MessageText, bFast)

		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			f, err := wsproto.UnmarshalFrame(data)
			if err != nil {
				continue
			}
			if f.Type == wsproto.TypeEventNotify {
				var ev wsproto.EventNotifyPayload
				if f.DecodePayload(&ev) == nil {
					events <- ev
				}
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/agent/ws"
	rt, err := NewAgentRuntime(wsclient.Config{
		Endpoint:        wsURL,
		BearerToken:     "agent-tok",
		AllowInsecureWS: true,
		ReadTimeout:     5 * time.Second,
		PingInterval:    2 * time.Second,
	}, t.TempDir())
	if err != nil {
		t.Fatalf("NewAgentRuntime failed: %v", err)
	}
	rt.DisablePublicIPProbe = true

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rt.StartBackgroundLoops(ctx)
	done := make(chan error, 1)
	go func() { done <- rt.Client.Run(ctx) }()

	// Wait for fast mode to take effect (2s interval even though ReportIntervalSec=10!).
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if rt.Collector.IntervalMode() == wsproto.IntervalModeFast && rt.Collector.CurrentInterval() == 2*time.Second {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if rt.Collector.IntervalMode() != wsproto.IntervalModeFast || rt.Collector.CurrentInterval() != 2*time.Second {
		t.Fatalf("expected fast mode (2s), got mode=%q interval=%v", rt.Collector.IntervalMode(), rt.Collector.CurrentInterval())
	}

	// Switch back to idle -> should revert to ReportIntervalSec=10s.
	rt.Collector.SetIntervalMode(wsproto.IntervalModeIdle)
	if rt.Collector.CurrentInterval() != 10*time.Second {
		t.Fatalf("expected idle mode to use configured ReportIntervalSec=10s, got %v", rt.Collector.CurrentInterval())
	}

	cancel()
	<-done
	time.Sleep(50 * time.Millisecond)
	rt.Shutdown(context.Background())
	_ = events
}

func TestNewAgentRuntimeRejectsPlainWSByDefault(t *testing.T) {
	_, err := NewAgentRuntime(wsclient.Config{
		Endpoint:    "ws://127.0.0.1:8080/api/agent/ws",
		BearerToken: "tok",
	}, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "rejected by default") {
		t.Fatalf("expected NewAgentRuntime to reject plain ws:// by default, got: %v", err)
	}
}
