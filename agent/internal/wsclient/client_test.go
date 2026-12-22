package wsclient

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func TestBackoffWithJitterBounds(t *testing.T) {
	expected := []time.Duration{
		1 * time.Second,
		2 * time.Second,
		5 * time.Second,
		15 * time.Second,
		15 * time.Second,
	}
	for attempt, base := range expected {
		lo := time.Duration(float64(base) * 0.69)
		hi := time.Duration(float64(base) * 1.31)
		for i := 0; i < 30; i++ {
			d := BackoffWithJitter(attempt)
			if d < lo || d > hi {
				t.Fatalf("attempt %d: backoff %v out of ±30%% range [%v, %v]", attempt, d, lo, hi)
			}
		}
	}
}

func TestPendingUsageStorePersistenceAndAck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pending-usage.json")
	store, err := NewPendingUsageStore(path)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	b1 := wsproto.UsageMetricsPayload{BatchID: "b-1", WindowFrom: 1, WindowTo: 16}
	b2 := wsproto.UsageMetricsPayload{BatchID: "b-2", WindowFrom: 16, WindowTo: 31}
	if err := store.Add(b1); err != nil {
		t.Fatalf("add b1: %v", err)
	}
	if err := store.Add(b2); err != nil {
		t.Fatalf("add b2: %v", err)
	}

	// Reload from disk to simulate Agent restart.
	reloaded, err := NewPendingUsageStore(path)
	if err != nil {
		t.Fatalf("reload store: %v", err)
	}
	if reloaded.Len() != 2 {
		t.Fatalf("expected 2 pending batches after reload, got %d", reloaded.Len())
	}
	removed, err := reloaded.Ack("b-1")
	if err != nil || !removed {
		t.Fatalf("ack b-1 failed: removed=%v err=%v", removed, err)
	}
	if reloaded.Len() != 1 || reloaded.List()[0].BatchID != "b-2" {
		t.Fatalf("unexpected remaining batches: %+v", reloaded.List())
	}
}

func TestClientWSSAuthDedupAndUsageAckReplay(t *testing.T) {
	var authOK atomic.Bool
	var cfOK atomic.Bool
	var receivedUsage atomic.Int32
	var rpcCalls atomic.Int32
	gotReply := make(chan wsproto.Frame, 2)
	usageCh := make(chan wsproto.UsageMetricsPayload, 4)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer test-secret-token" {
			authOK.Store(true)
		}
		if r.Header.Get("CF-Access-Client-Id") == "cf-id" && r.Header.Get("CF-Access-Client-Secret") == "cf-sec" {
			cfOK.Store(true)
		}
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "done")

		ctx := r.Context()
		// Send same RPC request_id twice to test 512-slot dedup ring.
		reqFrame, _ := wsproto.NewFrame(wsproto.TypeNetPing, "req-dup-1", 1, wsproto.NetPingRequest{Target: "1.1.1.1", Mode: "tcping"})
		raw, _ := wsproto.MarshalFrame(reqFrame)
		_ = conn.Write(ctx, websocket.MessageText, raw)
		_ = conn.Write(ctx, websocket.MessageText, raw)

		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			f, err := wsproto.UnmarshalFrame(data)
			if err != nil {
				continue
			}
			switch f.Type {
			case wsproto.TypeNetPing:
				gotReply <- f
			case wsproto.TypeMetricsUsage:
				var u wsproto.UsageMetricsPayload
				_ = f.DecodePayload(&u)
				receivedUsage.Add(1)
				usageCh <- u
				ack, _ := wsproto.NewFrame(wsproto.TypeMetricsUsageAck, "", 2, wsproto.UsageAckPayload{
					BatchID: u.BatchID,
					OK:      true,
				})
				ackRaw, _ := wsproto.MarshalFrame(ack)
				_ = conn.Write(ctx, websocket.MessageText, ackRaw)
			}
		}
	}))
	defer srv.Close()

	pendingPath := filepath.Join(t.TempDir(), "pending-usage.json")
	// Seed a pending batch before connecting to verify automatic replay on connect.
	preStore, err := NewPendingUsageStore(pendingPath)
	if err != nil {
		t.Fatalf("preStore: %v", err)
	}
	if err := preStore.Add(wsproto.UsageMetricsPayload{
		BatchID: "offline-batch-1",
		Records: []wsproto.UsageDeltaRecord{{UserID: "u1", InboundID: "inb1", DownloadBytes: 1024}},
	}); err != nil {
		t.Fatalf("seed pending: %v", err)
	}

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	client := New(Config{
		Endpoint:         wsURL,
		BearerToken:      "test-secret-token",
		CFAccessClientID: "cf-id",
		CFAccessSecret:   "cf-sec",
		AllowInsecureWS:  true,
		ReadTimeout:      5 * time.Second,
		PingInterval:     2 * time.Second,
		PendingUsagePath: pendingPath,
	})
	client.RegisterHandler(wsproto.TypeNetPing, func(ctx context.Context, frame wsproto.Frame) (*wsproto.Frame, error) {
		rpcCalls.Add(1)
		reply, err := wsproto.NewReply(frame.Type, frame.RequestID, 0, wsproto.NetPingResponse{Target: "1.1.1.1", OK: true, AvgRTTMs: 12.5})
		return &reply, err
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- client.Run(ctx) }()

	select {
	case rep := <-gotReply:
		if rep.RequestID != "req-dup-1" {
			t.Fatalf("unexpected reply request_id: %s", rep.RequestID)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for RPC reply")
	}

	select {
	case u := <-usageCh:
		if u.BatchID != "offline-batch-1" {
			t.Fatalf("expected replayed batch offline-batch-1, got %s", u.BatchID)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for replayed pending usage")
	}

	// Wait briefly for ack to prune pending-usage.json.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if client.PendingUsage().Len() == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if client.PendingUsage().Len() != 0 {
		t.Fatalf("expected pending usage to be pruned after ack, got %d", client.PendingUsage().Len())
	}
	if rpcCalls.Load() != 1 {
		t.Fatalf("expected dedup ring to invoke handler once, got %d", rpcCalls.Load())
	}
	if !authOK.Load() || !cfOK.Load() {
		t.Fatalf("expected Bearer and CF-Access headers to be sent: auth=%v cf=%v", authOK.Load(), cfOK.Load())
	}

	cancel()
	<-done
}

func TestClientIdleKeepaliveSurvivesReadTimeout(t *testing.T) {
	var connects atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connects.Add(1)
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "done")
		// Keep reading so coder/websocket responds to client Ping frames,
		// without sending any data frames back to the agent.
		for {
			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	client := New(Config{
		Endpoint:         wsURL,
		BearerToken:      "idle-tok",
		AllowInsecureWS:  true,
		ReadTimeout:      200 * time.Millisecond,
		PingInterval:     80 * time.Millisecond,
		PendingUsagePath: filepath.Join(t.TempDir(), "pending-usage.json"),
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- client.Run(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !client.IsConnected() {
		time.Sleep(10 * time.Millisecond)
	}
	if !client.IsConnected() {
		t.Fatal("agent failed to connect")
	}

	// Wait longer than ReadTimeout without any inbound data frames.
	time.Sleep(450 * time.Millisecond)
	if !client.IsConnected() {
		t.Fatal("expected idle agent connection to remain connected via Ping/Pong")
	}
	if connects.Load() != 1 {
		t.Fatalf("expected single persistent connection without reconnect flap, got %d", connects.Load())
	}

	cancel()
	<-done
}

func TestWSSEnforcementAndCustomCACertVerification(t *testing.T) {
	// 1. Plain ws:// must be rejected by default when AllowInsecureWS is false.
	if err := ValidateEndpoint("ws://127.0.0.1:8080/api/agent/ws", false); err == nil {
		t.Fatal("expected plain ws:// to be rejected by default")
	}
	if err := ValidateEndpoint("ws://127.0.0.1:8080/api/agent/ws", true); err != nil {
		t.Fatalf("expected plain ws:// allowed when opted in, got: %v", err)
	}
	if err := ValidateEndpoint("wss://panel.example.com/api/agent/ws", false); err != nil {
		t.Fatalf("expected wss:// allowed by default, got: %v", err)
	}

	plainClient := New(Config{
		Endpoint:    "ws://127.0.0.1:8080/api/agent/ws",
		BearerToken: "tok",
	})
	if err := plainClient.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "rejected by default") {
		t.Fatalf("expected Client.Run to reject plain ws:// by default, got: %v", err)
	}

	// 2. Real TLS wss:// server with custom CA cert verified via CACertPath (InsecureSkipVerify=false).
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "done")
		for {
			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	caPath := filepath.Join(t.TempDir(), "panel-ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatalf("write ca pem: %v", err)
	}

	wssURL := "wss" + strings.TrimPrefix(srv.URL, "https") + "/api/agent/ws"

	// 2a. Connecting without CACertPath and without InsecureSkipVerify must fail TLS verification.
	untrusted := New(Config{
		Endpoint:         wssURL,
		BearerToken:      "tok",
		PendingUsagePath: filepath.Join(t.TempDir(), "p1.json"),
	})
	if _, err := untrusted.dialAndServe(context.Background()); err == nil {
		t.Fatal("expected untrusted self-signed wss:// server to fail TLS verification")
	}

	// 2b. Connecting WITH CACertPath and InsecureSkipVerify=false must succeed over verified TLS!
	verified := New(Config{
		Endpoint:           wssURL,
		BearerToken:        "tok",
		CACertPath:         caPath,
		TLSServerName:      "example.com", // matches httptest.NewTLSServer default SAN
		InsecureSkipVerify: false,
		ReadTimeout:        3 * time.Second,
		PingInterval:       1 * time.Second,
		PendingUsagePath:   filepath.Join(t.TempDir(), "p2.json"),
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- verified.Run(ctx) }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !verified.IsConnected() {
		time.Sleep(15 * time.Millisecond)
	}
	if !verified.IsConnected() {
		t.Fatal("expected verified wss:// client with CACertPath to connect cleanly")
	}
	cancel()
	<-done

	// 2c. Connecting with wrong TLSServerName must fail verification even with valid CACertPath.
	wrongSNI := New(Config{
		Endpoint:         wssURL,
		BearerToken:      "tok",
		CACertPath:       caPath,
		TLSServerName:    "wrong-host.invalid",
		PendingUsagePath: filepath.Join(t.TempDir(), "p3.json"),
	})
	if _, err := wrongSNI.dialAndServe(context.Background()); err == nil {
		t.Fatal("expected mismatched TLSServerName to fail TLS verification")
	}
}
