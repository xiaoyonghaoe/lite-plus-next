package ws

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func setupHubTest(t *testing.T) (*Hub, *httptest.Server, string, string) {
	t.Helper()
	ctx := context.Background()
	store, err := db.Open(ctx, filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	kr, err := crypto.NewKeyRing(bytes.Repeat([]byte{0x42}, crypto.MasterKeyLen))
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	rawToken := "test-agent-bearer-token-123456"
	tokenHash, err := kr.HMACToken(crypto.PurposeAgentTokenHMAC, rawToken)
	if err != nil {
		t.Fatalf("hmac token: %v", err)
	}
	nowStr := db.FormatUTC(db.NowUTC())
	nodeUUID := "node-ws-test-1"
	if _, err := store.DB.ExecContext(ctx, `
		INSERT INTO servers(uuid, name, token_hash, ipv4, created_at, updated_at)
		VALUES(?, 'ws-test', ?, '203.0.113.10', ?, ?)
	`, nodeUUID, tokenHash, nowStr, nowStr); err != nil {
		t.Fatalf("insert server: %v", err)
	}

	hub := NewHub(store.DB, kr, nil)
	ts := httptest.NewServer(hub)
	t.Cleanup(ts.Close)
	return hub, ts, nodeUUID, rawToken
}

func TestHubLargeFrameReadLimit8MiB(t *testing.T) {
	hub, ts, _, rawToken := setupHubTest(t)

	gotSize := make(chan int, 1)
	hub.RegisterHandler(wsproto.TypeMetricsUsage, func(_ context.Context, _ string, f wsproto.Frame) (*wsproto.Frame, error) {
		var p wsproto.UsageMetricsPayload
		if err := f.DecodePayload(&p); err != nil {
			return nil, err
		}
		gotSize <- len(p.Records)
		ack, _ := wsproto.NewFrame(wsproto.TypeMetricsUsageAck, "", 0, wsproto.UsageAckPayload{
			BatchID: p.BatchID,
			OK:      true,
		})
		return &ack, nil
	})

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + rawToken}},
	})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")
	conn.SetReadLimit(maxWSReadLimit)

	// Build a > 128 KiB metrics.usage payload (well above coder/websocket's 32 KiB default!).
	records := make([]wsproto.UsageDeltaRecord, 0, 1500)
	for i := 0; i < 1500; i++ {
		records = append(records, wsproto.UsageDeltaRecord{
			UserID:        "user-00000000-0000-0000-0000-000000000001",
			InboundID:     "inbound-00000000-0000-0000-0000-000000000001",
			UploadBytes:   123456,
			DownloadBytes: 654321,
		})
	}
	frame, err := wsproto.NewFrame(wsproto.TypeMetricsUsage, "", 1, wsproto.UsageMetricsPayload{
		BatchID: "large-batch-1",
		Records: records,
	})
	if err != nil {
		t.Fatalf("new frame: %v", err)
	}
	raw, err := wsproto.MarshalFrame(frame)
	if err != nil {
		t.Fatalf("marshal frame: %v", err)
	}
	if len(raw) <= 64*1024 {
		t.Fatalf("expected payload > 64 KiB, got %d bytes", len(raw))
	}
	if err := conn.Write(ctx, websocket.MessageText, raw); err != nil {
		t.Fatalf("write large frame: %v", err)
	}

	select {
	case n := <-gotSize:
		if n != 1500 {
			t.Fatalf("expected 1500 usage records, got %d", n)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for Panel Hub to read >64 KiB frame (SetReadLimit regression)")
	}
}

func TestHubOnNodeStateConnectDoesNotDeadlockOnCallRPC(t *testing.T) {
	hub, ts, nodeUUID, rawToken := setupHubTest(t)

	rpcDone := make(chan error, 1)
	hub.OnNodeState(func(ctx context.Context, uuid string, online bool) {
		if !online || uuid != nodeUUID {
			return
		}
		rpcCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		_, err := hub.CallRPC(rpcCtx, uuid, wsproto.TypeAgentConfigApply, wsproto.AgentConfigApplyPayload{
			Revision:          1,
			ReportIntervalSec: 10,
		})
		rpcDone <- err
	})

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + rawToken}},
	})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	// Agent reads incoming RPC from OnNodeState hook and replies immediately.
	go func() {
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
				rep, _ := wsproto.NewReply(f.Type, f.RequestID, 1, wsproto.GenericAckResponse{OK: true})
				raw, _ := wsproto.MarshalFrame(rep)
				_ = conn.Write(ctx, websocket.MessageText, raw)
			}
		}
	}()

	select {
	case err := <-rpcDone:
		if err != nil {
			t.Fatalf("CallRPC inside OnNodeState(online=true) failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("deadlock: CallRPC inside OnNodeState(online=true) timed out")
	}
}
