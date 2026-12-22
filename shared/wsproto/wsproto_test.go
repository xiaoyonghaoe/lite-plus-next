package wsproto

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestFrameRoundTrip(t *testing.T) {
	f, err := NewFrame(TypeMetricsUsageAck, "req-1", 42, UsageAckPayload{
		BatchID: "batch-99",
		OK:      true,
	})
	if err != nil {
		t.Fatalf("new frame: %v", err)
	}
	raw, err := MarshalFrame(f)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	decoded, err := UnmarshalFrame(raw)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.Type != TypeMetricsUsageAck || decoded.RequestID != "req-1" || decoded.Seq != 42 {
		t.Fatalf("unexpected decoded header: %+v", decoded)
	}
	var payload UsageAckPayload
	if err := decoded.DecodePayload(&payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.BatchID != "batch-99" || !payload.OK {
		t.Fatalf("unexpected payload: %+v", payload)
	}
}

func TestPriorityQueueOrderingCoalescingAndStaleDrop(t *testing.T) {
	q := NewPriorityQueue(4)
	defer q.Close()

	// Push low-priority metrics.system twice -> should coalesce to latest sample.
	m1, _ := NewFrame(TypeMetricsSystem, "", 1, SystemMetricsPayload{CPUUsage: 10})
	m2, _ := NewFrame(TypeMetricsSystem, "", 2, SystemMetricsPayload{CPUUsage: 99})
	_ = q.Push(m1)
	_ = q.Push(m2)

	// Push normal usage.
	u1, _ := NewFrame(TypeMetricsUsage, "", 3, UsageMetricsPayload{BatchID: "b1"})
	_ = q.Push(u1)

	// Push high-priority fire-and-forget snapshot twice (RequestID == "") -> should coalesce to revision 2.
	p1, _ := NewFrame(TypeProxyConfigApply, "", 4, ProxyConfigApplyPayload{Revision: 1})
	p2, _ := NewFrame(TypeProxyConfigApply, "", 5, ProxyConfigApplyPayload{Revision: 2})
	_ = q.Push(p1)
	_ = q.Push(p2)

	// Push critical ack.
	a1, _ := NewFrame(TypeMetricsUsageAck, "r3", 6, UsageAckPayload{BatchID: "b1", OK: true})
	_ = q.Push(a1)

	if q.Len() != 4 {
		t.Fatalf("expected 4 coalesced frames, got %d", q.Len())
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	// Order must be: Critical -> High (rev 2) -> Normal -> Low (cpu 99)
	got1, err := q.Pop(ctx)
	if err != nil || got1.Type != TypeMetricsUsageAck {
		t.Fatalf("1st pop expected ack, got %+v err=%v", got1, err)
	}
	got2, err := q.Pop(ctx)
	if err != nil || got2.Type != TypeProxyConfigApply || got2.Seq != 5 {
		t.Fatalf("2nd pop expected coalesced proxy.config.apply seq=5, got %+v err=%v", got2, err)
	}
	var pDec ProxyConfigApplyPayload
	if err := got2.DecodePayload(&pDec); err != nil || pDec.Revision != 2 {
		t.Fatalf("expected coalesced revision 2, got %+v err=%v", pDec, err)
	}
	got3, err := q.Pop(ctx)
	if err != nil || got3.Type != TypeMetricsUsage {
		t.Fatalf("3rd pop expected metrics.usage, got %+v err=%v", got3, err)
	}
	got4, err := q.Pop(ctx)
	if err != nil || got4.Type != TypeMetricsSystem || got4.Seq != 2 {
		t.Fatalf("4th pop expected latest metrics.system seq=2, got %+v err=%v", got4, err)
	}
}

func TestPriorityQueueDoesNotCoalesceRPCFrames(t *testing.T) {
	q := NewPriorityQueue(16)
	defer q.Close()

	// Two concurrent CallRPC frames (non-empty RequestID) of coalescable snapshot type
	// MUST BOTH remain queued so neither caller hangs waiting for an orphaned request_id.
	rpc1, _ := NewFrame(TypeFirewallApply, "rpc-1", 1, FirewallApplyPayload{Revision: 1})
	rpc2, _ := NewFrame(TypeFirewallApply, "rpc-2", 2, FirewallApplyPayload{Revision: 2})
	async1, _ := NewFrame(TypeFirewallApply, "", 3, FirewallApplyPayload{Revision: 3})
	async2, _ := NewFrame(TypeFirewallApply, "", 4, FirewallApplyPayload{Revision: 4})
	rpc3, _ := NewFrame(TypeProtectionApply, "rpc-3", 5, ProtectionApplyPayload{Revision: 1})
	rpc4, _ := NewFrame(TypeProtectionApply, "rpc-4", 6, ProtectionApplyPayload{Revision: 2})

	for _, f := range []Frame{rpc1, rpc2, async1, async2, rpc3, rpc4} {
		if err := q.Push(f); err != nil {
			t.Fatalf("push %s: %v", f.RequestID, err)
		}
	}

	// Expected queue contents: rpc-1, rpc-2, async2 (coalesced async1+async2), rpc-3, rpc-4 -> 5 frames total.
	if q.Len() != 5 {
		t.Fatalf("expected 5 queued frames (RPC frames preserved, async frames coalesced), got %d", q.Len())
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	expected := []struct {
		typ   string
		reqID string
		seq   uint64
	}{
		{TypeFirewallApply, "rpc-1", 1},
		{TypeFirewallApply, "rpc-2", 2},
		{TypeFirewallApply, "", 4},
		{TypeProtectionApply, "rpc-3", 5},
		{TypeProtectionApply, "rpc-4", 6},
	}
	for i, want := range expected {
		got, err := q.Pop(ctx)
		if err != nil {
			t.Fatalf("pop %d failed: %v", i, err)
		}
		if got.Type != want.typ || got.RequestID != want.reqID || got.Seq != want.seq {
			t.Fatalf("pop %d mismatch: got (type=%s req=%q seq=%d), want (type=%s req=%q seq=%d)",
				i, got.Type, got.RequestID, got.Seq, want.typ, want.reqID, want.seq)
		}
	}
}

func TestRequestDedupRingAndUsageDedupKey(t *testing.T) {
	ring := NewRequestDedupRing(DefaultDedupRingSize)
	if !ring.RecordIfNew("req-0") {
		t.Fatalf("expected req-0 to be new")
	}
	if ring.RecordIfNew("req-0") {
		t.Fatalf("expected req-0 duplicate to be rejected")
	}

	// Fill past 512 slots to verify eviction of oldest entry.
	for i := 1; i <= 520; i++ {
		ring.Record(fmt.Sprintf("req-%d", i))
	}
	if ring.Len() != 512 {
		t.Fatalf("expected ring len 512, got %d", ring.Len())
	}
	if ring.Contains("req-0") {
		t.Fatalf("expected req-0 to be evicted after 520 inserts")
	}
	if !ring.Contains("req-520") {
		t.Fatalf("expected req-520 to remain in ring")
	}

	k1 := UsageDedupKey("node-1", "batch-a", "user-1")
	k2 := UsageDedupKey("node-1", "batch-a", "user-1")
	k3 := UsageDedupKey("node-1", "batch-a", "user-2")
	if k1 != k2 || k1 == k3 || len(k1) != 64 {
		t.Fatalf("unexpected usage dedup keys: k1=%s k3=%s", k1, k3)
	}
}
