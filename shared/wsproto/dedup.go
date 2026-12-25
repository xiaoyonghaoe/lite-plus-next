package wsproto

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
)

// DefaultDedupRingSize is the locked 512-slot request_id deduplication ring capacity (Spec Section 1.3).
const DefaultDedupRingSize = 512

// RequestDedupRing is a fixed-capacity, concurrency-safe O(1) ring buffer
// used by Agent to avoid re-executing retried RPC request_ids across reconnects.
type RequestDedupRing struct {
	mu    sync.Mutex
	cap   int
	slots []string
	index int
	seen  map[string]struct{}
}

// NewRequestDedupRing creates a deduplication ring with the given capacity (defaults to 512).
func NewRequestDedupRing(capacity int) *RequestDedupRing {
	if capacity <= 0 {
		capacity = DefaultDedupRingSize
	}
	return &RequestDedupRing{
		cap:   capacity,
		slots: make([]string, capacity),
		seen:  make(map[string]struct{}, capacity),
	}
}

// Contains reports whether requestID is currently present in the ring.
func (r *RequestDedupRing) Contains(requestID string) bool {
	if requestID == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.seen[requestID]
	return ok
}

// Record inserts requestID into the ring, evicting the oldest entry when full.
func (r *RequestDedupRing) Record(requestID string) {
	if requestID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.recordLocked(requestID)
}

// RecordIfNew atomically checks whether requestID is new and records it if so.
// Returns true if requestID was new and recorded; false if it was already seen.
func (r *RequestDedupRing) RecordIfNew(requestID string) bool {
	if requestID == "" {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.seen[requestID]; exists {
		return false
	}
	r.recordLocked(requestID)
	return true
}

func (r *RequestDedupRing) recordLocked(requestID string) {
	if _, exists := r.seen[requestID]; exists {
		return
	}
	if old := r.slots[r.index]; old != "" {
		delete(r.seen, old)
	}
	r.slots[r.index] = requestID
	r.seen[requestID] = struct{}{}
	r.index = (r.index + 1) % r.cap
}

// Len returns the number of unique request IDs currently tracked in the ring.
func (r *RequestDedupRing) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.seen)
}

// UsageDedupKey returns the locked SHA-256 deduplication key for QuotaLedger:
// SHA256("usage:" + nodeUUID + ":" + batchID + ":" + userID).
func UsageDedupKey(nodeUUID, batchID, userID string) string {
	sum := sha256.Sum256([]byte("usage:" + nodeUUID + ":" + batchID + ":" + userID))
	return hex.EncodeToString(sum[:])
}

// InternalRelayAuthPrefix identifies system-managed internal relay credentials injected into
// landing inbounds for linked outbounds (source_inbound_id). Agent interceptors and Panel
// usage ingestion exempt these identities from user quotas, rate limits, online IP tracking,
// and user traffic/domain stats so relayed traffic is never double-counted or coupled to end users.
const InternalRelayAuthPrefix = "__relay:"

// InternalRelayAuthUser returns the canonical auth_user identifier for a linked outbound's
// dedicated internal relay credential.
func InternalRelayAuthUser(outboundID string) string {
	return InternalRelayAuthPrefix + strings.TrimSpace(outboundID)
}

// IsInternalRelayUser reports whether id represents a system-managed internal relay identity.
func IsInternalRelayUser(id string) bool {
	return strings.HasPrefix(strings.TrimSpace(id), InternalRelayAuthPrefix)
}

// InternalBridgeInboundPrefix identifies agent-internal loopback SOCKS5 bridge inbounds
// used for transparent cross-core routing & chaining (never exposed publicly or billed).
const InternalBridgeInboundPrefix = "__bridge_in_"

// IsInternalBridgeTag reports whether inboundTag is an internal cross-core bridge listener.
func IsInternalBridgeTag(tag string) bool {
	return strings.HasPrefix(strings.TrimSpace(tag), InternalBridgeInboundPrefix)
}
