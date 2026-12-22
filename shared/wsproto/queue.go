package wsproto

import (
	"context"
	"errors"
	"sync"
)

// Priority defines the 4-tier outbound write priority for multiplexed WSS frames.
type Priority int

const (
	PriorityCritical Priority = iota // Critical RPC replies, acks, revoke, SSH temp
	PriorityHigh                     // Control snapshots, instant probes, ping/traceroute
	PriorityNormal                   // Usage metrics, event notifications
	PriorityLow                      // System metrics heartbeats (droppable/coalesced)
)

const priorityLevels = 4

// ErrQueueClosed is returned when pushing to or popping from a closed PriorityQueue.
var ErrQueueClosed = errors.New("wsproto priority queue closed")

var coalescableSnapshotTypes = map[string]struct{}{
	TypeProxyConfigApply:        {},
	TypeFirewallApply:           {},
	TypeProtectionApply:         {},
	TypeProtectionGroupSnapshot: {},
	TypeAgentConfigApply:        {},
}

// DefaultPriority returns the locked priority tier for a given frame type.
func DefaultPriority(frameType string) Priority {
	switch frameType {
	case TypeMetricsUsageAck, TypeProxyUserRevoke, TypeFirewallSSHTemp, TypeProtectionBan:
		return PriorityCritical
	case TypeProxyConfigApply, TypeProxyCertApply, TypeProxyCertCSR, TypeProxyUserSyncQuota,
		TypeProxyUserClearIPs, TypeProxyOutboundProbe, TypeProxyRealityProbe,
		TypeFirewallApply, TypeFirewallSnapshot, TypeProtectionApply, TypeProtectionGroupSnapshot,
		TypeNetPing, TypeNetTraceroute, TypeAgentConfigApply:
		return PriorityHigh
	case TypeMetricsUsage, TypeEventNotify:
		return PriorityNormal
	case TypeMetricsSystem:
		return PriorityLow
	default:
		return PriorityNormal
	}
}

// IsCoalescableSnapshot reports whether newer frames of this type overwrite older unsent frames.
func IsCoalescableSnapshot(frameType string) bool {
	_, ok := coalescableSnapshotTypes[frameType]
	return ok
}

// PriorityQueue is a concurrency-safe 4-tier outbound WSS frame queue with:
//   - strict priority dequeue (Critical > High > Normal > Low)
//   - snapshot coalescing for full-state apply frames
//   - stale metrics.system drop (only keeping the latest pending metrics.system sample)
type PriorityQueue struct {
	mu      sync.Mutex
	notify  chan struct{}
	closed  bool
	maxSize int
	total   int
	queues  [priorityLevels][]Frame
}

// NewPriorityQueue constructs a PriorityQueue with the given total capacity hint.
func NewPriorityQueue(maxSize int) *PriorityQueue {
	if maxSize <= 0 {
		maxSize = 256
	}
	return &PriorityQueue{
		notify:  make(chan struct{}, 1),
		maxSize: maxSize,
	}
}

// Push inserts a frame using DefaultPriority(frame.Type).
func (q *PriorityQueue) Push(f Frame) error {
	return q.PushWithPriority(f, DefaultPriority(f.Type))
}

// PushWithPriority inserts a frame at the specified priority tier.
func (q *PriorityQueue) PushWithPriority(f Frame, prio Priority) error {
	if prio < PriorityCritical {
		prio = PriorityCritical
	}
	if prio > PriorityLow {
		prio = PriorityLow
	}

	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return ErrQueueClosed
	}

	// 1. Low-priority metrics.system always replaces any pending metrics.system sample.
	if f.Type == TypeMetricsSystem {
		list := q.queues[prio]
		for i := range list {
			if list[i].Type == TypeMetricsSystem {
				list[i] = f
				q.signalLocked()
				return nil
			}
		}
	}

	// 2. Coalescable full-state snapshots replace older unsent frames of the same type
	// ONLY for fire-and-forget async pushes (RequestID == ""). Never overwrite a pending
	// synchronous CallRPC frame (RequestID != "") that has a waiting caller.
	if IsCoalescableSnapshot(f.Type) && f.RequestID == "" {
		list := q.queues[prio]
		for i := range list {
			if list[i].Type == f.Type && list[i].RequestID == "" {
				list[i] = f
				q.signalLocked()
				return nil
			}
		}
	}

	// 3. Under backpressure, drop oldest low-priority frames first so high-priority control never blocks.
	if q.total >= q.maxSize {
		if prio == PriorityLow {
			if len(q.queues[PriorityLow]) > 0 {
				q.queues[PriorityLow] = q.queues[PriorityLow][1:]
				q.total--
			} else {
				// Queue is full of higher-priority frames; drop stale low-priority frame.
				return nil
			}
		} else if len(q.queues[PriorityLow]) > 0 {
			q.queues[PriorityLow] = q.queues[PriorityLow][1:]
			q.total--
		}
	}

	q.queues[prio] = append(q.queues[prio], f)
	q.total++
	q.signalLocked()
	return nil
}

// TryPop dequeues the highest-priority pending frame without blocking.
func (q *PriorityQueue) TryPop() (Frame, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.popLocked()
}

// Pop blocks until a frame is available, ctx is cancelled, or the queue is closed.
func (q *PriorityQueue) Pop(ctx context.Context) (Frame, error) {
	for {
		q.mu.Lock()
		if f, ok := q.popLocked(); ok {
			q.mu.Unlock()
			return f, nil
		}
		if q.closed {
			q.mu.Unlock()
			return Frame{}, ErrQueueClosed
		}
		q.mu.Unlock()

		select {
		case <-ctx.Done():
			return Frame{}, ctx.Err()
		case <-q.notify:
		}
	}
}

func (q *PriorityQueue) popLocked() (Frame, bool) {
	for lvl := 0; lvl < priorityLevels; lvl++ {
		if len(q.queues[lvl]) > 0 {
			f := q.queues[lvl][0]
			q.queues[lvl] = q.queues[lvl][1:]
			q.total--
			return f, true
		}
	}
	return Frame{}, false
}

func (q *PriorityQueue) signalLocked() {
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

// Len returns the number of queued frames across all priority tiers.
func (q *PriorityQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.total
}

// Close closes the queue and wakes any blocked Pop callers.
func (q *PriorityQueue) Close() {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.notify)
	}
	q.mu.Unlock()
}
