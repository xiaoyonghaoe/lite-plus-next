package wsclient

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"

	agentrt "github.com/lite-plus/lite-plus-next/agent/internal/runtime"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const defaultMaxPendingBatches = 1024

// PendingUsageStore persists unacknowledged metrics.usage batches to pending-usage.json
// so zero proxy traffic accounting is lost across network disconnects or Agent restarts.
type PendingUsageStore struct {
	mu         sync.Mutex
	path       string
	maxBatches int
	order      []string
	batches    map[string]wsproto.UsageMetricsPayload
}

// NewPendingUsageStore loads any existing unacknowledged batches from path.
func NewPendingUsageStore(path string) (*PendingUsageStore, error) {
	s := &PendingUsageStore{
		path:       path,
		maxBatches: defaultMaxPendingBatches,
		batches:    make(map[string]wsproto.UsageMetricsPayload),
	}
	if path == "" {
		return s, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("read pending usage store: %w", err)
	}
	if len(raw) == 0 {
		return s, nil
	}
	var list []wsproto.UsageMetricsPayload
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("parse pending usage store: %w", err)
	}
	for _, item := range list {
		if item.BatchID == "" {
			continue
		}
		if _, exists := s.batches[item.BatchID]; !exists {
			s.order = append(s.order, item.BatchID)
		}
		s.batches[item.BatchID] = item
	}
	return s, nil
}

// Add records a usage batch and atomically persists pending-usage.json.
func (s *PendingUsageStore) Add(batch wsproto.UsageMetricsPayload) error {
	if batch.BatchID == "" {
		return fmt.Errorf("usage batch missing batch_id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.batches[batch.BatchID]; !exists {
		if len(s.order) >= s.maxBatches {
			oldest := s.order[0]
			s.order = s.order[1:]
			delete(s.batches, oldest)
		}
		s.order = append(s.order, batch.BatchID)
	}
	s.batches[batch.BatchID] = batch
	return s.persistLocked()
}

// Ack removes an acknowledged batch_id and updates pending-usage.json.
// Returns true if the batch existed and was removed.
func (s *PendingUsageStore) Ack(batchID string) (bool, error) {
	if batchID == "" {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.batches[batchID]; !exists {
		return false, nil
	}
	delete(s.batches, batchID)
	filtered := s.order[:0]
	for _, id := range s.order {
		if id != batchID {
			filtered = append(filtered, id)
		}
	}
	s.order = filtered
	return true, s.persistLocked()
}

// List returns a copy of all pending batches in FIFO order for resend on reconnect.
func (s *PendingUsageStore) List() []wsproto.UsageMetricsPayload {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]wsproto.UsageMetricsPayload, 0, len(s.order))
	for _, id := range s.order {
		if b, ok := s.batches[id]; ok {
			out = append(out, b)
		}
	}
	return out
}

// Len returns the number of unacknowledged usage batches.
func (s *PendingUsageStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.batches)
}

func (s *PendingUsageStore) persistLocked() error {
	if s.path == "" {
		return nil
	}
	list := make([]wsproto.UsageMetricsPayload, 0, len(s.order))
	for _, id := range s.order {
		if b, ok := s.batches[id]; ok {
			list = append(list, b)
		}
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal pending usage: %w", err)
	}
	return agentrt.AtomicWriteFile(s.path, data, 0o600)
}
