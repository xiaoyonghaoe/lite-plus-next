//go:build !linux

package protection

import (
	"context"
	"sync"
)

type stubBackend struct {
	mu         sync.Mutex
	lastScript string
	cmds       [][]string
}

// NewPlatformBackend returns an in-memory stub on non-Linux platforms.
func NewPlatformBackend() Backend {
	return &stubBackend{}
}

func (b *stubBackend) ApplyNFT(_ context.Context, script string) error {
	b.mu.Lock()
	b.lastScript = script
	b.mu.Unlock()
	return nil
}

func (b *stubBackend) ExecNFT(_ context.Context, args []string) error {
	b.mu.Lock()
	b.cmds = append(b.cmds, args)
	b.mu.Unlock()
	return nil
}

func (b *stubBackend) Available() bool { return false }
