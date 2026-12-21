//go:build !linux

package firewall

import (
	"context"
	"runtime"
	"sync"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// StubBackend is a build-tagged non-Linux in-memory firewall backend so darwin/arm64
// and non-Linux builds/tests execute cleanly with CGO_ENABLED=0.
type StubBackend struct {
	mu          sync.Mutex
	LastScript  string
	SSHTempCmds [][]string
	Tampered    bool
}

// NewPlatformBackend returns the non-Linux stub firewall backend.
func NewPlatformBackend() Backend {
	return &StubBackend{}
}

func (s *StubBackend) Detect(_ context.Context) (BackendKind, []string) {
	if runtime.GOOS == "windows" {
		return BackendNetsh, nil
	}
	return BackendStub, nil
}

func (s *StubBackend) ScanHostRules(_ context.Context) ([]wsproto.FirewallRuleSpec, error) {
	return nil, nil
}

func (s *StubBackend) ApplyNFT(_ context.Context, script string) error {
	s.mu.Lock()
	s.LastScript = script
	s.Tampered = false
	s.mu.Unlock()
	return nil
}

func (s *StubBackend) ExecSSHTemp(_ context.Context, cmds [][]string) error {
	s.mu.Lock()
	s.SSHTempCmds = append(s.SSHTempCmds, cmds...)
	s.mu.Unlock()
	return nil
}

func (s *StubBackend) VerifyIntegrity(_ context.Context) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.Tampered, nil
}
