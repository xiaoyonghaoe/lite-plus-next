//go:build linux

package protection

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

type linuxBackend struct{}

// NewPlatformBackend returns the Linux nftables backend for table inet liteplus_protection.
func NewPlatformBackend() Backend {
	return &linuxBackend{}
}

func (b *linuxBackend) ApplyNFT(ctx context.Context, script string) error {
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft protection apply failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (b *linuxBackend) ExecNFT(ctx context.Context, args []string) error {
	cmd := exec.CommandContext(ctx, "nft", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft %v failed: %w: %s", args, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (b *linuxBackend) Available() bool {
	_, err := exec.LookPath("nft")
	return err == nil
}
