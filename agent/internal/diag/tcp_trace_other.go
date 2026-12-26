//go:build !unix

package diag

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

func runTCPTraceroute(_ context.Context, _ net.IP, _ bool, _, _ int, _ time.Duration, _ time.Time, _ []int) ([]wsproto.TracerouteHop, bool, error) {
	return nil, false, fmt.Errorf("tcp traceroute is only supported on unix platforms")
}
