//go:build !unix

package diag

import "net"

func setPacketTTL(_ net.PacketConn, _ bool, _ int) error {
	return nil
}
