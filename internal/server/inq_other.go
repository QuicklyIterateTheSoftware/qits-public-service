//go:build !linux

package server

import "net"

// peek tells nothing on this system: only bytes read already count.
func peek(net.Conn, []byte) int { return 0 }
