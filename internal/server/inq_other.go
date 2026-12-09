//go:build !linux

package server

import "net"

// unread cannot be told here: 0.
func unread(net.Conn) int { return 0 }
