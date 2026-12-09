package server

import (
	"net"
	"syscall"
)

// peek copies the bytes waiting in c's socket receive queue into b without
// taking them (MSG_PEEK), and returns how many; 0 when that cannot be told.
func peek(c net.Conn, b []byte) int {
	if t, ok := c.(*trackedConn); ok {
		c = t.Conn
	}
	sc, ok := c.(syscall.Conn)
	if !ok {
		return 0
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return 0
	}
	n := 0
	_ = rc.Control(func(fd uintptr) {
		if m, _, err := syscall.Recvfrom(int(fd), b, syscall.MSG_PEEK|syscall.MSG_DONTWAIT); err == nil && m > 0 {
			n = m
		}
	})
	return n
}
