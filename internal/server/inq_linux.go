package server

import (
	"net"
	"syscall"
	"unsafe"
)

// unread is how many bytes wait in c's socket receive queue (FIONREAD), or
// 0 when that cannot be told.
func unread(c net.Conn) int {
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
		var v int32
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCINQ, uintptr(unsafe.Pointer(&v))); e == 0 {
			n = int(v)
		}
	})
	return n
}
