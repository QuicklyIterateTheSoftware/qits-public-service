package server_test

import (
	"net"
	"os"
	"runtime/debug"
	"testing"
)

// TestMain gives the tests a soft memory limit, as the service has one
// from its container (package memlimit). The floods here make tens of
// thousands of handshakes; without it the heap's garbage grew to 2.6 GB
// under -race (with it: 0.4 GB), past the 4 GB a test run may use.
func TestMain(m *testing.M) {
	debug.SetMemoryLimit(512 << 20)
	os.Exit(m.Run())
}

// resetOnClose makes a flood's connection c end with a reset instead of a
// FIN (when err is nil). The host's connection tracking then forgets it
// after 10 s instead of 120 s (TIME_WAIT): the suite's floods otherwise
// fill its table (262 144 entries on the workstation) and the kernel drops
// new connections of every other test and process on the host.
func resetOnClose(c net.Conn, err error) {
	if t, ok := c.(*net.TCPConn); ok && err == nil {
		_ = t.SetLinger(0)
	}
}
