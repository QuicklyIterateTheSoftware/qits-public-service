package server_test

import (
	"fmt"
	"net"
	"os"
	"runtime/debug"
	"testing"
)

// TestMain gives the tests a soft memory limit, as the service has one
// from its container (package memlimit). The floods here make tens of
// thousands of handshakes; without it the heap's garbage grew to 2.6 GB
// under -race (with it: 0.4 GB), past the 4 GB a test run may use.
//
// The test binary is also the client half of two tests, in a child process
// so the parent's memory is the server's: stallClient when STALL_ADDR is
// set, stallFlood when STALL_FLOOD_ADDR is. Then it runs no test.
func TestMain(m *testing.M) {
	debug.SetMemoryLimit(512 << 20)
	for env, child := range map[string]func(string) error{"STALL_ADDR": stallClient, "STALL_FLOOD_ADDR": stallFlood} {
		if addr := os.Getenv(env); addr != "" {
			if err := child(addr); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			os.Exit(0)
		}
	}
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
