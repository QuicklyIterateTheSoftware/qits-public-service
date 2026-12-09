package server_test

import (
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
