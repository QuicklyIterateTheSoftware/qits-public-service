// Package memlimit reads the container's memory limit from its cgroup and
// sets the Go heap's soft limit below it, so the collector works harder
// before the kernel kills the process.
package memlimit

import (
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// Files are where the limit is read: cgroup v2, then v1.
var Files = []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"}

// ErrNone says no cgroup memory limit is set: the process runs outside a
// container with a memory limit (a workstation).
var ErrNone = errors.New("no cgroup memory limit")

// Read returns the cgroup memory limit in bytes from the first of files
// that exists.
func Read(files []string) (int64, error) {
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, err
		}
		v := strings.TrimSpace(string(raw))
		if v == "max" {
			return 0, ErrNone
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("%s: %q is no memory limit", f, v)
		}
		// cgroup v1 writes a huge number for "no limit".
		if n >= 1<<62 {
			return 0, ErrNone
		}
		return n, nil
	}
	return 0, ErrNone
}

// Soft is share percent of limit.
func Soft(limit int64, share int) int64 { return limit / 100 * int64(share) }

// Apply sets the Go soft memory limit to share percent of limit and
// returns it. It replaces any GOMEMLIMIT: the limit follows the container.
func Apply(limit int64, share int) int64 {
	soft := Soft(limit, share)
	debug.SetMemoryLimit(soft)
	return soft
}
