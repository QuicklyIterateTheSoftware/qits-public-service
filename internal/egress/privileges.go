package egress

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// UID and GID are the unprivileged user the service runs as after the lock.
const (
	UID = 1001
	GID = 1001
)

const (
	prCapbsetDrop  = 24
	prSetNoNewPriv = 38
)

// DropAndExec gives up root and every capability for good, then executes
// this program again. Every step runs on one locked OS thread, the thread
// that calls execve, so the new program inherits exactly its state: an
// empty bounding set (no capability can ever come back, not through a
// set-uid binary or file capabilities either), no_new_privs, the user
// UID:GID with no supplementary groups. It returns only on failure.
func DropAndExec() error {
	runtime.LockOSThread()
	last, err := lastCap()
	if err != nil {
		return err
	}
	// The bounding set first: dropping it needs CAP_SETPCAP, which goes
	// with root.
	for c := 0; c <= last; c++ {
		if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prCapbsetDrop, uintptr(c), 0); e != 0 {
			return fmt.Errorf("drop capability %d from the bounding set: %w", c, e)
		}
	}
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetNoNewPriv, 1, 0); e != 0 {
		return fmt.Errorf("set no_new_privs: %w", e)
	}
	if err := syscall.Setgroups(nil); err != nil {
		return fmt.Errorf("drop the supplementary groups: %w", err)
	}
	if err := syscall.Setgid(GID); err != nil {
		return fmt.Errorf("set the group %d: %w", GID, err)
	}
	// From root to a user: the kernel clears the permitted, effective and
	// ambient capabilities.
	if err := syscall.Setuid(UID); err != nil {
		return fmt.Errorf("set the user %d: %w", UID, err)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(self, os.Args, os.Environ())
}

func lastCap() (int, error) {
	raw, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return 0, fmt.Errorf("cap_last_cap: %w", err)
	}
	return n, nil
}

// Status is what /proc/self/status says about the process's privileges.
type Status struct {
	UIDs, GIDs                             []string
	CapInh, CapPrm, CapEff, CapBnd, CapAmb string
	NoNewPrivs                             string
}

// ReadStatus parses a /proc/<pid>/status.
func ReadStatus(r io.Reader) Status {
	var s Status
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Uid":
			s.UIDs = strings.Fields(v)
		case "Gid":
			s.GIDs = strings.Fields(v)
		case "CapInh":
			s.CapInh = v
		case "CapPrm":
			s.CapPrm = v
		case "CapEff":
			s.CapEff = v
		case "CapBnd":
			s.CapBnd = v
		case "CapAmb":
			s.CapAmb = v
		case "NoNewPrivs":
			s.NoNewPrivs = v
		}
	}
	return s
}

// Unprivileged checks that the process holds no privilege it could use to
// undo the rules: no root user or group, every capability set empty
// (bounding set included), no_new_privs on.
func (s Status) Unprivileged() error {
	var problems []string
	if len(s.UIDs) == 0 || len(s.GIDs) == 0 {
		problems = append(problems, "no user or group in the status")
	}
	for _, id := range append(append([]string{}, s.UIDs...), s.GIDs...) {
		if id == "0" {
			problems = append(problems, "runs as root user or group")
			break
		}
	}
	for name, v := range map[string]string{"CapInh": s.CapInh, "CapPrm": s.CapPrm, "CapEff": s.CapEff, "CapBnd": s.CapBnd, "CapAmb": s.CapAmb} {
		if n, err := strconv.ParseUint(v, 16, 64); err != nil || n != 0 {
			problems = append(problems, fmt.Sprintf("%s is %q, not empty", name, v))
		}
	}
	if s.NoNewPrivs != "1" {
		problems = append(problems, "no_new_privs is not set")
	}
	if len(problems) > 0 {
		return errors.New("the process is not unprivileged: " + strings.Join(problems, "; "))
	}
	return nil
}

// SelfUnprivileged reads this process's status and checks it.
func SelfUnprivileged() error {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return err
	}
	defer f.Close()
	return ReadStatus(f).Unprivileged()
}
