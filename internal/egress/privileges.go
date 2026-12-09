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
	"unsafe"
)

// UID and GID are the user and group the image runs as. The group is 0:
// the deployer mounts the certificate files as root:root, mode 0440, and
// the service must read them as they rotate. Group 0 grants no capability,
// and the image holds no file that group 0 may write.
const (
	UID = 1001
	GID = 0
)

const (
	prSetNoNewPriv = 38
	prCapAmbient   = 47
	prAmbientClear = 4
	capVersion3    = 0x20080522
	capNetAdmin    = 12
)

// DropAndExec gives up every capability for good, then executes this
// program again. The process runs as UID, not root, and holds NET_ADMIN only
// from the binary's file capability. Every step runs on one locked OS
// thread, the thread that calls execve, so the new program inherits exactly
// its state: no ambient, inheritable, permitted or effective capability,
// and no_new_privs, so neither the binary's file capability nor a set-uid
// binary grants anything again. It returns only on failure.
func DropAndExec() error {
	runtime.LockOSThread()
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prCapAmbient, prAmbientClear, 0, 0, 0, 0); e != 0 {
		return fmt.Errorf("clear the ambient capabilities: %w", e)
	}
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetNoNewPriv, 1, 0); e != 0 {
		return fmt.Errorf("set no_new_privs: %w", e)
	}
	hdr := struct {
		version uint32
		pid     int32
	}{capVersion3, 0}
	var data [2]struct{ effective, permitted, inheritable uint32 }
	if _, _, e := syscall.RawSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)), 0); e != 0 {
		return fmt.Errorf("drop every capability: %w", e)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(self, os.Args, os.Environ())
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
// undo the rules: no root user (group 0 is the image's own, GID), no
// inheritable, permitted,
// effective or ambient capability, and no_new_privs on. The bounding set
// stays Docker's: with no_new_privs and no root, nothing can raise a
// capability from it again.
func (s Status) Unprivileged() error {
	var problems []string
	if len(s.UIDs) == 0 || len(s.GIDs) == 0 {
		problems = append(problems, "no user or group in the status")
	}
	for _, id := range s.UIDs {
		if id == "0" {
			problems = append(problems, "runs as the root user")
			break
		}
	}
	for name, v := range map[string]string{"CapInh": s.CapInh, "CapPrm": s.CapPrm, "CapEff": s.CapEff, "CapAmb": s.CapAmb} {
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

// HasNetAdmin tells whether the effective set holds NET_ADMIN: the first
// stage, started from the binary with its file capability.
func (s Status) HasNetAdmin() bool {
	n, err := strconv.ParseUint(s.CapEff, 16, 64)
	return err == nil && n&(1<<capNetAdmin) != 0
}

// Self reads this process's status.
func Self() (Status, error) {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return Status{}, err
	}
	defer f.Close()
	return ReadStatus(f), nil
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
