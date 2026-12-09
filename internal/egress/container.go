package egress

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// initialPIDNamespace is the host's PID namespace (PROC_PID_INIT_INO, fixed
// by the kernel): every process outside a container is in it.
const initialPIDNamespace = "pid:[4026531836]"

// containerInits are the inits a container may run as its first process:
// Docker's --init (swarm's Init: true) is docker-init, a tini.
var containerInits = map[string]bool{"docker-init": true, "tini": true}

// InContainer says why this process is not in a container's own
// namespaces, or nil. The lock installs its rules in the process's network
// namespace; on a host, or in a container on the host's network, they would
// land in the host's. All must hold:
//   - the PID namespace is not the host's;
//   - the process is the namespace's first process, or the first process
//     is a container init (docker-init, tini) and the process its child;
//   - no network interface but lo is a device or a bridge: a container's
//     namespace holds lo and virtual links (veth), a host's its network
//     devices and Docker's bridges.
//
// An unprivileged process on the host cannot pass the first: a PID
// namespace of its own needs a user namespace, and there the binary's
// NET_ADMIN reaches only namespaces that user namespace owns.
func InContainer() error {
	return inContainer("/proc", "/sys/class/net", os.Getpid(), os.Getppid())
}

func inContainer(proc, sysNet string, pid, ppid int) error {
	ns, err := os.Readlink(filepath.Join(proc, "self", "ns", "pid"))
	if err != nil {
		return fmt.Errorf("reading the PID namespace: %w", err)
	}
	if ns == initialPIDNamespace {
		return errors.New("runs in the host's PID namespace, not in a container")
	}
	if pid != 1 {
		comm, err := os.ReadFile(filepath.Join(proc, "1", "comm"))
		if err != nil {
			return fmt.Errorf("reading the first process's name: %w", err)
		}
		first := strings.TrimSpace(string(comm))
		if ppid != 1 || !containerInits[first] {
			return fmt.Errorf("neither the container's first process nor the child of its init (pid %d, parent %d, first process %q)",
				pid, ppid, first)
		}
	}
	links, err := os.ReadDir(sysNet)
	if err != nil {
		return fmt.Errorf("listing the network interfaces: %w", err)
	}
	if len(links) == 0 {
		return errors.New("no network interface listed, not even lo")
	}
	for _, l := range links {
		if l.Name() == "lo" {
			continue
		}
		for _, mark := range []string{"device", "bridge"} {
			if _, err := os.Lstat(filepath.Join(sysNet, l.Name(), mark)); err == nil {
				return fmt.Errorf("the network namespace holds %s, a %s: the host's network, not a container's", l.Name(), mark)
			}
		}
	}
	return nil
}
