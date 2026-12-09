package egress

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeHost builds a /proc and a /sys/class/net: pidNS is this process's
// PID namespace, first the first process's name, links the interfaces
// with their marks ("device", "bridge").
func fakeHost(t *testing.T, pidNS, first string, links map[string][]string) (string, string) {
	t.Helper()
	root := t.TempDir()
	proc, sysNet := filepath.Join(root, "proc"), filepath.Join(root, "net")
	for _, d := range []string{filepath.Join(proc, "self", "ns"), filepath.Join(proc, "1"), sysNet} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(pidNS, filepath.Join(proc, "self", "ns", "pid")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "1", "comm"), []byte(first+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, marks := range links {
		if err := os.MkdirAll(filepath.Join(sysNet, name), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, m := range marks {
			if err := os.Symlink("../../devices/x", filepath.Join(sysNet, name, m)); err != nil {
				t.Fatal(err)
			}
		}
	}
	return proc, sysNet
}

// The swarm task of 2026.1209.183109: pid 7 under docker-init (Init: true).
// It refused to start because the check demanded pid 1.
func TestAChildOfTheContainersInitIsInAContainer(t *testing.T) {
	container := map[string][]string{"lo": nil, "eth0": nil, "eth1": nil}
	for _, init := range []string{"docker-init", "tini"} {
		proc, sysNet := fakeHost(t, "pid:[4026533010]", init, container)
		if err := inContainer(proc, sysNet, 7, 1); err != nil {
			t.Errorf("under %s: %v", init, err)
		}
	}
	proc, sysNet := fakeHost(t, "pid:[4026533010]", "qits-public", container)
	if err := inContainer(proc, sysNet, 1, 0); err != nil {
		t.Errorf("as the first process: %v", err)
	}
}

func TestNotInAContainer(t *testing.T) {
	container := map[string][]string{"lo": nil, "eth0": nil}
	for _, c := range []struct {
		name, pidNS, first string
		pid, ppid          int
		links              map[string][]string
		want               string
	}{
		{"the host's PID namespace", "pid:[4026531836]", "systemd", 1, 0, container, "host's PID namespace"},
		{"a grandchild of the init", "pid:[4026533010]", "docker-init", 9, 7, container, "neither"},
		{"a child of another first process", "pid:[4026533010]", "systemd", 7, 1, container, "neither"},
		{"the host's network: a device", "pid:[4026533010]", "docker-init", 7, 1,
			map[string][]string{"lo": nil, "eth0": {"device"}}, "eth0, a device"},
		{"the host's network: Docker's bridges (WSL)", "pid:[4026532219]", "init", 1, 0,
			map[string][]string{"lo": nil, "docker0": {"bridge"}, "veth1": nil}, "docker0, a bridge"},
		{"no interface", "pid:[4026533010]", "docker-init", 7, 1, map[string][]string{}, "no network interface"},
	} {
		proc, sysNet := fakeHost(t, c.pidNS, c.first, c.links)
		err := inContainer(proc, sysNet, c.pid, c.ppid)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error with %q", c.name, err, c.want)
		}
	}
}

// This test process runs on a workstation or in a CI step container. On the
// workstation (Docker's bridges, a network device) it is not in a
// container; in a CI step it is, and either way the answer is consistent
// with what /sys/class/net shows.
func TestThisProcess(t *testing.T) {
	err := InContainer()
	t.Logf("this test process: %v", err)
	links, _ := os.ReadDir("/sys/class/net")
	for _, l := range links {
		for _, m := range []string{"device", "bridge"} {
			if _, e := os.Lstat(filepath.Join("/sys/class/net", l.Name(), m)); e == nil && l.Name() != "lo" && err == nil {
				t.Fatalf("%s is a %s, yet the process counts as in a container", l.Name(), m)
			}
		}
	}
}
