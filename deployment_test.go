package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-public-service/internal/config"
	"qits.wohlben.eu/qits-public-service/internal/testpki"
)

// declaration reads the top-level keys of .config/qits/deployments.yml.
func declaration(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(".config", "qits", "deployments.yml"))
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" || line[0] == '#' || line[0] == ' ' {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			t.Fatalf("not a key: %q", line)
		}
		keys[k] = strings.TrimSpace(v)
	}
	return keys
}

// Criterion 1 of qits-3523, as far as this repository states it: qits-public
// is attached to no network a private service is on. It is isolated, has no
// route (no edge reaches it), no idp client or database, and publishes only
// the public port.
func TestTheDeploymentSharesNoNetworkWithAPrivateService(t *testing.T) {
	d := declaration(t)
	want := map[string]string{
		"exposure":  "isolated",
		"publishes": "443:8443",
		// Host mode: every client shows its own address (qits-3523).
		"publish_mode": "host",
		// A host port has one binder: the old task stops first.
		"update_order": "stop-first",
		"public_name":  "true",
		"tls":          "wildcard",
		// The egress lock (qits-3523): the process needs NET_ADMIN for its
		// first moment, to block every outbound connection.
		"cap_add": "NET_ADMIN",
	}
	for k, v := range want {
		if d[k] != v {
			t.Errorf("%s: %q, want %q", k, d[k], v)
		}
	}
	for _, k := range []string{"routes", "resources", "networks", "aliases", "replicas"} {
		if v, ok := d[k]; ok {
			t.Errorf("%s: %q; an isolated public host declares none", k, v)
		}
	}
}

// Criterion 5: the internal registration listener, its port and its tasks
// name are gone from the code and the image.
func TestNoInternalRegistrationAddressRemains(t *testing.T) {
	err := filepath.WalkDir(".", func(path string, e os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() && strings.HasPrefix(e.Name(), ".") && path != "." {
			return filepath.SkipDir
		}
		code := strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go")
		if e.IsDir() || !(code || e.Name() == "Dockerfile") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, gone := range []string{"tasks.", "9443", "QITS_PUBLIC_REGISTER", "10.231.", "qits-private"} {
			if strings.Contains(string(raw), gone) {
				t.Errorf("%s still holds %q", path, gone)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The image starts as root, so the egress lock can be installed, and the
// binary is not writable by the user the service drops to.
func TestTheImageRunsAsAUserWithTheNetAdminFileCapability(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("docker", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	var user string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "USER ") {
			user = strings.TrimSpace(strings.TrimPrefix(line, "USER "))
		}
	}
	// Not root: every exec in the container, the health check included,
	// runs as this user, and must hold no capability.
	// Group 0 reads the certificate files the deployer mounts as
	// root:root, mode 0440.
	if user != "1001:0" {
		t.Errorf("the image runs as %q, want 1001:0", user)
	}
	if !strings.Contains(string(raw), "--chown=0:0 --chmod=0755 /out/qits-public") {
		t.Error("the binary is not root-owned and read-only for the service's user")
	}
	// Only the binary gains NET_ADMIN, and only when it starts.
	if !strings.Contains(string(raw), "\nRUN setcap cap_net_admin+ep /work/qits-public\n") {
		t.Error("the binary carries no NET_ADMIN file capability")
	}
}

// The per-address caps and rates need each client's own address. Swarm's
// ingress mode hides it behind the routing mesh's, so the service publishes
// in host mode only, and nothing in the image or the deployment may name
// the removed QITS_PUBLIC_CLIENT_ADDRESSES (the start refuses it).
func TestTheServicePublishesInHostModeOnly(t *testing.T) {
	if mode := declaration(t)["publish_mode"]; mode != "host" {
		t.Fatalf("publish_mode %v, want host: qits-public needs every client's own address", mode)
	}
	for _, f := range []string{filepath.Join("docker", "Dockerfile"), filepath.Join(".config", "qits", "deployments.yml")} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "QITS_PUBLIC_CLIENT_ADDRESSES") {
			t.Fatalf("%s names the removed QITS_PUBLIC_CLIENT_ADDRESSES", f)
		}
	}
}

// The README and the deployment state the worst case Budget computes with
// the defaults, and the memory the deployment declares.
func TestTheMemoryFiguresAgree(t *testing.T) {
	t.Setenv("QITS_DOMAIN", "example.test")
	t.Setenv("QITS_PUBLIC_CLAIM_TABLE", `{"version":1,"claims":[]}`)
	t.Setenv("QITS_TRUST_ANCHORS", string(testpki.NewCA(t, "anchors").PEM))
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("~%d MiB", (cfg.Budget()+1<<19)>>20)
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	deploy, err := os.ReadFile(filepath.Join(".config", "qits", "deployments.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"README.md": string(readme), "deployments.yml": string(deploy)} {
		if !strings.Contains(text, want) {
			t.Errorf("%s does not state the worst case %s", name, want)
		}
	}
	mem := declaration(t)["memory"]
	if !strings.Contains(string(readme), "`memory: "+mem+"`") {
		t.Errorf("README.md does not state memory: %s", mem)
	}
}
