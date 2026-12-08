package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
		"exposure":     "isolated",
		"publishes":    "443:8443",
		"publish_mode": "ingress",
		"public_name":  "true",
		"tls":          "wildcard",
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
