package certsource_test

import (
	"crypto/tls"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/certsource"
	"qits.wohlben.eu/qits-public-service/internal/testpki"
)

func TestNoCertificateBeforeTheFirstLoad(t *testing.T) {
	s := certsource.NewFileSource(filepath.Join(t.TempDir(), "a.crt"), filepath.Join(t.TempDir(), "a.key"))
	if _, err := s.GetCertificate(&tls.ClientHelloInfo{}); !errors.Is(err, certsource.ErrNoCertificate) {
		t.Fatalf("got %v, want ErrNoCertificate", err)
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("a missing file loaded")
	}
	if s.Ready() == nil {
		t.Fatal("ready without a certificate")
	}
}

// The certificate store swaps a relative `current` symlink to a new version
// directory; the source follows it on the next check, and keeps the old pair
// while the files are broken.
func TestReloadsWhenTheFilesChange(t *testing.T) {
	ca := testpki.NewCA(t, "test")
	root := t.TempDir()
	v1, v2 := filepath.Join(root, "versions", "1"), filepath.Join(root, "versions", "2")
	for _, d := range []string{v1, v2} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	first, second := ca.Server(t, "one.test"), ca.Server(t, "two.test")
	testpki.WriteFiles(t, v1, first)
	testpki.WriteFiles(t, v2, second)
	current := filepath.Join(root, "current")
	if err := os.Symlink("versions/1", current); err != nil {
		t.Fatal(err)
	}
	s := certsource.NewFileSource(filepath.Join(current, "lets-encrypt.crt"), filepath.Join(current, "lets-encrypt.key"))
	if loaded, err := s.Load(); err != nil || !loaded {
		t.Fatalf("first load: %v %v", loaded, err)
	}
	if got := s.Leaf().DNSNames[0]; got != "one.test" {
		t.Fatalf("holds %s", got)
	}
	if loaded, _ := s.Load(); loaded {
		t.Fatal("reloaded unchanged files")
	}

	// Swap the link, as the store does: a new link renamed over the old one.
	time.Sleep(10 * time.Millisecond)
	next := filepath.Join(root, "next")
	if err := os.Symlink("versions/2", next); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, current); err != nil {
		t.Fatal(err)
	}
	if loaded, err := s.Load(); err != nil || !loaded {
		t.Fatalf("after the swap: %v %v", loaded, err)
	}
	if got := s.Leaf().DNSNames[0]; got != "two.test" {
		t.Fatalf("holds %s after the swap", got)
	}

	// A broken key keeps the pair held.
	if err := os.WriteFile(filepath.Join(v2, "lets-encrypt.key"), []byte("broken"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("a broken key loaded")
	}
	c, err := s.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || c.Leaf.DNSNames[0] != "two.test" {
		t.Fatalf("after a failed load: %v %v", c, err)
	}
}
