package memlimit

import (
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
)

func write(t *testing.T, content string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "memory.max")
	if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestReadsTheCgroupLimit(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	if n, err := Read([]string{missing, write(t, "268435456\n")}); err != nil || n != 256<<20 {
		t.Fatalf("v2 limit: %d %v", n, err)
	}
	for _, none := range []string{"max\n", "9223372036854771712\n"} {
		if _, err := Read([]string{write(t, none)}); !errors.Is(err, ErrNone) {
			t.Errorf("%q: %v, want no limit", none, err)
		}
	}
	if _, err := Read([]string{missing}); !errors.Is(err, ErrNone) {
		t.Errorf("no file: %v", err)
	}
	if _, err := Read([]string{write(t, "lots")}); err == nil || errors.Is(err, ErrNone) {
		t.Errorf("a broken file: %v", err)
	}
}

func TestApplySetsTheSoftLimit(t *testing.T) {
	old := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(old)
	if got := Apply(256<<20, 85); got != 256<<20/100*85 || debug.SetMemoryLimit(-1) != got {
		t.Fatalf("soft limit %d", got)
	}
}
