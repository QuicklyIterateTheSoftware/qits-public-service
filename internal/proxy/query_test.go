package proxy

import "testing"

// plainQuery takes visible ASCII only: 0x21 to 0x7e.
func TestPlainQuery(t *testing.T) {
	for q, want := range map[string]bool{
		"": true, "a=1&b=%20": true, "!": true, "~": true,
		" ": false, "\x7f": false, "\x80": false, "\x00": false, "\xff": false,
		"a b": false, "ab\x80": false,
	} {
		if got := plainQuery(q); got != want {
			t.Errorf("plainQuery(%q) = %v, want %v", q, got, want)
		}
	}
}
