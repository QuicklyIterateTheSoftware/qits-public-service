package proxy

import (
	"fmt"
	"testing"
	"time"
)

// An address that rotates through many others does not reset its own
// rate: a full table keeps entries with information, and new addresses
// share one overflow bucket.
func TestRotatingAddressesDoNotResetARate(t *testing.T) {
	a := &addrRates{max: 100}
	now := time.Now()
	for a.allow([]string{"192.0.2.1"}, now) {
	}
	for i := range 1000 {
		a.allow([]string{fmt.Sprintf("198.51.%d.%d", i/250, i%250)}, now)
	}
	if a.allow([]string{"192.0.2.1"}, now) {
		t.Fatal("an address used up its rate, others filled the table, and it was allowed again")
	}
	// The overflow bucket is shared: the new addresses past the table
	// are limited together.
	n := 0
	for i := range 1000 {
		if a.allow([]string{fmt.Sprintf("203.0.%d.%d", i/250, i%250)}, now) {
			n++
		}
	}
	if n > addrBurst {
		t.Fatalf("%d new addresses past the table were allowed, more than one burst", n)
	}
}
