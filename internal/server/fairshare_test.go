package server_test

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/server"
)

// floodFrom is flood from a chosen local address. From the tenth review.
func floodFrom(addr, from string, hello []byte, rate int, done chan struct{}, sent *atomic.Int64, wg *sync.WaitGroup) {
	defer wg.Done()
	tick := time.NewTicker(time.Second / time.Duration(max(rate/10, 1)))
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
		}
		for range 10 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
				c, err := d.Dial("tcp", addr)
				if err != nil {
					return
				}
				defer c.Close()
				_, _ = c.Write(hello)
				sent.Add(1)
				_ = c.SetReadDeadline(time.Now().Add(11 * time.Second))
				buf := make([]byte, 4096)
				for {
					select {
					case <-done:
						return
					default:
					}
					if _, err := c.Read(buf); err != nil {
						return
					}
				}
			}()
		}
	}
}

// Tenth review, finding 2: registration ClientHellos from 9 or more
// addresses, each within its own per-source cap, filled the global
// MaxPending, and past it the oldest of ALL was closed: an honest
// registration from another address got through 1 of 20 times at 9
// addresses, 0 of 20 at 10. Past the global cap a registration of the
// source holding the most waiting ones is closed now, so an address below
// its fair share loses none.
func TestARegistrationFloodFromManyAddressesSparesOthers(t *testing.T) {
	for _, sources := range []int{1, 8, 9, 10, 50, 200} {
		t.Run(fmt.Sprintf("sources=%d", sources), func(t *testing.T) {
			e := startLimited(t, 0, func(f *server.Front) {
				f.HandshakeTimeout, f.MaxHandshakesPerSource, f.MaxPendingPerSource = 10*time.Second, 16, 64
			})
			hello := helloOf("qits-public/1")
			done := make(chan struct{})
			var sent atomic.Int64
			var wg sync.WaitGroup
			for i := range sources {
				wg.Add(1)
				go floodFrom(e.addr, fmt.Sprintf("127.0.0.%d", 11+i), hello, 6000/sources, done, &sent, &wg)
			}
			time.Sleep(time.Second)
			ok, tries := 0, 20
			for range tries {
				if registersSlowly(e, "127.0.0.2", 30*time.Millisecond) {
					ok++
				}
			}
			close(done)
			wg.Wait()
			t.Logf("flood of %d registration ClientHellos at 6000/s from %d addresses: honest registrations from another address %d of %d",
				sent.Load(), sources, ok, tries)
			// 20 of 20 alone; under the load of the whole suite 18 or 19
			// were seen. Before: 1, 4, 8 and 11 of 20 from 9 addresses on.
			if ok < tries-2 {
				t.Errorf("honest registrations from another address %d of %d", ok, tries)
			}
		})
	}
}

// holdOne keeps one registration ClientHello waiting from from: when it
// is closed, it dials again.
func holdOne(addr, from string, hello []byte, done chan struct{}, sent *atomic.Int64, wg *sync.WaitGroup) {
	defer wg.Done()
	d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
	buf := make([]byte, 4096)
	for {
		select {
		case <-done:
			return
		default:
		}
		c, err := d.Dial("tcp", addr)
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		_, _ = c.Write(hello)
		sent.Add(1)
		go func() { <-done; c.Close() }()
		for {
			if _, err := c.Read(buf); err != nil {
				break
			}
		}
		c.Close()
	}
}

// Review note on finding 2: a flood of one waiting registration from each
// of many addresses. Up to MaxPending (512) addresses no place turns over
// and another address loses nothing. Past it the oldest of all goes, so
// the places turn over as fast as the flood dials again: what is left for
// another address is that turnover.
func TestARegistrationFloodOfOnePerAddress(t *testing.T) {
	for _, sources := range []int{200, 2000} {
		t.Run(fmt.Sprintf("sources=%d", sources), func(t *testing.T) {
			e := startLimited(t, 0, func(f *server.Front) {
				f.HandshakeTimeout, f.MaxHandshakesPerSource, f.MaxPendingPerSource = 10*time.Second, 16, 64
			})
			hello := helloOf("qits-public/1")
			done := make(chan struct{})
			var sent atomic.Int64
			var wg sync.WaitGroup
			for i := range sources {
				wg.Add(1)
				go holdOne(e.addr, fmt.Sprintf("127.0.%d.%d", 1+i/250, 1+i%250), hello, done, &sent, &wg)
			}
			time.Sleep(time.Second)
			before := sent.Load()
			start := time.Now()
			ok, tries := 0, 20
			for range tries {
				if registersSlowly(e, "127.0.0.2", 30*time.Millisecond) {
					ok++
				}
			}
			rate := float64(sent.Load()-before) / time.Since(start).Seconds()
			close(done)
			wg.Wait()
			t.Logf("one waiting registration from each of %d addresses (%.0f new ones per second): honest registrations from another address %d of %d",
				sources, rate, ok, tries)
			if sources <= 512 && ok < tries-2 {
				t.Errorf("honest registrations from another address %d of %d", ok, tries)
			}
		})
	}
}
