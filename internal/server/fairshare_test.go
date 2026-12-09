package server_test

import (
	"errors"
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
				if !takeSocket() {
					return
				}
				defer giveSocket()
				d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
				c, err := d.Dial("tcp", addr)
				resetOnClose(c, err)
				if err != nil {
					return
				}
				defer c.Close()
				_, _ = c.Write(hello)
				sent.Add(1)
				readUntil(c, time.Now().Add(11*time.Second), done)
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
// manyRate is the flood's rate in all (floodRate).
var manyRate = floodRate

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
				go floodFrom(e.addr, fmt.Sprintf("127.0.0.%d", 11+i), hello, manyRate/sources, done, &sent, &wg)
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
			t.Logf("flood of %d registration ClientHellos at %d/s from %d addresses: honest registrations from another address %d of %d",
				sent.Load(), manyRate, sources, ok, tries)
			// 20 of 20 alone; under the load of the whole suite 18 or 19
			// were seen. Before: 1, 4, 8 and 11 of 20 from 9 addresses on.
			if ok < tries-2 {
				t.Errorf("honest registrations from another address %d of %d", ok, tries)
			}
		})
	}
}

// holdOne keeps one registration ClientHello waiting from each of froms:
// when one is closed, it dials again. One goroutine serves many addresses
// (under -race every goroutine costs about 0.7 MB): it polls each
// connection with a short read deadline, and dials at most perSecond new
// ones a second.
func holdOne(addr string, froms []string, perSecond int, hello []byte, done chan struct{}, sent *atomic.Int64, wg *sync.WaitGroup) {
	defer wg.Done()
	second, dialed := time.Now(), 0
	conns := make([]net.Conn, len(froms))
	defer func() {
		for _, c := range conns {
			if c != nil {
				c.Close()
			}
		}
	}()
	buf := make([]byte, 4096)
	for {
		for i, from := range froms {
			select {
			case <-done:
				return
			default:
			}
			if conns[i] == nil {
				if time.Since(second) >= time.Second {
					second, dialed = time.Now(), 0
				}
				if dialed >= perSecond {
					continue
				}
				dialed++
				d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
				c, err := d.Dial("tcp", addr)
				resetOnClose(c, err)
				if err != nil {
					continue
				}
				_, _ = c.Write(hello)
				sent.Add(1)
				conns[i] = c
				continue
			}
			_ = conns[i].SetReadDeadline(time.Now().Add(time.Millisecond))
			_, err := conns[i].Read(buf)
			var ne net.Error
			if err != nil && !(errors.As(err, &ne) && ne.Timeout()) {
				conns[i].Close()
				conns[i] = nil
			}
		}
		time.Sleep(time.Millisecond)
	}
}

// Review note on finding 2: a flood of one waiting registration from each
// of many addresses, dialing again at most manyRate a second in all. Up to
// MaxPending (512) addresses no place turns over and another address loses
// nothing. Past it the oldest of all goes, so the places turn over as fast
// as the flood dials again: what is left for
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
			var froms []string
			for i := range sources {
				froms = append(froms, fmt.Sprintf("127.0.%d.%d", 1+i/250, 1+i%250))
			}
			for i := 0; i < sources; i += 20 {
				wg.Add(1)
				go holdOne(e.addr, froms[i:min(i+20, sources)], max(manyRate*20/sources, 1), hello, done, &sent, &wg)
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
