package egress

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Target is one connection the rules must refuse.
type Target struct {
	Network, Addr, Why string
}

// Targets are the forbidden connections the check tries: the host through
// the default gateway (swarm's manager port and ssh), DNS at the gateway
// and at Docker's resolver, and an address beyond the gateway (TEST-NET-1:
// it takes the default route out as any internet address would, and
// reaches no one if the rules fail). With an IPv6 default route, also an
// IPv6 address beyond it.
func Targets(gateway net.IP, ipv6Route bool) []Target {
	t := []Target{
		{"tcp", "192.0.2.1:443", "an address beyond the default route"},
		{"udp", "127.0.0.11:53", "Docker's DNS resolver"},
	}
	if gateway != nil {
		gw := gateway.String()
		t = append(t,
			Target{"tcp", net.JoinHostPort(gw, "2377"), "the host's swarm manager port, through the gateway"},
			Target{"tcp", net.JoinHostPort(gw, "22"), "the host's ssh, through the gateway"},
			Target{"udp", net.JoinHostPort(gw, "53"), "DNS at the gateway"},
		)
	}
	if ipv6Route {
		t = append(t, Target{"tcp", "[2001:db8::1]:443", "an IPv6 address beyond the default route"})
	}
	return t
}

// Dial opens a connection, and for UDP sends one byte, since a UDP
// connect sends nothing.
type Dial func(ctx context.Context, network, addr string) error

// DialNet is the real Dial.
func DialNet(ctx context.Context, network, addr string) error {
	c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
	if err != nil {
		return err
	}
	defer c.Close()
	if network == "udp" {
		_, err = c.Write([]byte{0})
	}
	return err
}

// Blocked tells whether err, after took, is the rules' answer: EPERM from
// the output hook (UDP and others), EHOSTUNREACH within a second (TCP over
// IPv4, rejected in this namespace), or EACCES within 2.5 s (TCP over IPv6:
// the kernel reads the same reject, ICMPv6 "administratively prohibited",
// as EACCES, and only at the first SYN retransmission, 1 s after the
// connect; measured in a container on an IPv6 network). A refused
// connection, a timeout, a slow "no route" (a real one, after the neighbour
// lookup gives up) or a success all mean the rules did not stop it.
func Blocked(err error, took time.Duration) bool {
	return errors.Is(err, syscall.EPERM) ||
		(errors.Is(err, syscall.EHOSTUNREACH) && took < time.Second) ||
		(errors.Is(err, syscall.EACCES) && took < 2500*time.Millisecond)
}

// Check tries every target and returns an error naming each one the rules
// did not block.
func Check(ctx context.Context, dial Dial, targets []Target) error {
	type result struct {
		t    Target
		err  error
		took time.Duration
	}
	results := make(chan result, len(targets))
	for _, t := range targets {
		go func() {
			began := time.Now()
			err := dial(ctx, t.Network, t.Addr)
			results <- result{t, err, time.Since(began)}
		}()
	}
	var open []string
	for range targets {
		r := <-results
		if !Blocked(r.err, r.took) {
			got := "connected"
			if r.err != nil {
				got = r.err.Error()
			}
			open = append(open, fmt.Sprintf("%s %s (%s): %s after %s", r.t.Network, r.t.Addr, r.t.Why, got, r.took.Round(time.Millisecond)))
		}
	}
	if len(open) > 0 {
		return fmt.Errorf("outbound connections are not blocked: %s", strings.Join(open, "; "))
	}
	return nil
}

// DefaultGateway reads the IPv4 default gateway from /proc/net/route, and
// whether an IPv6 default route exists from /proc/net/ipv6_route.
func DefaultGateway() (net.IP, bool) {
	var gw net.IP
	if f, err := os.Open("/proc/net/route"); err == nil {
		gw = gatewayFrom(f)
		f.Close()
	}
	v6 := false
	if f, err := os.Open("/proc/net/ipv6_route"); err == nil {
		v6 = ipv6DefaultFrom(f)
		f.Close()
	}
	return gw, v6
}

func gatewayFrom(r io.Reader) net.IP {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || f[1] != "00000000" {
			continue
		}
		b, err := hex.DecodeString(f[2])
		if err != nil || len(b) != 4 {
			continue
		}
		// /proc/net/route writes the address in host order (little endian).
		return net.IPv4(b[3], b[2], b[1], b[0])
	}
	return nil
}

func ipv6DefaultFrom(r io.Reader) bool {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		// destination ::/0, not the loopback device.
		if len(f) >= 10 && f[0] == strings.Repeat("0", 32) && f[1] == "00" && f[9] != "lo" {
			return true
		}
	}
	return false
}

// Watch is the self-check of a running service: it checks the targets now
// and every interval and keeps the last result for readiness.
type Watch struct {
	Dial     Dial
	Targets  func() []Target
	Interval time.Duration
	Log      *slog.Logger

	mu   sync.Mutex
	last error
	done bool
}

// Once runs one check, logs ERROR when a connection was not blocked, and
// returns the result.
func (w *Watch) Once(ctx context.Context) error {
	err := Check(ctx, w.Dial, w.Targets())
	w.mu.Lock()
	w.last, w.done = err, true
	w.mu.Unlock()
	if err != nil {
		w.Log.Error("qits-public can open outbound connections; the egress lock does not hold", "event", "egress-open", "error", err.Error())
	}
	return err
}

// Run checks every Interval until ctx ends.
func (w *Watch) Run(ctx context.Context) {
	t := time.NewTicker(w.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = w.Once(ctx)
		}
	}
}

// Ready is the readiness check: DOWN until a check passed, and whenever
// the last one failed.
func (w *Watch) Ready(context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.done {
		return errors.New("the egress lock was not checked yet")
	}
	return w.last
}
