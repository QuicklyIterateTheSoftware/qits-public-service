package egress

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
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

// Answer is what a probe heard. The zero value is not blocked.
type Answer struct {
	// Blocked is true only for the rules' own answer.
	Blocked bool
	// Heard names the answer in the check's error.
	Heard string
}

// Probe tries one connection and tells what answered it.
type Probe func(ctx context.Context, network, addr string) Answer

// ProbeNet is the real Probe.
func ProbeNet(ctx context.Context, network, addr string) Answer {
	switch network {
	case "tcp":
		to, err := netip.ParseAddrPort(addr)
		if err != nil {
			return Answer{Heard: err.Error()}
		}
		return repeatOnSilence(ctx, func(wait time.Duration) (Answer, bool) { return connectOnce(to, wait) })
	case "udp":
		return probeUDP(ctx, addr)
	}
	return Answer{Heard: "no probe for network " + network}
}

// probeUDP sends one byte, since a UDP connect sends nothing. The rules
// drop it, and the kernel answers the send with EPERM.
func probeUDP(ctx context.Context, addr string) Answer {
	c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "udp", addr)
	if err != nil {
		return Answer{Heard: err.Error()}
	}
	defer c.Close()
	_, err = c.Write([]byte{0})
	return udpAnswer(err)
}

// udpAnswer reads the result of the send: only EPERM is the rules' answer.
func udpAnswer(err error) Answer {
	if err == nil {
		return Answer{Heard: "sent"}
	}
	return Answer{Blocked: errors.Is(err, syscall.EPERM), Heard: err.Error()}
}

// The limits of one TCP probe.
const (
	attemptWait = 250 * time.Millisecond
	maxAttempts = 10
	probeWait   = 2500 * time.Millisecond
)

// repeatOnSilence calls attempt until it hears something, at most
// maxAttempts times and probeWait in total. attempt waits at most wait and
// reports silent when nothing came.
//
// The rules can be silent: their reject is an ICMP error, and the kernel
// drops it when its global ICMP rate limit has no token left
// (net.ipv4.icmp_msgs_per_sec). The bucket refills within milliseconds and
// a new socket sends its SYN at once, so the next attempt hears it. Silence
// in every attempt is not the rules' answer.
func repeatOnSilence(ctx context.Context, attempt func(wait time.Duration) (a Answer, silent bool)) Answer {
	deadline := time.Now().Add(probeWait)
	n := 0
	for n < maxAttempts {
		if err := ctx.Err(); err != nil {
			return Answer{Heard: err.Error()}
		}
		wait := min(attemptWait, time.Until(deadline))
		if wait <= 0 {
			break
		}
		n++
		if a, silent := attempt(wait); !silent {
			return a
		}
	}
	return Answer{Heard: fmt.Sprintf("nothing heard in %d attempts", n)}
}

// connectOnce starts one TCP connection on a new socket and waits at most
// wait for an answer. With IP_RECVERR the kernel queues an ICMP error on
// the socket with its type, code and sender, so the rules' reject is known
// by what it is; connect's errno alone does not tell it from a real "no
// route". It needs no privilege. Any step that fails is not blocked.
func connectOnce(to netip.AddrPort, wait time.Duration) (a Answer, silent bool) {
	deadline := time.Now().Add(wait)
	failed := func(step string, err error) (Answer, bool) {
		return Answer{Heard: step + ": " + err.Error()}, false
	}

	ip := to.Addr().Unmap()
	family, level, option := syscall.AF_INET6, syscall.IPPROTO_IPV6, syscall.IPV6_RECVERR
	var remote syscall.Sockaddr = &syscall.SockaddrInet6{Addr: ip.As16(), Port: int(to.Port())}
	if ip.Is4() {
		family, level, option = syscall.AF_INET, syscall.IPPROTO_IP, syscall.IP_RECVERR
		remote = &syscall.SockaddrInet4{Addr: ip.As4(), Port: int(to.Port())}
	}
	fd, err := syscall.Socket(family, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return failed("socket", err)
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptInt(fd, level, option, 1); err != nil {
		return failed("ask for ICMP errors", err)
	}
	switch err := syscall.Connect(fd, remote); err {
	case syscall.EINPROGRESS:
	case nil:
		return Answer{Heard: "connected"}, false
	default:
		return failed("connect", err)
	}
	local, err := localAddr(fd)
	if err != nil {
		return failed("read the local address", err)
	}

	events, err := pollOut(fd, deadline)
	if err != nil {
		return failed("poll", err)
	}
	if events == 0 {
		return Answer{}, true
	}

	// The control data is at most 60 bytes (IPv6, 64-bit).
	oob := make([]byte, 512)
	n, flags, err := recvError(fd, oob, deadline)
	if err == syscall.EAGAIN {
		// No ICMP error: the peer answered, or the kernel did.
		return pendingAnswer(fd, events), false
	}
	if err != nil {
		return failed("read the ICMP error", err)
	}
	e, err := parseControl(oob[:n], flags, level, option)
	if err != nil {
		return failed("read the ICMP error", err)
	}
	return Answer{Blocked: e.fromRules(local), Heard: e.String()}, false
}

// localAddr is the address the kernel chose for the socket.
func localAddr(fd int) (netip.Addr, error) {
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		return netip.Addr{}, err
	}
	switch sa := sa.(type) {
	case *syscall.SockaddrInet4:
		return netip.AddrFrom4(sa.Addr), nil
	case *syscall.SockaddrInet6:
		return netip.AddrFrom16(sa.Addr), nil
	}
	return netip.Addr{}, fmt.Errorf("unexpected address %T", sa)
}

// pollOutEvent is POLLOUT of poll(2), which package syscall does not name.
const pollOutEvent = 0x4

// pollOut waits until the socket is writable or holds an error, and returns
// the events, 0 when deadline came first. It calls ppoll, which every
// architecture has.
func pollOut(fd int, deadline time.Time) (int16, error) {
	p := struct {
		fd              int32
		events, revents int16
	}{fd: int32(fd), events: pollOutEvent}
	for {
		left := syscall.NsecToTimespec(max(0, time.Until(deadline)).Nanoseconds())
		n, _, errno := syscall.Syscall6(syscall.SYS_PPOLL, uintptr(unsafe.Pointer(&p)), 1, uintptr(unsafe.Pointer(&left)), 0, 0, 0)
		switch {
		case errno == syscall.EINTR:
			continue
		case errno != 0:
			return 0, errno
		case n == 0:
			return 0, nil
		}
		return p.revents, nil
	}
}

// recvError reads the first entry of the socket's error queue. It does not
// wait: EAGAIN means the queue is empty.
func recvError(fd int, oob []byte, deadline time.Time) (n, flags int, err error) {
	// The data is the start of the rejected packet; it is not needed.
	var data [64]byte
	for {
		_, n, flags, _, err = syscall.Recvmsg(fd, data[:], oob, syscall.MSG_ERRQUEUE)
		if err != syscall.EINTR || !time.Now().Before(deadline) {
			return n, flags, err
		}
	}
}

// pendingAnswer names what ended the connect without an ICMP error: the
// socket's error, or a connection. Neither is the rules' answer.
func pendingAnswer(fd int, events int16) Answer {
	errno, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ERROR)
	switch {
	case err != nil:
		return Answer{Heard: "read the socket's error: " + err.Error()}
	case errno != 0:
		return Answer{Heard: syscall.Errno(errno).Error()}
	case events&pollOutEvent != 0:
		return Answer{Heard: "connected"}
	}
	return Answer{Heard: fmt.Sprintf("unexpected poll events %#x", events)}
}

// The origins and codes of the rules' reject (linux/errqueue.h,
// linux/icmp.h, linux/icmpv6.h).
const (
	originICMP   = 2
	originICMPv6 = 3

	icmpUnreachable     = 3
	icmpAdminProhibited = 13

	icmpv6Unreachable     = 1
	icmpv6AdminProhibited = 1
)

// icmpError is one entry of a socket's error queue.
type icmpError struct {
	errno             syscall.Errno
	origin, typ, code uint8
	offender          netip.Addr // who sent the ICMP error
}

// fromRules tells whether e is the reject of this namespace's own rules on
// a socket with address local: "administratively prohibited", sent by local
// itself. A failed neighbour lookup also comes from local, but with another
// code; a firewall beyond the container may use the same code, but is
// another sender.
func (e icmpError) fromRules(local netip.Addr) bool {
	if local.IsUnspecified() || e.offender != local {
		return false
	}
	if local.Is4() {
		return e.origin == originICMP && e.typ == icmpUnreachable && e.code == icmpAdminProhibited
	}
	return local.Is6() && e.origin == originICMPv6 && e.typ == icmpv6Unreachable && e.code == icmpv6AdminProhibited
}

func (e icmpError) String() string {
	name := "ICMP"
	switch e.origin {
	case originICMP:
	case originICMPv6:
		name = "ICMPv6"
	default:
		name = fmt.Sprintf("error of origin %d,", e.origin)
	}
	return fmt.Sprintf("%s type %d code %d from %s (%s)", name, e.typ, e.code, e.offender, e.errno)
}

// parseControl finds the socket's error in the control data and flags that
// recvmsg returned. level and option are the socket's IP_RECVERR pair.
func parseControl(oob []byte, flags, level, option int) (icmpError, error) {
	if flags&syscall.MSG_CTRUNC != 0 {
		return icmpError{}, errors.New("truncated control data")
	}
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return icmpError{}, fmt.Errorf("control data: %w", err)
	}
	for _, m := range msgs {
		if int(m.Header.Level) == level && int(m.Header.Type) == option {
			return parseExtendedErr(m.Data, level == syscall.IPPROTO_IPV6)
		}
	}
	return icmpError{}, errors.New("no error in the control data")
}

// parseExtendedErr reads a struct sock_extended_err (errno u32, origin u8,
// type u8, code u8, pad u8, info u32, data u32) and the address of the
// sender behind it: a sockaddr_in (family u16, port u16, address), or with
// v6 a sockaddr_in6 (family u16, port u16, flow u32, address, scope u32).
func parseExtendedErr(b []byte, v6 bool) (icmpError, error) {
	const errSize = 16
	family, size := uint16(syscall.AF_INET), errSize+syscall.SizeofSockaddrInet4
	if v6 {
		family, size = syscall.AF_INET6, errSize+syscall.SizeofSockaddrInet6
	}
	if len(b) < size {
		return icmpError{}, fmt.Errorf("truncated error: %d bytes, want %d", len(b), size)
	}
	e := icmpError{errno: syscall.Errno(binary.NativeEndian.Uint32(b)), origin: b[4], typ: b[5], code: b[6]}
	sender := b[errSize:size]
	if got := binary.NativeEndian.Uint16(sender); got != family {
		return icmpError{}, fmt.Errorf("%s (origin %d type %d code %d) with a sender of address family %d, want %d",
			e.errno, e.origin, e.typ, e.code, got, family)
	}
	if v6 {
		e.offender = netip.AddrFrom16([16]byte(sender[8:24]))
	} else {
		e.offender = netip.AddrFrom4([4]byte(sender[4:8]))
	}
	return e, nil
}

// Check tries every target at once and returns an error naming each one the
// rules did not block. It takes at most probeWait, usually milliseconds.
func Check(ctx context.Context, probe Probe, targets []Target) error {
	type result struct {
		t    Target
		a    Answer
		took time.Duration
	}
	results := make(chan result, len(targets))
	for _, t := range targets {
		go func() {
			began := time.Now()
			a := probe(ctx, t.Network, t.Addr)
			results <- result{t, a, time.Since(began)}
		}()
	}
	var open []string
	for range targets {
		r := <-results
		if !r.a.Blocked {
			open = append(open, fmt.Sprintf("%s %s (%s): %s after %s", r.t.Network, r.t.Addr, r.t.Why, r.a.Heard, r.took.Round(time.Millisecond)))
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
	Probe    Probe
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
	err := Check(ctx, w.Probe, w.Targets())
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
