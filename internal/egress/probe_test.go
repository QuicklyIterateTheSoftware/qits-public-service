package egress

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

var (
	own4   = netip.MustParseAddr("172.17.0.2")
	own6   = netip.MustParseAddr("fd00::2")
	other4 = netip.MustParseAddr("172.17.0.1")
	other6 = netip.MustParseAddr("fd00::1")
)

// Only "administratively prohibited" from the socket's own address is the
// rules' reject.
func TestOnlyTheRulesOwnRejectIsBlocked(t *testing.T) {
	for name, c := range map[string]struct {
		e     icmpError
		local netip.Addr
		want  bool
	}{
		"the rules, IPv4":            {icmpError{syscall.EHOSTUNREACH, 2, 3, 13, own4}, own4, true},
		"the rules, IPv6":            {icmpError{syscall.EACCES, 3, 1, 1, own6}, own6, true},
		"no route, IPv4":             {icmpError{syscall.EHOSTUNREACH, 2, 3, 1, own4}, own4, false},
		"no route, IPv6":             {icmpError{syscall.EHOSTUNREACH, 3, 1, 3, own6}, own6, false},
		"another code, IPv4":         {icmpError{syscall.EHOSTUNREACH, 2, 3, 10, own4}, own4, false},
		"another type, IPv4":         {icmpError{syscall.EHOSTUNREACH, 2, 11, 13, own4}, own4, false},
		"another type, IPv6":         {icmpError{syscall.EACCES, 3, 3, 1, own6}, own6, false},
		"a foreign sender, IPv4":     {icmpError{syscall.EHOSTUNREACH, 2, 3, 13, other4}, own4, false},
		"a foreign sender, IPv6":     {icmpError{syscall.EACCES, 3, 1, 1, other6}, own6, false},
		"a local error, IPv4":        {icmpError{syscall.EHOSTUNREACH, 1, 3, 13, own4}, own4, false},
		"a local error, IPv6":        {icmpError{syscall.EACCES, 1, 1, 1, own6}, own6, false},
		"the IPv6 code over IPv4":    {icmpError{syscall.EACCES, 3, 1, 1, own4}, own4, false},
		"the IPv4 code over IPv6":    {icmpError{syscall.EHOSTUNREACH, 2, 3, 13, own6}, own6, false},
		"no local address":           {icmpError{syscall.EHOSTUNREACH, 2, 3, 13, netip.Addr{}}, netip.Addr{}, false},
		"unspecified addresses":      {icmpError{syscall.EHOSTUNREACH, 2, 3, 13, netip.IPv4Unspecified()}, netip.IPv4Unspecified(), false},
		"unspecified addresses, IP6": {icmpError{syscall.EACCES, 3, 1, 1, netip.IPv6Unspecified()}, netip.IPv6Unspecified(), false},
	} {
		if got := c.e.fromRules(c.local); got != c.want {
			t.Errorf("%s: %s at %s: blocked %v, want %v", name, c.e, c.local, got, c.want)
		}
	}
}

// extendedErr is the control message data as the kernel writes it.
func extendedErr(e icmpError) []byte {
	b := binary.NativeEndian.AppendUint32(nil, uint32(e.errno))
	b = append(b, e.origin, e.typ, e.code, 0)
	b = append(b, make([]byte, 8)...) // info, data
	if e.offender.Is4() {
		b = binary.NativeEndian.AppendUint16(b, syscall.AF_INET)
		b = append(b, 0, 0) // port
		b = append(b, e.offender.AsSlice()...)
		return append(b, make([]byte, 8)...)
	}
	b = binary.NativeEndian.AppendUint16(b, syscall.AF_INET6)
	b = append(b, 0, 0, 0, 0, 0, 0) // port, flow
	b = append(b, e.offender.AsSlice()...)
	return append(b, 0, 0, 0, 0) // scope
}

// control is one control message with its header (64-bit).
func control(level, option int, data []byte) []byte {
	b := binary.NativeEndian.AppendUint64(nil, uint64(syscall.CmsgLen(len(data))))
	b = binary.NativeEndian.AppendUint32(b, uint32(level))
	b = binary.NativeEndian.AppendUint32(b, uint32(option))
	b = append(b, data...)
	return append(b, make([]byte, syscall.CmsgSpace(len(data))-len(b))...)
}

func TestTheControlDataIsRead(t *testing.T) {
	for _, c := range []struct {
		level, option int
		e             icmpError
	}{
		{syscall.IPPROTO_IP, syscall.IP_RECVERR, icmpError{syscall.EHOSTUNREACH, 2, 3, 13, own4}},
		{syscall.IPPROTO_IPV6, syscall.IPV6_RECVERR, icmpError{syscall.EACCES, 3, 1, 1, own6}},
	} {
		data := extendedErr(c.e)
		oob := control(c.level, c.option, data)
		if got, err := parseControl(oob, syscall.MSG_ERRQUEUE, c.level, c.option); err != nil || got != c.e {
			t.Errorf("read %v, %v, want %v", got, err, c.e)
		}
		// A message of another kind before it is passed over.
		if got, err := parseControl(append(control(syscall.SOL_SOCKET, 99, make([]byte, 5)), oob...), 0, c.level, c.option); err != nil || got != c.e {
			t.Errorf("behind another message: read %v, %v, want %v", got, err, c.e)
		}

		// Everything incomplete is an error, never a verdict.
		if got, err := parseControl(oob, syscall.MSG_ERRQUEUE|syscall.MSG_CTRUNC, c.level, c.option); err == nil {
			t.Errorf("truncated by the kernel: read %v", got)
		}
		for n := range syscall.CmsgLen(len(data)) {
			if got, err := parseControl(oob[:n], 0, c.level, c.option); err == nil {
				t.Errorf("%d bytes of control data: read %v", n, got)
			}
		}
		for n := range data {
			if got, err := parseControl(control(c.level, c.option, data[:n]), 0, c.level, c.option); err == nil {
				t.Errorf("%d bytes of the error: read %v", n, got)
			}
		}
		if got, err := parseControl(control(syscall.SOL_SOCKET, c.option, data), 0, c.level, c.option); err == nil {
			t.Errorf("only another message: read %v", got)
		}
		// The sender's address family must be the socket's.
		wrong := append([]byte(nil), data...)
		binary.NativeEndian.PutUint16(wrong[16:], syscall.AF_UNSPEC)
		if got, err := parseControl(control(c.level, c.option, wrong), 0, c.level, c.option); err == nil {
			t.Errorf("no sender: read %v", got)
		}
	}
}

// Silence is repeated until an answer comes, and only silence: whatever is
// heard first, the rules' reject or anything else, is the verdict.
func TestOnlySilenceIsRepeated(t *testing.T) {
	blocked := Answer{Blocked: true, Heard: "ICMP type 3 code 13"}
	for _, c := range []struct {
		silent int
		then   Answer
	}{
		{0, blocked},
		{1, blocked},
		{9, blocked},
		{0, Answer{Heard: "connected"}},
		{0, Answer{Heard: "connection refused"}},
		{0, Answer{Heard: "ICMP type 3 code 1"}},
		{4, Answer{Heard: "ICMP type 3 code 1"}},
	} {
		synctest.Test(t, func(t *testing.T) {
			calls, began := 0, time.Now()
			got := repeatOnSilence(t.Context(), func(wait time.Duration) (Answer, bool) {
				calls++
				if calls <= c.silent {
					time.Sleep(wait)
					return Answer{}, true
				}
				if calls == c.silent+1 {
					return c.then, false
				}
				return blocked, false
			})
			if got != c.then || calls != c.silent+1 {
				t.Errorf("%d silent, then %v: %v after %d attempts", c.silent, c.then, got, calls)
			}
			if took := time.Since(began); took != time.Duration(c.silent)*250*time.Millisecond {
				t.Errorf("%d silent attempts took %s", c.silent, took)
			}
		})
	}
}

func TestSilenceInEveryAttemptIsNotBlocked(t *testing.T) {
	for _, c := range []struct {
		name     string
		overrun  time.Duration // what an attempt takes beyond its wait
		attempts int
	}{
		{"on time", 0, 10},
		{"slow attempts stay in the total", 375 * time.Millisecond, 4},
	} {
		synctest.Test(t, func(t *testing.T) {
			calls, began := 0, time.Now()
			got := repeatOnSilence(t.Context(), func(wait time.Duration) (Answer, bool) {
				calls++
				time.Sleep(wait + c.overrun)
				return Answer{}, true
			})
			if got.Blocked || got.Heard != fmt.Sprintf("nothing heard in %d attempts", c.attempts) || calls != c.attempts {
				t.Errorf("%s: %v after %d attempts, want %d", c.name, got, calls, c.attempts)
			}
			if took := time.Since(began); took != 2500*time.Millisecond {
				t.Errorf("%s: took %s", c.name, took)
			}
		})
	}
}

func TestAnEndedContextEndsTheProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	got := repeatOnSilence(ctx, func(time.Duration) (Answer, bool) {
		calls++
		cancel()
		return Answer{}, true
	})
	if got.Blocked || got.Heard != context.Canceled.Error() || calls != 1 {
		t.Fatalf("%v after %d attempts", got, calls)
	}
}

func TestUDPIsBlockedOnlyByEPERM(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{&net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("write", syscall.EPERM)}, true},
		{nil, false},
		{syscall.EACCES, false},
		{syscall.EHOSTUNREACH, false},
		{syscall.ENETUNREACH, false},
		{syscall.ECONNREFUSED, false},
		{errors.New("i/o timeout"), false},
	} {
		if got := udpAnswer(c.err); got.Blocked != c.want || got.Heard == "" {
			t.Errorf("%v: %+v, want blocked %v", c.err, got, c.want)
		}
	}
}

// The real sockets, on loopback: a listening port connects and a closed one
// refuses, each at the first attempt, and neither counts as blocked.
func TestTheSocketTellsConnectedFromRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Bound but not listening: the port refuses, and no one else can take it.
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	closed := fmt.Sprintf("127.0.0.1:%d", sa.(*syscall.SockaddrInet4).Port)

	for addr, want := range map[string]string{ln.Addr().String(): "connected", closed: "connection refused"} {
		if got := ProbeNet(t.Context(), "tcp", addr); got.Blocked || got.Heard != want {
			t.Errorf("%s: %+v, want %q", addr, got, want)
		}
		err := Check(t.Context(), ProbeNet, []Target{{"tcp", addr, "a test port"}})
		if err == nil || !strings.HasPrefix(err.Error(), "outbound connections are not blocked: tcp "+addr+" (a test port): "+want+" after ") {
			t.Errorf("the check says %v", err)
		}
	}
}

// A probe leaves no file descriptor open, whatever it heard.
func TestAProbeClosesItsSocket(t *testing.T) {
	if got := ProbeNet(t.Context(), "tcp", "not an address"); got.Blocked || got.Heard == "" {
		t.Fatalf("a bad address: %+v", got)
	}
	if got := ProbeNet(t.Context(), "sctp", "127.0.0.1:1"); got.Blocked || got.Heard == "" {
		t.Fatalf("an unknown network: %+v", got)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sockets := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	before := sockets()
	for range 20 {
		connectOnce(netip.MustParseAddrPort(ln.Addr().String()), time.Second)
	}
	if after := sockets(); after != before {
		t.Fatalf("%d file descriptors before, %d after 20 probes", before, after)
	}
}
