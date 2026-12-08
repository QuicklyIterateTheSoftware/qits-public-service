package egress

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The batch is one transaction: begin, the table made fresh, the output
// chain with policy drop, four rules, end; every change is acknowledged.
func TestTheBatchHoldsTheRules(t *testing.T) {
	raw, acks := Batch(100)
	msgs, err := syscall.ParseNetlinkMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	var types []uint16
	for _, m := range msgs {
		types = append(types, m.Header.Type)
	}
	want := []uint16{0x10, 10<<8 | 0, 10<<8 | 2, 10<<8 | 0, 10<<8 | 3, 10<<8 | 6, 10<<8 | 6, 10<<8 | 6, 10<<8 | 6, 0x11}
	if len(types) != len(want) {
		t.Fatalf("messages %x, want %x", types, want)
	}
	for i := range want {
		if types[i] != want[i] {
			t.Fatalf("messages %x, want %x", types, want)
		}
	}
	if len(acks) != 8 || acks[0] != 101 || acks[7] != 108 {
		t.Fatalf("acknowledged %v", acks)
	}
	chain := msgs[4].Data
	for _, part := range [][]byte{
		attr(nftaChainPolicy, be32(nfDrop)),
		attr(nftaChainType, str("filter")),
		nested(nftaChainHook, attr(nftaHookHooknum, be32(nfInetLocalOut)), attr(nftaHookPrio, be32(0))),
	} {
		if !bytes.Contains(chain, part) {
			t.Errorf("the chain lacks %x", part)
		}
	}
	if msgs[1].Data[0] != nfprotoInet {
		t.Errorf("the table is not inet: %d", msgs[1].Data[0])
	}
	// The established rule accepts only established and related.
	if !bytes.Contains(msgs[5].Data, host32(ctStateEstablished|ctStateRelated)) || !bytes.Contains(msgs[5].Data, str("ct")) {
		t.Error("the first rule does not test ct state established,related")
	}
	// Loopback: only 127.0.0.1 and ::1, so not Docker's DNS on 127.0.0.11.
	if !bytes.Contains(msgs[6].Data, []byte{127, 0, 0, 1}) || !bytes.Contains(msgs[7].Data, append(make([]byte, 15), 1)) {
		t.Error("the loopback rules do not name 127.0.0.1 and ::1")
	}
	if !bytes.Contains(msgs[8].Data, str("reject")) {
		t.Error("TCP is not rejected")
	}
}

func TestBlockedIsOnlyTheRulesAnswer(t *testing.T) {
	for _, c := range []struct {
		err  error
		took time.Duration
		want bool
	}{
		{syscall.EPERM, 0, true},
		{syscall.EHOSTUNREACH, 10 * time.Millisecond, true},
		{syscall.EHOSTUNREACH, 3 * time.Second, false}, // a real "no route", after the neighbour lookup
		{syscall.ECONNREFUSED, 0, false},
		{syscall.ENETUNREACH, 0, false},
		{errors.New("i/o timeout"), 2 * time.Second, false},
		{nil, 0, false},
	} {
		if got := Blocked(c.err, c.took); got != c.want {
			t.Errorf("%v after %s: blocked %v, want %v", c.err, c.took, got, c.want)
		}
	}
}

func fakeDial(open map[string]error) Dial {
	return func(_ context.Context, _, addr string) error {
		if err, ok := open[addr]; ok {
			return err
		}
		return syscall.EPERM
	}
}

// The self-check names every target the rules let through, logs ERROR, and
// readiness is DOWN until a check passed and whenever the last failed.
func TestTheSelfCheckFailsReadinessWhenAConnectionPasses(t *testing.T) {
	targets := Targets([]byte{172, 18, 0, 1}, true)
	if len(targets) != 6 {
		t.Fatalf("targets %v", targets)
	}
	var log strings.Builder
	open := map[string]error{}
	w := &Watch{Dial: fakeDial(open), Targets: func() []Target { return targets }, Log: slog.New(slog.NewJSONHandler(&log, nil))}
	if w.Ready(context.Background()) == nil {
		t.Fatal("ready before any check")
	}
	if err := w.Once(context.Background()); err != nil || w.Ready(context.Background()) != nil {
		t.Fatalf("all blocked: %v", err)
	}
	open["172.18.0.1:2377"] = nil
	open["192.0.2.1:443"] = syscall.ECONNREFUSED
	err := w.Once(context.Background())
	if err == nil || !strings.Contains(err.Error(), "172.18.0.1:2377") || !strings.Contains(err.Error(), "192.0.2.1:443") {
		t.Fatalf("an open connection passed the check: %v", err)
	}
	if w.Ready(context.Background()) == nil {
		t.Fatal("ready while a connection passes")
	}
	if !strings.Contains(log.String(), `"level":"ERROR"`) || !strings.Contains(log.String(), `"event":"egress-open"`) {
		t.Fatalf("no ERROR line: %s", log.String())
	}
}

// Outside the lock (this test process: no rules, privileges of its own)
// both checks of the second stage fail, so the service would not start.
func TestAnUnlockedProcessWouldNotStart(t *testing.T) {
	if err := Check(context.Background(), DialNet, Targets(DefaultGateway())); err == nil {
		t.Fatal("the self-check passed without the rules")
	}
	if err := SelfUnprivileged(); err == nil {
		t.Fatal("the test process counts as unprivileged")
	}
}

func TestOnlyAnEmptyStatusIsUnprivileged(t *testing.T) {
	good := `Name:	qits-public
Uid:	1001	1001	1001	1001
Gid:	1001	1001	1001	1001
CapInh:	0000000000000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	0000000000000000
CapAmb:	0000000000000000
NoNewPrivs:	1
`
	if err := ReadStatus(strings.NewReader(good)).Unprivileged(); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"root":            strings.Replace(good, "Uid:	1001	1001	1001	1001", "Uid:	1001	0	1001	1001", 1),
		"root group":      strings.Replace(good, "Gid:	1001	1001", "Gid:	0	1001", 1),
		"a bounding set":  strings.Replace(good, "CapBnd:	0000000000000000", "CapBnd:	0000000000001000", 1),
		"an effective":    strings.Replace(good, "CapEff:	0000000000000000", "CapEff:	0000000000001000", 1),
		"an ambient":      strings.Replace(good, "CapAmb:	0000000000000000", "CapAmb:	0000000000000001", 1),
		"no no_new_privs": strings.Replace(good, "NoNewPrivs:	1", "NoNewPrivs:	0", 1),
		"nothing":         "",
	} {
		if err := ReadStatus(strings.NewReader(bad)).Unprivileged(); err == nil {
			t.Errorf("%s: counted as unprivileged", name)
		}
	}
}

func TestTheDefaultGatewayIsRead(t *testing.T) {
	route := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth1\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n" +
		"eth1\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
	if gw := gatewayFrom(strings.NewReader(route)); gw.String() != "172.18.0.1" {
		t.Fatalf("gateway %v", gw)
	}
	v6 := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n"
	lo := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n"
	if !ipv6DefaultFrom(strings.NewReader(v6)) || ipv6DefaultFrom(strings.NewReader(lo)) {
		t.Fatal("the IPv6 default route is misread")
	}
}
