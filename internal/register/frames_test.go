package register

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func hdr(typ uint8, flags uint16, id, length uint32) []byte {
	h := make([]byte, headerSize)
	h[1] = typ
	binary.BigEndian.PutUint16(h[2:], flags)
	binary.BigEndian.PutUint32(h[4:], id)
	binary.BigEndian.PutUint32(h[8:], length)
	return h
}

// The guard follows frames that arrive split at any byte, and skips data
// payloads that look like headers.
func TestTheGuardFollowsSplitFrames(t *testing.T) {
	now := time.Unix(0, 0)
	g := &guard{now: func() time.Time { return now }, tokens: pingBurst}
	var b bytes.Buffer
	b.Write(hdr(typeWindow, flagSYN, 1, 0))
	// A payload full of ping and SYN headers is data, not frames.
	var fake bytes.Buffer
	for range 20 {
		fake.Write(hdr(typePing, flagSYN, 0, 1))
		fake.Write(hdr(typeData, flagSYN, 3, 0))
	}
	b.Write(hdr(typeData, 0, 1, uint32(fake.Len())))
	b.Write(fake.Bytes())
	for i := range pingBurst {
		b.Write(hdr(typePing, flagSYN, 0, uint32(i)))
	}
	b.Write(hdr(typePing, 2, 0, 9)) // an answer to our ping does not count
	for _, c := range b.Bytes() {
		if r := g.scan([]byte{c}); r != "" {
			t.Fatalf("refused %s", r)
		}
	}
	if r := g.scan(hdr(typePing, flagSYN, 0, 99)); r != PingFlood {
		t.Fatalf("ping past the burst: %q", r)
	}
	g.reason, g.tokens = "", 0
	now = now.Add(2 * pingEvery)
	if r := g.scan(hdr(typePing, flagSYN, 0, 1)); r != "" {
		t.Fatalf("a ping after the refill: %q", r)
	}
	if r := g.scan(hdr(typeWindow, flagSYN, 3, 0)); r != StreamOpened {
		t.Fatalf("a second stream: %q", r)
	}
}
