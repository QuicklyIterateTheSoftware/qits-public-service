package server_test

// Review 11 of 8c314a6: a registration that sends its certificate and then
// one record holding only the first bytes of CertificateVerify, padded, was
// not judged stalled until afterCheck (1 s): the byte count took the padded
// record for the rest of the flight. Now a handshake that has not ended
// flightGap after its check is stalled, whatever the client sent.

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"hash"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/server"
)

func expandLabel(secret []byte, label string, ctx []byte, n int) []byte {
	full := "tls13 " + label
	info := []byte{byte(n >> 8), byte(n), byte(len(full))}
	info = append(info, full...)
	info = append(info, byte(len(ctx)))
	info = append(info, ctx...)
	out, err := hkdf.Expand(sha256.New, secret, string(info), n)
	if err != nil {
		panic(err)
	}
	return out
}

type trafficKey struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

func newTrafficKey(secret []byte) *trafficKey {
	block, _ := aes.NewCipher(expandLabel(secret, "key", nil, 16))
	aead, _ := cipher.NewGCM(block)
	return &trafficKey{aead: aead, iv: expandLabel(secret, "iv", nil, 12)}
}

func (k *trafficKey) nonce() []byte {
	n := append([]byte(nil), k.iv...)
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], k.seq)
	for i := range 8 {
		n[4+i] ^= s[i]
	}
	k.seq++
	return n
}

func (k *trafficKey) seal(inner []byte) []byte {
	hdr := []byte{23, 3, 3, 0, 0}
	binary.BigEndian.PutUint16(hdr[3:], uint16(len(inner)+16))
	return append(hdr, k.aead.Seal(nil, k.nonce(), inner, hdr)...)
}

func (k *trafficKey) open(hdr, body []byte) ([]byte, error) {
	return k.aead.Open(nil, k.nonce(), body, hdr)
}

func readRec(r *bufio.Reader) (hdr, body []byte, err error) {
	hdr = make([]byte, 5)
	if _, err = io.ReadFull(r, hdr); err != nil {
		return
	}
	body = make([]byte, int(hdr[3])<<8|int(hdr[4]))
	_, err = io.ReadFull(r, body)
	return
}

func u24(n int) []byte { return []byte{byte(n >> 16), byte(n >> 8), byte(n)} }

func hsMsg(typ byte, body []byte) []byte {
	return append(append([]byte{typ}, u24(len(body))...), body...)
}

// trickRegister dials addr from local, sends a TLS 1.3 ClientHello with
// ALPN qits-public/1, the certificate certDER (no private key needed), and
// then, in the same write, one record holding only the 4-byte header of a
// CertificateVerify, padded to pad bytes. It returns when the server closes
// the connection, and how long after the certificate was sent that was.
func trickRegister(addr, local string, certDER []byte, pad int) (time.Duration, error) {
	d := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}}
	c, err := d.Dial("tcp", addr)
	resetOnClose(c, err)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	var tr hash.Hash = sha256.New()
	// ClientHello
	var ext []byte
	addExt := func(typ uint16, data []byte) {
		ext = binary.BigEndian.AppendUint16(ext, typ)
		ext = binary.BigEndian.AppendUint16(ext, uint16(len(data)))
		ext = append(ext, data...)
	}
	name := "public.qits.example.test"
	sni := binary.BigEndian.AppendUint16(nil, uint16(len(name)+3))
	sni = append(sni, 0)
	sni = binary.BigEndian.AppendUint16(sni, uint16(len(name)))
	addExt(0, append(sni, name...))
	addExt(10, []byte{0, 2, 0, 0x1d})
	addExt(13, []byte{0, 6, 4, 3, 8, 4, 8, 7})
	addExt(43, []byte{2, 3, 4})
	pub := priv.PublicKey().Bytes()
	ks := binary.BigEndian.AppendUint16(nil, uint16(4+len(pub)))
	ks = append(ks, 0, 0x1d, 0, byte(len(pub)))
	addExt(51, append(ks, pub...))
	alpn := "qits-public/1"
	addExt(16, append([]byte{0, byte(len(alpn) + 1), byte(len(alpn))}, alpn...))
	body := []byte{3, 3}
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body = append(body, rnd...)
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	body = append(body, 32)
	body = append(body, sid...)
	body = append(body, 0, 2, 0x13, 0x01, 1, 0)
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)
	ch := hsMsg(1, body)
	tr.Write(ch)
	rec := append([]byte{22, 3, 1}, byte(len(ch)>>8), byte(len(ch)))
	if _, err := c.Write(append(rec, ch...)); err != nil {
		return 0, err
	}
	r := bufio.NewReader(c)
	// ServerHello
	var sh []byte
	for sh == nil {
		hdr, b, err := readRec(r)
		if err != nil {
			return 0, fmt.Errorf("server hello: %w", err)
		}
		if hdr[0] == 22 {
			sh = b
		} else if hdr[0] == 21 {
			return 0, fmt.Errorf("alert %v", b)
		}
	}
	tr.Write(sh)
	p := sh[4+2+32:]
	p = p[1+int(p[0]):]
	p = p[2+1+2:]
	var serverPub []byte
	for len(p) >= 4 {
		typ, n := binary.BigEndian.Uint16(p), int(binary.BigEndian.Uint16(p[2:]))
		if typ == 51 {
			serverPub = p[4+4 : 4+n]
		}
		p = p[4+n:]
	}
	sp, err := ecdh.X25519().NewPublicKey(serverPub)
	if err != nil {
		return 0, fmt.Errorf("server key share: %w", err)
	}
	shared, _ := priv.ECDH(sp)
	early, _ := hkdf.Extract(sha256.New, make([]byte, 32), nil)
	empty := sha256.Sum256(nil)
	hs, _ := hkdf.Extract(sha256.New, shared, expandLabel(early, "derived", empty[:], 32))
	th := tr.Sum(nil)
	ck := newTrafficKey(expandLabel(hs, "c hs traffic", th, 32))
	sk := newTrafficKey(expandLabel(hs, "s hs traffic", th, 32))
	// The server's encrypted flight, up to its Finished.
	var buf []byte
	finished := false
	for !finished {
		hdr, b, err := readRec(r)
		if err != nil {
			return 0, fmt.Errorf("server flight: %w", err)
		}
		if hdr[0] == 20 {
			continue
		}
		if hdr[0] != 23 {
			return 0, fmt.Errorf("record type %d", hdr[0])
		}
		pt, err := sk.open(hdr, b)
		if err != nil {
			return 0, err
		}
		i := len(pt) - 1
		for i >= 0 && pt[i] == 0 {
			i--
		}
		buf = append(buf, pt[:i]...)
		for len(buf) >= 4 {
			n := int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
			if len(buf) < 4+n {
				break
			}
			tr.Write(buf[:4+n])
			if buf[0] == 20 {
				finished = true
			}
			buf = buf[4+n:]
		}
	}
	// Certificate (empty request context), then the first 4 bytes of a
	// CertificateVerify alone in a padded record: one write.
	entry := append(u24(len(certDER)), certDER...)
	entry = append(entry, 0, 0)
	certMsg := hsMsg(11, append([]byte{0}, append(u24(len(entry)), entry...)...))
	out := []byte{20, 3, 3, 0, 1, 1} // the compatibility change_cipher_spec
	out = append(out, ck.seal(append(certMsg, 22))...)
	frag := append([]byte{15, 0, 0, 72}, 22)
	frag = append(frag, make([]byte, pad)...)
	out = append(out, ck.seal(frag)...)
	sent := time.Now()
	if _, err := c.Write(out); err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, c)
	return time.Since(sent), nil
}

// The certified set is full of such connections (2 places, two sources).
// 300 ms later (past flightGap 100 ms and checkedGrace 250 ms) an honest
// registration from a third address comes. With the trick it is refused
// as busy; with plainly withheld CertificateVerify (the README's stalled
// flight) it goes through.
func TestReview11TrickBlocksAnotherAddress(t *testing.T) {
	for _, mode := range []string{"withheld", "trick"} {
		t.Run(mode, func(t *testing.T) {
			e := startLimited(t, 0, func(f *server.Front) {
				f.MaxPending, f.MaxPendingPerSource = 4, 2 // certified: 2 in all, 1 per source
			})
			var wg sync.WaitGroup
			for i := range 2 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					from := "127.0.0." + strconv.Itoa(10+i)
					if mode == "trick" {
						_, _ = trickRegister(e.addr, from, e.good.Certificate[0], 200)
						return
					}
					d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
					raw, err := d.Dial("tcp", e.addr)
					resetOnClose(raw, err)
					if err != nil {
						return
					}
					defer raw.Close()
					c := tls.Client(&cutConn{Conn: raw}, &tls.Config{InsecureSkipVerify: true, ServerName: "public.qits.example.test",
						NextProtos: []string{"qits-public/1"}, Certificates: []tls.Certificate{e.good}})
					_ = c.SetDeadline(time.Now().Add(3 * time.Second))
					_ = c.Handshake()
					_, _ = raw.Read(make([]byte, 1))
				}()
			}
			time.Sleep(300 * time.Millisecond)
			ok := registersSlowly(e, "127.0.0.2", 0)
			t.Logf("%s: honest registration from another address 300 ms later: %v", mode, ok)
			if !ok {
				t.Errorf("%s: an honest registration from another address was refused", mode)
			}
			wg.Wait()
		})
	}
}

// trickRate is the attackers' dials a second in all.
const trickRate = 2000

// At the default caps (256 certified), attackers on 300 addresses that
// each dial again as soon as their connection ends, trickRate in all. Honest registrations
// from another address, 30 ms per read, 20 tries.
func TestReview11TrickFloodDefaults(t *testing.T) {
	for _, mode := range []string{"withheld", "trick"} {
		t.Run(mode, func(t *testing.T) {
			e := startLimited(t, 0, func(f *server.Front) {
				f.MaxHandshakesPerSource, f.MaxPendingPerSource, f.MaxPending, f.MaxHandshakes = 16, 64, 512, 256
			})
			var stop atomic.Bool
			var wg sync.WaitGroup
			var dials atomic.Int64
			// At most trickRate dials a second in all: unthrottled the rate,
			// and so the result, follows the machine's speed.
			tokens := make(chan struct{}, 100)
			go func() {
				tick := time.NewTicker(10 * time.Millisecond)
				defer tick.Stop()
				for !stop.Load() {
					<-tick.C
					for range trickRate / 100 {
						select {
						case tokens <- struct{}{}:
						default:
						}
					}
				}
			}()
			for i := range 300 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					from := fmt.Sprintf("127.0.%d.%d", 1+i/200, 10+i%200)
					for !stop.Load() {
						select {
						case <-tokens:
						case <-time.After(50 * time.Millisecond):
							continue
						}
						dials.Add(1)
						if mode == "trick" {
							if _, err := trickRegister(e.addr, from, e.good.Certificate[0], 200); err != nil {
								time.Sleep(20 * time.Millisecond)
							}
							continue
						}
						d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
						raw, err := d.Dial("tcp", e.addr)
						resetOnClose(raw, err)
						if err != nil {
							time.Sleep(20 * time.Millisecond)
							continue
						}
						c := tls.Client(&cutConn{Conn: raw}, &tls.Config{InsecureSkipVerify: true, ServerName: "public.qits.example.test",
							NextProtos: []string{"qits-public/1"}, Certificates: []tls.Certificate{e.good}})
						_ = c.SetDeadline(time.Now().Add(3 * time.Second))
						_ = c.Handshake()
						_, _ = raw.Read(make([]byte, 1))
						raw.Close()
					}
				}()
			}
			time.Sleep(2 * time.Second)
			ok := 0
			for range 20 {
				if registersSlowly(e, "127.0.0.2", 30*time.Millisecond) {
					ok++
				}
			}
			stop.Store(true)
			wg.Wait()
			t.Logf("%s: %d attacker dials; honest registrations from another address %d of 20", mode, dials.Load(), ok)
			// At trickRate: 3 of 20 with the trick on 8c314a6, 17 to 20 now,
			// with and without the race detector.
			if ok < 12 {
				t.Errorf("%s: honest registrations from another address %d of 20, want at least 12", mode, ok)
			}
		})
	}
}
