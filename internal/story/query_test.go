package story_test

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
)

// A query with a raw space, control byte or non-ASCII byte answers 400 and
// never reaches the service; any other reaches it as sent. HTTP/1.1 sends
// the bytes raw; Go's HTTP/2 client sends RawQuery as it is.
func TestAQueryWithRawBytesAnswers400(t *testing.T) {
	const path = "/onboarding/api/redeem/x"
	e := start(t, options{})
	c := e.dial(t, "qits-onboarding-service")
	// The service reads raw streams: Go's own server would answer 400 to a
	// request line with a space, and hide that it was forwarded.
	reached := make(chan string, 32) // every request line the service got
	go func() {
		for {
			st, err := c.Session.AcceptStream()
			if err != nil {
				return
			}
			go func() {
				defer st.Close()
				line, _ := bufio.NewReader(st).ReadString('\n')
				reached <- line
				_, _ = io.WriteString(st, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			}()
		}
	}()
	mustClaim(t, c, "/onboarding/api/redeem")

	_, port, _ := net.SplitHostPort(e.addr)
	h2 := func(q string) (int, error) {
		res, err := e.public.Do(&http.Request{Method: http.MethodGet, Header: http.Header{},
			URL: &url.URL{Scheme: "https", Host: net.JoinHostPort(publicHost, port), Path: path, RawQuery: q}})
		if err != nil {
			return 0, err
		}
		res.Body.Close()
		if res.ProtoMajor != 2 {
			t.Fatalf("%q went over %s, not HTTP/2", q, res.Proto)
		}
		return res.StatusCode, nil
	}
	h1 := func(q string) (int, error) { return e.raw(t, path+"?"+q), nil }

	for _, p := range []struct {
		name string
		send func(string) (int, error)
		// may tells that a query may fail without an answer.
		may map[string]bool
	}{
		{name: "HTTP/1.1", send: h1},
		{name: "HTTP/2", send: h2, may: map[string]bool{"a\tb": true, "a\x00b": true, "a\x7fb": true, "a\r\nX: y": true}},
	} {
		t.Run(p.name+"/refused", func(t *testing.T) {
			for _, q := range []string{"a b", "a\xfcb", "ü", "\xfc", "a\tb", "a\x00b", "a\x7fb", "a\r\nX: y"} {
				got, err := p.send(q)
				switch {
				case err != nil && p.may[q]:
					t.Logf("%q: %v", q, err)
				case err != nil:
					t.Errorf("%q: %v, want 400", q, err)
				case got != http.StatusBadRequest:
					t.Errorf("%q answered %d, want 400", q, got)
				}
			}
			if n := len(reached); n != 0 {
				t.Errorf("%d refused requests reached the service", n)
			}
			for len(reached) > 0 {
				<-reached
			}
		})
		t.Run(p.name+"/unchanged", func(t *testing.T) {
			for _, q := range []string{"a%20b", "a+b", "%C3%BC", `a"<>[]{}|\^` + "`", "a=1&b=2"} {
				got, err := p.send(q)
				if err != nil || got != http.StatusOK {
					t.Errorf("%q answered %d %v, want 200", q, got, err)
					continue
				}
				if seen, want := <-reached, "GET "+path+"?"+q+" HTTP/1.1\r\n"; seen != want {
					t.Errorf("the service got %q, want %q", seen, want)
				}
			}
		})
	}
}
