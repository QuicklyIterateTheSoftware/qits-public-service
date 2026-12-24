package story_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"
)

// Services that answer before the end of a body, and clients that go away or send slowly, do not end the process: the
// transport reads the body in a goroutine of its own, also after the handler has returned, and a panic there is nobody's
// to recover. What each client gets is not checked, only that the service still answers afterwards.
func TestAnEarlyAnswerDoesNotEndTheProcess(t *testing.T) {
	e := start(t, options{})
	c := e.dial(t, "qits-githost-goservice")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			_, _ = io.CopyN(io.Discard, r.Body, 1000)
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("no"))
	}))
	mustClaim(t, c, "/githost/public")
	done := make(chan struct{})
	workers := 0
	for _, h2 := range []bool{false, true} {
		for n, method := range []string{http.MethodPost, http.MethodPut} {
			for k, how := range []string{"whole", "slow", "abort"} {
				workers++
				go func() {
					defer func() { done <- struct{}{} }()
					client := &http.Client{Transport: &http.Transport{DialContext: e.dialFrom(fmt.Sprintf("127.0.%d.%d", 1+n, 1+k)), ForceAttemptHTTP2: h2,
						TLSClientConfig: &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost}}}
					defer client.CloseIdleConnections()
					for i := range 80 {
						ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
						var body io.Reader = bytes.NewReader(make([]byte, 1+i*400))
						if how != "whole" {
							pr, pw := io.Pipe()
							body = pr
							go func() {
								for range 4 {
									_, _ = pw.Write(make([]byte, 1+i*100))
									time.Sleep(time.Duration(i%5) * time.Millisecond)
								}
								if how == "abort" {
									stop()
								}
								_ = pw.Close()
							}()
						}
						r, _ := http.NewRequestWithContext(ctx, method, e.publicURL+"/githost/public/x", body)
						if res, err := client.Do(r); err == nil {
							_, _ = io.Copy(io.Discard, res.Body)
							_ = res.Body.Close()
						}
						stop()
					}
				}()
			}
		}
	}
	for range workers {
		<-done
	}
	// The service keeps the streams that it answered early for half a second, and until then the session may be full.
	code := 0
	for range 20 {
		if code = e.getFrom("127.0.3.1", "/githost/public/x"); code == http.StatusForbidden {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Errorf("afterwards the service answers %d", code)
}
