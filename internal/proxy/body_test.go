package proxy

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type afterReturn struct {
	http.ResponseWriter
	returned atomic.Bool
	touched  atomic.Int32
}

func (w *afterReturn) SetReadDeadline(time.Time) error {
	if w.returned.Load() {
		w.touched.Add(1)
	}
	return nil
}

// A read that is on its way when the handler returns, and one that begins later, leave the response alone.
func TestTheBodyLeavesAFinishedResponseAlone(t *testing.T) {
	w := &afterReturn{ResponseWriter: httptest.NewRecorder()}
	pr, pw := io.Pipe()
	h := &Handler{}
	body := &meteredBody{ctx: t.Context(), ReadCloser: pr, rc: http.NewResponseController(w), m: h.meter(time.Now().Add(time.Minute)),
		prog: &progress{}, window: time.Second}
	read := make(chan error)
	go func() { _, err := body.Read(make([]byte, 10)); read <- err }()
	_, _ = io.Copy(pw, strings.NewReader("x")) // the first read is over
	if err := <-read; err != nil {
		t.Fatal(err)
	}
	go func() { _, err := body.Read(make([]byte, 10)); read <- err }()
	time.Sleep(50 * time.Millisecond) // it waits for the client
	body.end()
	w.returned.Store(true)
	_, _ = io.Copy(pw, strings.NewReader("y"))
	if err := <-read; err != nil {
		t.Error(err)
	}
	if _, err := body.Read(make([]byte, 10)); !errors.Is(err, http.ErrBodyReadAfterClose) {
		t.Errorf("a read after the handler: %v", err)
	}
	if n := w.touched.Load(); n != 0 {
		t.Errorf("the finished response was touched %d times", n)
	}
}
