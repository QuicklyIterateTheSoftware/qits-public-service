package stats

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"
	"time"
)

// One summary line carries requests per prefix, 404s, 503s and the
// registration handshake counts, and the next interval starts at zero.
func TestTheSummaryLineCarriesTheCountsAndResets(t *testing.T) {
	var s Stats
	s.Served("/a")
	s.Served("/a")
	s.Served("/b")
	s.NotFound()
	s.Unavailable()
	s.Unavailable()
	s.BadRequest()
	s.HandshakeFailed()
	s.HandshakeBusy()
	s.HandshakeLogSuppressed()
	var buf bytes.Buffer
	s.Log(slog.New(slog.NewJSONHandler(&buf, nil)), 5*time.Minute)
	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatal(err)
	}
	served := line["served"].(map[string]any)
	if line["event"] != "summary" || served["/a"] != 2.0 || served["/b"] != 1.0 || line["notFound"] != 1.0 ||
		line["unavailable"] != 2.0 || line["badRequest"] != 1.0 || line["registrationHandshakesFailed"] != 1.0 ||
		line["registrationHandshakesBusy"] != 1.0 || line["registrationHandshakeLogsSuppressed"] != 1.0 || line["interval"] != "5m0s" {
		t.Fatalf("%s", buf.String())
	}
	if next := s.Take(); len(next.Served) != 0 || next.NotFound != 0 || next.Unavailable != 0 {
		t.Fatalf("not reset: %+v", next)
	}
	var none *Stats
	none.Served("/a") // a nil Stats counts nothing and does not panic
}
