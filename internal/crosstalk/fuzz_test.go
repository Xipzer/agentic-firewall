package crosstalk

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/afp"
	"github.com/Xipzer/agentic-firewall/internal/config"
)

// Whatever a peer sends, correctly signed or not, the bus never panics, only
// passes on valid, unrelayed verdicts from the peer that signed them, marks
// them as relayed, and keeps its replay cache bounded.
func FuzzServeHTTP(f *testing.F) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	good, _ := json.Marshal(verdict("pc", now))
	f.Add(good, true, "pc")
	f.Add(good, false, "pc")
	f.Add([]byte(`{"afp":"0.1","type":"verdict","id":"`+strings.Repeat("x", 4000)+`","ts":"2026-11-18T12:00:00Z","source":{"tier":"fast","agent":"h","node":"pc"},"subject":{"kind":"host","value":"45.9.20.7"},"action":"drop","confidence":0.9,"ttl":"10m","reason":"x"}`), true, "pc")
	f.Add([]byte(`{"afp":"0.1","type":"verdict","id":"v","ts":"2026-11-18T12:00:00Z","source":{"tier":"human","agent":"h","node":"pc"},"subject":{"kind":"prefix","value":"::ffff:1.1.1.1/8"},"action":"allow","confidence":1,"reason":"x"}`), true, "pc")
	f.Fuzz(func(t *testing.T, body []byte, sign bool, node string) {
		b := bus(now)
		r := httptest.NewRequest(http.MethodPost, Path, bytes.NewReader(body))
		r.Header.Set("X-AFP-Node", node)
		if sign {
			r.Header.Set("X-AFP-Signature", Sign(key, node, body))
		}
		w := httptest.NewRecorder()
		b.ServeHTTP(w, r)
		if w.Code != http.StatusAccepted {
			if len(b.Inbox) != 0 {
				t.Fatalf("rejected (%d) but delivered", w.Code)
			}
			return
		}
		if !sign || node != "pc" {
			t.Fatalf("accepted an unsigned message or one from unknown peer %q", node)
		}
		got := <-b.Inbox
		v := got.Verdict
		if err := v.Validate(); err != nil {
			t.Fatalf("delivered an invalid verdict: %v", err)
		}
		if v.Hops != 1 || v.Source.Node != "pc" || got.Peer.Node != "pc" {
			t.Fatalf("delivered %+v from %+v", v, got.Peer)
		}
		if len(v.ID) > maxID || len(v.Refs) > maxRefs || len(body) > maxBody {
			t.Fatalf("delivered an oversized message: id %d, refs %d, body %d", len(v.ID), len(v.Refs), len(body))
		}
		if v.Subject.Kind != afp.SubjectFlow {
			if p, err := v.Subject.Prefix(); err != nil || !p.IsValid() {
				t.Fatalf("delivered subject %q that is not a prefix", v.Subject.Value)
			}
		}
	})
}

// A compromised peer floods: the bus keeps to the rate limit, never blocks
// the sender, and its replay cache stays a fixed size however long the IDs.
func TestPeerFloodIsBounded(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	b := New("gw", key, config.Crosstalk{MaxSkew: config.Duration(2 * time.Minute), PerMinute: 120,
		Peers: []config.Peer{{Node: "pc", URL: "http://pc", Trust: 0.8}}})
	clock := now
	b.now = func() time.Time { return clock }
	accepted := 0
	for i := 0; i < 20000; i++ {
		if i%500 == 0 {
			clock = clock.Add(time.Minute)
			for len(b.Inbox) > 0 {
				<-b.Inbox
			}
		}
		v := verdict("pc", clock)
		v.ID = fmt.Sprintf("ver_%d_%s", i, strings.Repeat("x", 100))
		w := httptest.NewRecorder()
		b.ServeHTTP(w, signed(t, "pc", key, v))
		if w.Code == http.StatusAccepted {
			accepted++
		}
	}
	if accepted > 40*120 {
		t.Fatalf("accepted %d over 40 minutes at 120/min", accepted)
	}
	if b.order.Len() > 8192 || len(b.seen) > 8192 {
		t.Fatalf("replay cache holds %d ids", len(b.seen))
	}
	long := verdict("pc", clock)
	long.ID = strings.Repeat("y", 10000)
	w := httptest.NewRecorder()
	b.ServeHTTP(w, signed(t, "pc", key, long))
	if w.Code == http.StatusAccepted {
		t.Fatal("accepted a 10 KB message id")
	}
}

// A sender that trickles its request is cut off instead of holding a
// connection (and a goroutine) open forever.
func TestSlowPeerIsCutOff(t *testing.T) {
	old := ReadTimeout
	ReadTimeout = 300 * time.Millisecond
	defer func() { ReadTimeout = old }()
	b := bus(time.Now())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := b.Server("")
	go srv.Serve(ln)
	defer srv.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: x\r\nX-AFP-Node: pc\r\nContent-Length: 100000\r\n\r\n", Path)
	start := time.Now()
	for time.Since(start) < 5*time.Second {
		if _, err := c.Write([]byte("x")); err != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if took := time.Since(start); took >= 5*time.Second {
		t.Fatalf("a trickling peer kept its connection for %v", took)
	}
}
