package crosstalk

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/afp"
	"github.com/Xipzer/agentic-firewall/internal/config"
)

var key = []byte("0123456789abcdef0123456789abcdef")

func bus(now time.Time) *Bus {
	b := New("gw", key, config.Crosstalk{MaxSkew: config.Duration(2 * time.Minute), PerMinute: 3,
		Peers: []config.Peer{{Node: "pc", URL: "http://pc", Trust: 0.8}}})
	b.now = func() time.Time { return now }
	return b
}

func signed(t *testing.T, node string, k []byte, v *afp.Verdict) *http.Request {
	body, _ := json.Marshal(v)
	r := httptest.NewRequest(http.MethodPost, Path, bytes.NewReader(body))
	r.Header.Set("X-AFP-Node", node)
	r.Header.Set("X-AFP-Signature", Sign(k, node, body))
	return r
}

func verdict(node string, ts time.Time) *afp.Verdict {
	v := &afp.Verdict{Envelope: afp.NewEnvelope(afp.TypeVerdict, afp.Source{Tier: afp.TierFast, Agent: "h", Node: node}),
		Subject: afp.Subject{Kind: afp.SubjectHost, Value: "45.9.20.7"}, Action: afp.ActionDrop, Confidence: 0.9, TTL: "10m", Reason: "x"}
	v.TS = ts
	return v
}

func TestReceiveRules(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		req  func() *http.Request
		code int
	}{
		{"valid", func() *http.Request { return signed(t, "pc", key, verdict("pc", now)) }, http.StatusAccepted},
		{"unknown peer", func() *http.Request { return signed(t, "evil", key, verdict("evil", now)) }, http.StatusForbidden},
		{"wrong key", func() *http.Request {
			return signed(t, "pc", []byte("ffffffffffffffffffffffffffffffff"), verdict("pc", now))
		}, http.StatusUnauthorized},
		{"node mismatch", func() *http.Request { return signed(t, "pc", key, verdict("gw", now)) }, http.StatusBadRequest},
		{"stale", func() *http.Request { return signed(t, "pc", key, verdict("pc", now.Add(-10*time.Minute))) }, http.StatusBadRequest},
		{"relayed", func() *http.Request {
			v := verdict("pc", now)
			v.Hops = 1
			return signed(t, "pc", key, v)
		}, http.StatusBadRequest},
		{"invalid verdict", func() *http.Request {
			v := verdict("pc", now)
			v.TTL = ""
			return signed(t, "pc", key, v)
		}, http.StatusBadRequest},
	}
	for _, c := range cases {
		b := bus(now)
		w := httptest.NewRecorder()
		b.ServeHTTP(w, c.req())
		if w.Code != c.code {
			t.Errorf("%s: code %d, want %d (%s)", c.name, w.Code, c.code, w.Body)
		}
	}
}

func TestReplayAndRateLimit(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	b := bus(now)
	v := verdict("pc", now)
	w := httptest.NewRecorder()
	b.ServeHTTP(w, signed(t, "pc", key, v))
	w = httptest.NewRecorder()
	b.ServeHTTP(w, signed(t, "pc", key, v))
	if w.Code != http.StatusConflict {
		t.Fatalf("replay: %d", w.Code)
	}
	for i := 0; i < 3; i++ {
		w = httptest.NewRecorder()
		b.ServeHTTP(w, signed(t, "pc", key, verdict("pc", now)))
	}
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("rate limit: %d", w.Code)
	}
	r := <-b.Inbox
	if r.Verdict.Hops != 1 || r.Peer.Trust != 0.8 {
		t.Fatalf("received verdict not stamped: %+v", r)
	}
}

func TestUnsetClockSkipsFreshness(t *testing.T) {
	b := bus(time.Unix(0, 0)) // a Pi before NTP
	w := httptest.NewRecorder()
	b.ServeHTTP(w, signed(t, "pc", key, verdict("pc", time.Now())))
	if w.Code != http.StatusAccepted {
		t.Fatalf("code %d", w.Code)
	}
}

func TestPublishNeverRelays(t *testing.T) {
	b := bus(time.Now())
	v := verdict("gw", time.Now())
	v.Hops = 1
	b.Publish(v)
	if len(b.outbox) != 0 {
		t.Fatal("relayed a received verdict")
	}
	v.Hops = 0
	b.Publish(v)
	if len(b.outbox) != 1 {
		t.Fatal("did not queue local verdict")
	}
}

func TestEndToEnd(t *testing.T) {
	now := time.Now()
	recv := New("pc", key, config.Crosstalk{MaxSkew: config.Duration(time.Minute), Peers: []config.Peer{{Node: "gw", Trust: 0.7}}})
	srv := httptest.NewServer(recv)
	defer srv.Close()
	send := New("gw", key, config.Crosstalk{Peers: []config.Peer{{Node: "pc", URL: srv.URL}}})
	ctx, cancel := contextWithTimeout(5 * time.Second)
	defer cancel()
	go send.Run(ctx)
	send.Publish(verdict("gw", now))
	select {
	case r := <-recv.Inbox:
		if r.Peer.Node != "gw" || r.Verdict.Subject.Value != "45.9.20.7" {
			t.Fatalf("%+v", r)
		}
	case <-ctx.Done():
		t.Fatal("verdict never arrived")
	}
}

// One dead or slow peer must not hold up verdicts to the others.
func TestSlowPeerDoesNotHoldUpOthers(t *testing.T) {
	now := time.Now()
	stuck := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-stuck }))
	defer slow.Close()
	defer close(stuck)
	recv := New("pc", key, config.Crosstalk{MaxSkew: config.Duration(time.Minute), PerMinute: 1000, Peers: []config.Peer{{Node: "gw", Trust: 0.7}}})
	fast := httptest.NewServer(recv)
	defer fast.Close()
	send := New("gw", key, config.Crosstalk{Peers: []config.Peer{{Node: "nas", URL: slow.URL}, {Node: "pc", URL: fast.URL}}})
	ctx, cancel := contextWithTimeout(10 * time.Second)
	defer cancel()
	go send.Run(ctx)
	for i := 0; i < 10; i++ {
		send.Publish(verdict("gw", now))
	}
	deadline := time.After(2 * time.Second)
	for got := 0; got < 10; got++ {
		select {
		case <-recv.Inbox:
		case <-deadline:
			t.Fatalf("only %d of 10 verdicts reached the healthy peer while another hung", got)
		}
	}
}

// A peer's identity is its key. A node that holds one peer's key, or the
// old mesh-wide key, cannot pass itself off as a different peer.
func TestEachPeerIsBoundToItsOwnKey(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	write := func(name, k string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(k+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	kPC, kNAS := strings.Repeat("a", 64), strings.Repeat("b", 64)
	c := config.Crosstalk{MaxSkew: config.Duration(2 * time.Minute), PerMinute: 100, KeyFile: write("shared", string(key)),
		Peers: []config.Peer{{Node: "pc", Trust: 0.1, KeyFile: write("pc", kPC)}, {Node: "nas", Trust: 0.95, KeyFile: write("nas", kNAS)},
			{Node: "old", Trust: 0.5}}}
	keys, err := LoadKeys(c)
	if err != nil {
		t.Fatal(err)
	}
	if got := keys.Shared(); len(got) != 1 || got[0] != "old" {
		t.Fatalf("peers still on the shared key: %v", got)
	}
	b := NewKeyed("gw", keys, c)
	b.now = func() time.Time { return now }
	for _, x := range []struct {
		as, with string
		code     int
	}{
		{"nas", kPC, http.StatusUnauthorized},         // the camera signing as the NAS
		{"nas", string(key), http.StatusUnauthorized}, // the old shared key
		{"nas", kNAS, http.StatusAccepted},
		{"pc", kPC, http.StatusAccepted},
		{"old", string(key), http.StatusAccepted}, // not moved yet: still works, with a warning at start
		{"old", kPC, http.StatusUnauthorized},
	} {
		w := httptest.NewRecorder()
		b.ServeHTTP(w, signed(t, x.as, []byte(x.with), verdict(x.as, now)))
		if w.Code != x.code {
			t.Errorf("as %s: code %d, want %d", x.as, w.Code, x.code)
		}
	}
	// Two peers given the same key could sign as each other.
	c.Peers[1].KeyFile = c.Peers[0].KeyFile
	if _, err := LoadKeys(c); err == nil {
		t.Fatal("two peers sharing one key file accepted")
	}
	c.Peers[1].KeyFile = c.KeyFile
	if _, err := LoadKeys(c); err == nil {
		t.Fatal("a peer key equal to the shared key accepted")
	}
	c.KeyFile, c.Peers[1].KeyFile = "", write("nas", kNAS)
	if _, err := LoadKeys(c); err == nil {
		t.Fatal("a peer with no key at all accepted")
	}
}
