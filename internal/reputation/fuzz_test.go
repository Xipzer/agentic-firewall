package reputation

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/config"
	"github.com/Xipzer/agentic-firewall/internal/netx"
)

var fuzzProtected = []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32"), netip.MustParsePrefix("9.9.9.0/24"), netip.MustParsePrefix("2606:4700:4700::1111/128")}

// Whatever a feed contains, what survives sanitising is never protected,
// never reserved (the LAN), never wider than policy, never wider than the
// entry it came from, and collapsed so the kernel accepts it.
func FuzzParseSanitize(f *testing.F) {
	for _, s := range []string{"0.0.0.0/0\n::/0\n10.0.0.0/8\n1.1.1.0/24\n45.9.20.7\n", "::ffff:1.1.1.1\n::ffff:0.0.0.0/96\n::ffff:45.9.20.0/120\n",
		`[{"ipv4":"1.1.1.1"},{"cidr":"9.9.0.0/16"},{"ip":"45.9.20.7/33"}]`, `{"cidr":"2606:4700::/32"}` + "\n{\"x\":1}\n", "45.9.20.7\t9\n45.9.20.8\t1\n", "fe80::1%eth0\n2a06:1280::/29 ; SBL\n"} {
		f.Add(s, 0)
		f.Add(s, 5)
	}
	f.Fuzz(func(t *testing.T, feed string, minScore int) {
		raw, _ := Parse(strings.NewReader(feed), minScore)
		in := map[netip.Prefix]bool{}
		for _, p := range raw {
			if !p.IsValid() || p.Addr().Is4In6() || p != p.Masked() {
				t.Fatalf("parser produced %v", p)
			}
			in[p] = true
		}
		out, _ := Sanitize(raw, fuzzProtected, 16, 32)
		for i, p := range out {
			switch {
			case !in[p]:
				t.Fatalf("%v is not one of the feed's own entries", p)
			case netx.Overlaps(p, fuzzProtected):
				t.Fatalf("%v overlaps a protected subject", p)
			case netx.Reserved(p):
				t.Fatalf("%v is reserved space", p)
			case p.Addr().Is4() && p.Bits() < 16 || p.Addr().Is6() && p.Bits() < 32:
				t.Fatalf("%v is wider than policy", p)
			}
			for _, q := range out[:i] {
				if q.Overlaps(p) {
					t.Fatalf("%v and %v overlap; the kernel would refuse the set", q, p)
				}
			}
		}
	})
}

func tlsManager(t *testing.T, h http.HandlerFunc, timeout time.Duration) (*Manager, config.Feed, *httptest.Server) {
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	f := config.Feed{Name: "bl", URL: srv.URL + "/list.txt", Action: "drop", Direction: "in"}
	m := NewManager([]config.Feed{f}, t.TempDir(), 8, 16, func() []netip.Prefix { return nil })
	m.client = srv.Client()
	m.client.Timeout = timeout
	return m, f, srv
}

// A feed that never ends (or claims a gigabyte) is cut at 32 MiB, refused,
// and costs bounded memory; the last good copy stays.
func TestEndlessFeedIsRefusedWithBoundedMemory(t *testing.T) {
	good := true
	m, f, _ := tlsManager(t, func(w http.ResponseWriter, r *http.Request) {
		if good {
			w.Write([]byte(strings.Join(ips(200, 0), "\n")))
			return
		}
		w.Header().Set("Content-Length", "1073741824")
		line := []byte(strings.Repeat("45.9.20.7\n", 6553))
		for {
			if _, err := w.Write(line); err != nil {
				return
			}
		}
	}, 30*time.Second)
	if err := m.Refresh(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	good = false
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	err := m.Refresh(context.Background(), f)
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "32 MiB") {
		t.Fatalf("endless feed: %v", err)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 256<<20 {
		t.Fatalf("an endless feed cost %d MiB", grew>>20)
	}
	if n := len(m.Lists().DropIn); n != 200 {
		t.Fatalf("last good copy lost: %d entries", n)
	}
}

// A server that trickles its answer cannot hold the refresh forever.
func TestSlowLorisFeedTimesOut(t *testing.T) {
	m, f, _ := tlsManager(t, func(w http.ResponseWriter, r *http.Request) {
		for {
			if _, err := w.Write([]byte("4")); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}, time.Second)
	start := time.Now()
	if err := m.Refresh(context.Background(), f); err == nil {
		t.Fatal("trickled feed accepted")
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("refresh took %v", took)
	}
}

// One absurdly long line must not end the parse: the rest still counts.
func TestOverlongLineDoesNotTruncateFeed(t *testing.T) {
	in := "45.9.20.7\n" + strings.Repeat("x", 2<<20) + "\n45.9.20.8\n"
	got, bad := Parse(strings.NewReader(in), 0)
	if strs(got) != "45.9.20.7/32 45.9.20.8/32" || bad != 1 {
		t.Fatalf("got %q, %d unparsed", strs(got), bad)
	}
}
