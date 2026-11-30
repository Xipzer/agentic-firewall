package graph

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/afp"
)

var (
	fuzzHide = []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("fd00::/8"), netip.MustParsePrefix("1.1.1.1/32")}
	fuzzHidden = []string{"192.168.1.2", "10.0.0.5", "fd00::2", "fd12:3456::1", "1.1.1.1", "192.168.1.254", "::ffff:10.1.2.3"}
)

func isHex(c byte) bool   { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// visible reports whether out shows addr as a standalone address a reader
// would recognise: not glued to more digits or groups that make it a
// different number.
func visible(out, addr string) bool {
	lower := strings.ToLower(out)
	v6 := strings.Contains(addr, ":")
	for off := 0; ; {
		k := strings.Index(lower[off:], addr)
		if k < 0 {
			return false
		}
		k += off
		off = k + 1
		end := k + len(addr)
		var before, after, after2 byte
		if k > 0 {
			before = lower[k-1]
		}
		if end < len(lower) {
			after = lower[end]
		}
		if end+1 < len(lower) {
			after2 = lower[end+1]
		}
		if v6 {
			if isHex(before) || before == ':' || isHex(after) || after == ':' || after == '.' && isDigit(after2) {
				continue
			}
		} else if isDigit(before) || before == '.' || isDigit(after) || after == '.' && isDigit(after2) {
			continue
		}
		return true
	}
}

// Redaction must never leave a hidden address readable, whatever text is
// around it, and must leave text without hidden addresses alone.
func FuzzRedact(f *testing.F) {
	for _, s := range []string{"", " ", "id:", "add:", "a", "dead:", "::", "64:ff9b::", "1:2:3:4:5:6:", "[", "]:22/tcp", ":22", ".", "x=", "\n", "nodes: "} {
		for i := range fuzzHidden {
			f.Add(s, uint8(i), ".")
			f.Add(s, uint8(i), s)
		}
	}
	f.Fuzz(func(t *testing.T, pre string, which uint8, post string) {
		if len(pre)+len(post) > 4096 {
			return
		}
		addr := fuzzHidden[int(which)%len(fuzzHidden)]
		in := pre + addr + post
		key := []byte("k")
		out := Redact(in, fuzzHide, key)
		for _, h := range fuzzHidden {
			a := netip.MustParseAddr(h).Unmap()
			for _, form := range []string{h, a.String()} {
				if visible(out, form) {
					t.Fatalf("hidden %s still readable:\nin:  %q\nout: %q", form, in, out)
				}
			}
		}
		// Text in which nothing is hidden comes back as it was (bar dropped node lines).
		if plain := Redact(in, nil, key); !strings.Contains(in, "nodes: ") && plain != in {
			t.Fatalf("nothing to hide, but the text changed:\n%q\n%q", in, plain)
		}
	})
}

// Whatever a journal holds, loading it never panics, and indexes exactly
// the lines Decode accepts. Lines too long to buffer are skipped, not the
// end of the file.
func FuzzLoad(f *testing.F) {
	v := `{"afp":"0.1","type":"verdict","id":"ver_1","ts":"2026-11-18T03:00:00Z","source":{"tier":"fast","agent":"h","node":"n"},"subject":{"kind":"host","value":"103.77.1.9"},"action":"drop","confidence":0.9,"ttl":"10m","reason":"r","refs":["obs_1"],"class":"access.bruteforce"}`
	f.Add([]byte(v + "\n" + v[:40] + "\n" + v + "\n"))
	f.Add([]byte(`{"type":"escalation","subject":{"kind":"prefix","value":"::ffff:1.2.3.4/8"},"refs":["x"]}` + "\n"))
	f.Add([]byte(`{"type":"rule","provenance":{"verdicts":["","a"]}}` + "\n" + `{"type":"explanation","about":""}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		g := New(64)
		n := g.Load(bytes.NewReader(b))
		want := 0
		for _, l := range bytes.Split(b, []byte("\n")) {
			if Decode(l) != nil {
				want++
			}
		}
		if n != want {
			t.Fatalf("indexed %d messages, %d lines decode", n, want)
		}
		if g.Len() > 64 {
			t.Fatalf("graph holds %d nodes, cap 64", g.Len())
		}
		for id := range g.nodes {
			_ = g.Pack(id, 10)
		}
	})
}

// The graph stays bounded however many references messages carry to
// things it never sees.
func TestGraphMemoryIsBoundedByItsNodeCap(t *testing.T) {
	g := New(200)
	t0 := time.Date(2026, 11, 18, 3, 0, 0, 0, time.UTC)
	for i := 0; i < 5000; i++ {
		v := &afp.Verdict{Envelope: afp.Envelope{AFP: "0.1", Type: afp.TypeVerdict, ID: "ver_" + itoa(i), TS: t0.Add(time.Duration(i) * time.Second),
			Source: afp.Source{Tier: afp.TierFast, Agent: "h"}}, Subject: afp.Subject{Kind: afp.SubjectHost, Value: "103.77.1.9"},
			Action: afp.ActionDrop, Confidence: 0.9, TTL: "10m", Reason: "r"}
		for j := 0; j < 8; j++ {
			v.Refs = append(v.Refs, "obs_"+itoa(i)+"_"+itoa(j)) // observations that were not journaled
		}
		g.Ingest(v)
		g.Ingest(&afp.Explanation{Envelope: afp.Envelope{AFP: "0.1", Type: afp.TypeExplanation, ID: "exp_" + itoa(i), TS: v.TS,
			Source: v.Source}, About: v.ID, Summary: "s"})
	}
	if g.Len() > 200 {
		t.Fatalf("%d nodes", g.Len())
	}
	if len(g.in) > 10*200 || len(g.out) > 10*200 {
		t.Fatalf("edge index grew past the node cap: %d in, %d out for %d nodes", len(g.in), len(g.out), g.Len())
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

// A corrupt stretch longer than any record (a crash can leave one) must not
// hide the rest of the journal from the graph.
func TestLoadSkipsOverlongLines(t *testing.T) {
	v := `{"afp":"0.1","type":"verdict","id":"ver_%s","ts":"2026-11-18T03:00:00Z","source":{"tier":"fast","agent":"h"},"subject":{"kind":"host","value":"103.77.1.9"},"action":"drop","confidence":0.9,"ttl":"10m","reason":"r"}`
	in := strings.Replace(v, "%s", "1", 1) + "\n" + strings.Repeat("\x00", 2<<20) + "\n" + strings.Replace(v, "%s", "2", 1) + "\n"
	g := New(0)
	if n := g.Load(strings.NewReader(in)); n != 2 {
		t.Fatalf("indexed %d of 2 messages", n)
	}
	if _, ok := g.Node("ver_2"); !ok {
		t.Fatal("the verdict after the corrupt stretch was lost")
	}
}
