package enforce

import (
	"context"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/afp"
)

var (
	addLine = regexp.MustCompile(`^add element inet afw (drop|thr)(4|6)h? \{ ([0-9a-f:.]+(/[0-9]+)?) timeout [0-9]+s \}$`)
	delLine = regexp.MustCompile(`^delete element inet afw (drop|thr)(4|6)h? \{ ([0-9a-f:.]+(/[0-9]+)?) \}$`)
	setLine = regexp.MustCompile(`^(flush set inet afw [a-z]+[46]|add element inet afw [a-z]+(4|6) \{ [0-9a-f:./, ]+ \})$`)
)

func prefixesFrom(b []byte) []netip.Prefix {
	var out []netip.Prefix
	for i := 0; i+17 < len(b) && len(out) < 64; i += 18 {
		var p netip.Prefix
		if b[i]%2 == 0 {
			p = netip.PrefixFrom(netip.AddrFrom4([4]byte(b[i+1:i+5])), int(b[i+17]%40))
		} else {
			a := netip.AddrFrom16([16]byte(b[i+1 : i+17]))
			p = netip.PrefixFrom(a, int(b[i+17]%140))
		}
		out = append(out, p)
	}
	return out
}

// Mixed address families, overlapping, invalid and mapped prefixes in any
// order still give scripts where every element is a clean address of the
// set's own family, and a batch is never failed by one bad entry.
func FuzzNFTScripts(f *testing.F) {
	f.Add([]byte("\x00\x2d\x09\x14\x07aaaaaaaaaaaa\x20\x01\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x80"))
	f.Add([]byte("\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x01\x01\x01\x01\x78\x00\x01\x01\x01\x01aaaaaaaaaaaa\x08"))
	f.Fuzz(func(t *testing.T, b []byte) {
		n, scripts := fakeNFT()
		ps := prefixesFrom(b)
		var entries []Entry
		for i, p := range ps {
			entries = append(entries, Entry{Prefix: p, Action: []afp.Action{afp.ActionDrop, afp.ActionThrottle}[i%2], TTL: time.Duration(i+1) * time.Minute})
		}
		if err := n.Apply(context.Background(), entries); err != nil {
			t.Fatal(err)
		}
		_ = n.Remove(context.Background(), ps[:len(ps)/2])
		*scripts = append(*scripts, n.setScript("repin", ps, 0), n.setScript("lockok", ps, 0))
		for _, s := range *scripts {
			for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
				if l == "" {
					continue
				}
				m := addLine.FindStringSubmatch(l)
				if m == nil {
					m = delLine.FindStringSubmatch(l)
				}
				if m == nil {
					if !setLine.MatchString(l) {
						t.Fatalf("malformed nft line %q", l)
					}
					fam := "4"
					if strings.Contains(l, "6 {") || strings.HasSuffix(l, "6") {
						fam = "6"
					}
					if i := strings.Index(l, "{"); i >= 0 {
						for _, el := range strings.Split(strings.Trim(l[i:], "{} "), ", ") {
							checkElem(t, l, el, fam)
						}
					}
					continue
				}
				checkElem(t, l, m[3], m[2])
			}
		}
	})
}

// However decisions nest, the kernel never gets an overlapping interval or
// a delete of something it does not hold, and every block that was not
// lifted still covers its whole range for at least its own lifetime.
func FuzzVerdictSetsKeepEveryBlock(f *testing.F) {
	f.Add([]byte("\x00\x2d\x09\x14\x07aaaaaaaaaaaa\x20\x00\x2d\x09\x14\x07aaaaaaaaaaaa\x18\x00\x2d\x09\x00\x00aaaaaaaaaaaa\x10"))
	f.Fuzz(func(t *testing.T, b []byte) {
		n, _ := fakeNFT()
		k := &kernel{t: t, now: time.Now(), sets: map[string]map[netip.Prefix]time.Time{}}
		n.Run, n.Query = k.run, k.query
		ps := prefixesFrom(b)
		kept := map[netip.Prefix]time.Time{}
		for i, p := range ps {
			ttl := time.Duration(1+int(b[i%len(b)])) * time.Minute
			if err := n.Apply(context.Background(), []Entry{{Prefix: p, Action: afp.ActionDrop, TTL: ttl}}); err != nil {
				t.Fatal(err)
			}
			if set, q := target(afp.ActionDrop, p); set != "" {
				kept[q] = k.now.Add(ttl)
			}
		}
		lift := ps[:len(ps)/3]
		_ = n.Remove(context.Background(), lift)
		for _, p := range lift {
			if set, q := target(afp.ActionDrop, p); set != "" {
				delete(kept, q)
			}
		}
		for p, until := range kept {
			for _, a := range []netip.Addr{p.Addr(), lastAddr(p)} {
				if got := k.blocked(a.String()); got.Before(until.Add(-2 * time.Second)) {
					t.Fatalf("%s (block on %s until +%v) is blocked only until +%v", a, p, until.Sub(k.now), got.Sub(k.now))
				}
			}
		}
	})
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func checkElem(t *testing.T, line, el, fam string) {
	t.Helper()
	var p netip.Prefix
	var err error
	if strings.Contains(el, "/") {
		p, err = netip.ParsePrefix(el)
	} else {
		var a netip.Addr
		a, err = netip.ParseAddr(el)
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if err != nil || p.Addr().Is4In6() || (fam == "4") != p.Addr().Is4() || p != p.Masked() {
		t.Fatalf("element %q in %q: %v", el, line, err)
	}
}
