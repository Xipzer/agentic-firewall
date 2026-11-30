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
	addLine = regexp.MustCompile(`^add element inet afw (drop|thr)(4|6) \{ ([0-9a-f:.]+(/[0-9]+)?) timeout [0-9]+s \}$`)
	delLine = regexp.MustCompile(`^delete element inet afw (drop|thr)(4|6) \{ ([0-9a-f:.]+(/[0-9]+)?) \}$`)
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
		*scripts = append(*scripts, n.setScript("repin", ps), n.setScript("lockok", ps))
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
