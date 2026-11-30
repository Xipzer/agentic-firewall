package enforce

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/afp"
)

func fakeNFT() (*NFT, *[]string) {
	n := NewNFT("nft", "afw", 7, 1000, "5/second")
	n.SensitivePorts = []uint16{22, 3389}
	var scripts []string
	n.Run = func(_ context.Context, s string) ([]byte, error) { scripts = append(scripts, s); return nil, nil }
	n.Query = func(context.Context, ...string) ([]byte, error) { return []byte(`{"nftables":[]}`), nil }
	return n, &scripts
}

func TestRulesetShape(t *testing.T) {
	n, _ := fakeNFT()
	rs := n.Ruleset([]netip.Prefix{netip.MustParsePrefix("192.168.1.1/32"), netip.MustParsePrefix("2001:db8::1/128")}, false)
	for _, want := range []string{
		"delete table inet afw", "elements = { 192.168.1.1 }", "elements = { 2001:db8::1 }",
		"priority -300", "ct state new ip saddr @thr4", "log group 7", "ip saddr @repin4", "ip daddr @repout4",
		"flags interval,timeout", "ip saddr @drop4 ct direction original", "tcp dport { 22, 3389 }", "th dport != { 22, 3389 }",
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("ruleset lacks %q", want)
		}
	}
	// Protected subjects are accepted before any drop rule.
	obs := rs[strings.Index(rs, "chain observe"):]
	if strings.Index(obs, "@protect4 accept") > strings.Index(obs, "@drop4") {
		t.Error("protected accept must come first")
	}
	// Verdict drops must never block what we start.
	if strings.Contains(rs, "daddr @drop4") || strings.Contains(rs, "daddr @drop6") {
		t.Error("verdict drops must not match destinations")
	}
	// Holds and locks sit after the protected accept, and only ever cut what
	// the subject starts, so a held device can still be reached and cleaned.
	for _, want := range []string{"ether saddr @qmac ct direction original jump hold_q", "ether saddr @cmac ct direction original jump hold_c",
		"ct state new meta l4proto { tcp, udp } th dport @lockp jump lock", "udp dport { 67, 547 } return"} {
		if !strings.Contains(obs, want) && !strings.Contains(rs, want) {
			t.Errorf("ruleset lacks %q", want)
		}
	}
	if strings.Index(obs, "@protect4 accept") > strings.Index(obs, "@qmac") || strings.Index(obs, "@protect4 accept") > strings.Index(obs, "@lockp") {
		t.Error("protected accept must come before holds and locks")
	}
	shadow := n.Ruleset(nil, true)
	if strings.Contains(shadow, "jump hold_q") || strings.Contains(shadow, "jump lock") {
		t.Error("shadow ruleset must not hold devices or lock ports")
	}
	if strings.Contains(shadow, " drop\n") || !strings.Contains(shadow, "log group 7") {
		t.Errorf("shadow ruleset must observe and never drop:\n%s", shadow)
	}
}

func TestPlanResolvesOverlaps(t *testing.T) {
	n, scripts := fakeNFT()
	ctx := context.Background()
	host := netip.MustParsePrefix("45.9.20.7/32")
	net24 := netip.MustParsePrefix("45.9.20.0/24")
	_ = n.Apply(ctx, []Entry{{host, afp.ActionDrop, 10 * time.Minute}})
	_ = n.Apply(ctx, []Entry{{net24, afp.ActionDrop, time.Hour}})
	last := (*scripts)[len(*scripts)-1]
	if strings.Contains(last, "delete element") || !strings.Contains(last, "add element inet afw drop4 { 45.9.20.0/24 timeout 3600s }") {
		t.Fatalf("a range must not displace the host inside it:\n%s", last)
	}
	_ = n.Apply(ctx, []Entry{{host, afp.ActionDrop, time.Minute}})
	last = (*scripts)[len(*scripts)-1]
	if !strings.Contains(last, "delete element inet afw drop4h { 45.9.20.7 }") || !strings.Contains(last, "add element inet afw drop4h { 45.9.20.7 timeout 60s }") {
		t.Fatalf("a host under a range is still written:\n%s", last)
	}
	_ = n.Apply(ctx, []Entry{{net24, afp.ActionDrop, 2 * time.Hour}})
	last = (*scripts)[len(*scripts)-1]
	if !strings.Contains(last, "delete element") || !strings.Contains(last, "timeout 7200s") {
		t.Fatalf("refresh should delete then re-add:\n%s", last)
	}
	_ = n.Apply(ctx, []Entry{{netip.MustParsePrefix("2a0e:1:0:7::/64"), afp.ActionThrottle, time.Minute}})
	if !strings.Contains((*scripts)[len(*scripts)-1], "thr6h { 2a0e:1:0:7::/64 timeout 60s }") {
		t.Fatal("v6 throttle")
	}
}

// kernel replays the scripts NFT wrote into a model of the sets, rejecting
// what the kernel rejects (an overlapping interval, deleting what is not
// there), so a test can ask what is blocked and until when.
type kernel struct {
	t    *testing.T
	now  time.Time
	sets map[string]map[netip.Prefix]time.Time
}

func (k *kernel) run(_ context.Context, s string) ([]byte, error) {
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		f := strings.Fields(strings.NewReplacer("{", " ", "}", " ").Replace(line))
		if len(f) < 6 || f[1] != "element" {
			continue
		}
		set, p := f[4], netip.MustParsePrefix(withBits(f[5]))
		m := k.sets[set]
		if m == nil {
			m = map[netip.Prefix]time.Time{}
			k.sets[set] = m
		}
		switch f[0] {
		case "delete":
			if _, ok := m[p]; !ok {
				k.t.Fatalf("deleted %s from %s, which does not hold it:\n%s", p, set, s)
			}
			delete(m, p)
		case "add":
			secs, _ := time.ParseDuration(f[7])
			if !strings.HasSuffix(set, "h") || p.Addr().Is6() {
				for q := range m {
					if q != p && q.Overlaps(p) {
						k.t.Fatalf("%s overlaps %s in interval set %s:\n%s", p, q, set, s)
					}
				}
			}
			m[p] = k.now.Add(secs)
		}
	}
	return nil, nil
}

// query answers `nft -j list table` from the model, as the kernel would.
func (k *kernel) query(_ context.Context, args ...string) ([]byte, error) {
	type el struct {
		Elem struct {
			Val     any     `json:"val"`
			Expires float64 `json:"expires"`
		} `json:"elem"`
	}
	var doc struct {
		Nftables []map[string]any `json:"nftables"`
	}
	for set, m := range k.sets {
		var elems []el
		for p, t := range m {
			var e el
			e.Elem.Expires = t.Sub(k.now).Seconds()
			if p.IsSingleIP() {
				e.Elem.Val = p.Addr().String()
			} else {
				e.Elem.Val = map[string]any{"prefix": map[string]any{"addr": p.Addr().String(), "len": p.Bits()}}
			}
			elems = append(elems, e)
		}
		doc.Nftables = append(doc.Nftables, map[string]any{"set": map[string]any{"name": set, "elem": elems}})
	}
	return json.Marshal(doc)
}

func withBits(s string) string {
	if strings.Contains(s, "/") {
		return s
	}
	if strings.Contains(s, ":") {
		return s + "/128"
	}
	return s + "/32"
}

// blocked reports until when an address is blocked by any drop set.
func (k *kernel) blocked(a string) time.Time {
	var until time.Time
	addr := netip.MustParseAddr(a)
	for set, m := range k.sets {
		if !strings.HasPrefix(set, "drop") {
			continue
		}
		for p, t := range m {
			if p.Contains(addr) && t.After(k.now) && t.After(until) {
				until = t
			}
		}
	}
	return until
}

// A host and the range around it are separate decisions with separate
// lifetimes. Neither may shorten, hide or lift the other.
func TestOverlappingBlocksAreKeptIndependently(t *testing.T) {
	n, _ := fakeNFT()
	k := &kernel{t: t, now: time.Now(), sets: map[string]map[netip.Prefix]time.Time{}}
	n.Run, n.Query = k.run, k.query
	ctx := context.Background()
	near := func(got time.Time, want time.Duration) bool {
		d := got.Sub(k.now) - want
		return d > -5*time.Second && d < 5*time.Second
	}
	host, net24 := netip.MustParsePrefix("45.9.20.7/32"), netip.MustParsePrefix("45.9.20.0/24")
	// A repeat offender's day-long block survives a short block on its range.
	_ = n.Apply(ctx, []Entry{{host, afp.ActionDrop, 24 * time.Hour}})
	_ = n.Apply(ctx, []Entry{{net24, afp.ActionDrop, 10 * time.Minute}})
	if got := k.blocked("45.9.20.7"); !near(got, 24*time.Hour) {
		t.Fatalf("a 10-minute range block cut a 24-hour host block to %v", got.Sub(k.now))
	}
	if got := k.blocked("45.9.20.8"); !near(got, 10*time.Minute) {
		t.Fatalf("range not blocked: %v", got.Sub(k.now))
	}
	// A host block under a range is still made: it outlives the range.
	_ = n.Apply(ctx, []Entry{{netip.MustParsePrefix("45.9.20.9/32"), afp.ActionDrop, time.Hour}})
	if got := k.blocked("45.9.20.9"); !near(got, time.Hour) {
		t.Fatalf("a host block under a range was skipped: %v", got.Sub(k.now))
	}
	// Lifting one host leaves the range, and lifting the range leaves the hosts.
	if err := n.Remove(ctx, []netip.Prefix{host}); err != nil {
		t.Fatal(err)
	}
	if got := k.blocked("45.9.20.7"); !near(got, 10*time.Minute) {
		t.Fatalf("unblocking one address lifted its range: %v", got.Sub(k.now))
	}
	if err := n.Remove(ctx, []netip.Prefix{net24}); err != nil {
		t.Fatal(err)
	}
	if !k.blocked("45.9.20.8").IsZero() || !near(k.blocked("45.9.20.9"), time.Hour) {
		t.Fatal("removing the range removed the wrong things")
	}
	// Nested ranges (a peer's /16 over a local /24) keep each lifetime too.
	wide, narrow := netip.MustParsePrefix("5.6.0.0/16"), netip.MustParsePrefix("5.6.7.0/24")
	_ = n.Apply(ctx, []Entry{{narrow, afp.ActionDrop, 24 * time.Hour}})
	_ = n.Apply(ctx, []Entry{{wide, afp.ActionDrop, time.Hour}})
	if !near(k.blocked("5.6.7.1"), 24*time.Hour) || !near(k.blocked("5.6.200.1"), time.Hour) {
		t.Fatalf("nested ranges: %v %v", k.blocked("5.6.7.1").Sub(k.now), k.blocked("5.6.200.1").Sub(k.now))
	}
	if err := n.Remove(ctx, []netip.Prefix{wide}); err != nil {
		t.Fatal(err)
	}
	if !near(k.blocked("5.6.7.1"), 24*time.Hour) || !k.blocked("5.6.200.1").IsZero() {
		t.Fatal("lifting the wide range touched the narrow one")
	}
	if err := n.Remove(ctx, []netip.Prefix{narrow}); err != nil {
		t.Fatal(err)
	}
	if !k.blocked("5.6.7.1").IsZero() {
		t.Fatal("narrow range not lifted")
	}
	// The same for IPv6, where a host is its /64.
	_ = n.Apply(ctx, []Entry{{netip.MustParsePrefix("2a0e:1:0:7::/64"), afp.ActionDrop, 24 * time.Hour}})
	_ = n.Apply(ctx, []Entry{{netip.MustParsePrefix("2a0e:1::/48"), afp.ActionDrop, 10 * time.Minute}})
	if !near(k.blocked("2a0e:1:0:7::5"), 24*time.Hour) || !near(k.blocked("2a0e:1:0:8::5"), 10*time.Minute) {
		t.Fatal("v6 host and range")
	}
}

// With on_exit: keep, whatever afw put in the kernel must lapse by itself
// once afw stops: verdicts, reputation lists and the break-glass lane.
// Only the accept-only sets (protected, trusted, lock allow lists) and a
// lock the owner kept may stay.
func TestEverythingAfwInstallsLapses(t *testing.T) {
	n, scripts := fakeNFT()
	rs := n.Ruleset(nil, false)
	for _, line := range strings.Split(rs, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "set ") {
			continue
		}
		name := strings.Fields(line)[1]
		acceptOnly := strings.HasPrefix(name, "protect") || strings.HasPrefix(name, "trusted") || strings.HasPrefix(name, "lockok")
		if !acceptOnly && !strings.Contains(line, "timeout") {
			t.Errorf("set %s has no timeout, so its entries outlive afw:\n%s", name, line)
		}
	}
	if !strings.Contains(rs, "meta l4proto @bgon jump breakglass") {
		t.Error("the break-glass lane must only be entered while its timed switch is on")
	}
	_ = n.ReplaceReputation(context.Background(), Reputation{DropIn: []netip.Prefix{netip.MustParsePrefix("45.9.20.0/24"), netip.MustParsePrefix("2a06:1280::/29")},
		DropOut: []netip.Prefix{netip.MustParsePrefix("5.6.7.8/32")}})
	for _, line := range strings.Split((*scripts)[0], "\n") {
		if strings.HasPrefix(line, "add element") && strings.Count(line, "timeout") != strings.Count(line, ",")+1 {
			t.Errorf("reputation entry without a timeout: %s", line)
		}
	}
	on := n.BreakGlassScript(&BreakGlassSpec{NewcomerRate: 200})
	if !strings.Contains(on, fmt.Sprintf("add element inet afw bgon { tcp timeout %ds }", int(BreakGlassTTL.Seconds()))) {
		t.Errorf("break-glass on without a lapsing switch:\n%s", on)
	}
	if off := n.BreakGlassScript(nil); !strings.Contains(off, "flush set inet afw bgon") || !strings.Contains(off, "flush chain inet afw breakglass") {
		t.Errorf("break-glass off leaves the lane:\n%s", off)
	}
}

// If something removes afw's table (an nftables reload with `flush
// ruleset`), the next setup puts back the blocks afw had in place.
func TestSetupRestoresBlocksAfterTheTableVanished(t *testing.T) {
	n, scripts := fakeNFT()
	tables := `{"nftables":[{"table":{"family":"inet","name":"afw"}}]}`
	n.Query = func(_ context.Context, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "list tables" {
			return []byte(tables), nil
		}
		return nil, fmt.Errorf("no such table")
	}
	ctx := context.Background()
	if ok, err := n.Present(ctx); !ok || err != nil {
		t.Fatalf("present: %v %v", ok, err)
	}
	_ = n.Apply(ctx, []Entry{{netip.MustParsePrefix("45.9.20.7/32"), afp.ActionDrop, time.Hour}, {netip.MustParsePrefix("45.9.20.0/24"), afp.ActionThrottle, time.Hour}})
	tables = `{"nftables":[{"table":{"family":"inet","name":"other"}}]}`
	if ok, err := n.Present(ctx); ok || err != nil {
		t.Fatalf("a missing table reported present: %v %v", ok, err)
	}
	if err := n.Setup(ctx, nil, false); err != nil {
		t.Fatal(err)
	}
	last := (*scripts)[len(*scripts)-1]
	if !strings.Contains(last, "add element inet afw drop4h { 45.9.20.7 timeout") || !strings.Contains(last, "add element inet afw thr4 { 45.9.20.0/24 timeout") {
		t.Fatalf("blocks not restored:\n%s", last[strings.Index(last, "\n}\n"):])
	}
}

func TestReputationScriptIsAtomicAndCollapsed(t *testing.T) {
	n, scripts := fakeNFT()
	_ = n.ReplaceReputation(context.Background(), Reputation{
		DropIn: []netip.Prefix{netip.MustParsePrefix("45.9.20.0/24"), netip.MustParsePrefix("45.9.20.7/32")},
	})
	s := (*scripts)[0]
	if strings.Count(s, "flush set") != 6 || strings.Contains(s, "45.9.20.7") {
		t.Fatalf("script:\n%s", s)
	}
}

// Hardware addresses come from the neighbour table, which other machines on
// the network write to. Nothing but a plain address may reach an nft script.
func TestHoldAndLockScriptsTakeOnlyCleanValues(t *testing.T) {
	n, _ := fakeNFT()
	a4, a6 := netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("2001:db8::10")
	s := n.DeviceHoldsScript(DeviceHolds{TTL: 10 * time.Minute,
		Quarantine: []string{"02:00:00:00:00:77", "02:00:00:00:00:78 }; flush ruleset; #", "AA:BB:CC:DD:EE:FF", ""},
		Contain:    map[string][]netip.Addr{"02:00:00:00:00:50": {a4, a6, {}}, "evil\n": {a4}}})
	for _, want := range []string{"flush set inet afw qmac", "add element inet afw qmac { 02:00:00:00:00:77 timeout 600s }",
		"add element inet afw cmac { 02:00:00:00:00:50 timeout 600s }", "callow4 { 02:00:00:00:00:50 . 192.168.1.10 timeout 600s }",
		"callow6 { 02:00:00:00:00:50 . 2001:db8::10 timeout 600s }"} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "ruleset") || strings.Contains(s, "evil") || strings.Contains(s, "AA:BB") || strings.Count(s, "add element") != 4 {
		t.Errorf("unclean value reached the script:\n%s", s)
	}
	l := n.PortLocksScript(PortLocks{Ports: map[uint16]time.Duration{22: 0, 3389: 10 * time.Minute}, Allow: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fd00::/8")}})
	for _, want := range []string{"flush set inet afw lockp", "add element inet afw lockp { 22 }", "add element inet afw lockp { 3389 timeout 600s }",
		"add element inet afw lockok4 { 192.168.0.0/16 }", "add element inet afw lockok6 { fd00::/8 }"} {
		if !strings.Contains(l, want) {
			t.Errorf("lock script lacks %q:\n%s", want, l)
		}
	}
}
