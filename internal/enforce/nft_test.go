package enforce

import (
	"context"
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
	if !strings.Contains(last, "delete element inet afw drop4 { 45.9.20.7 }") || !strings.Contains(last, "add element inet afw drop4 { 45.9.20.0/24 timeout 3600s }") {
		t.Fatalf("wider entry should replace narrower:\n%s", last)
	}
	before := len(*scripts)
	_ = n.Apply(ctx, []Entry{{host, afp.ActionDrop, time.Minute}})
	if len(*scripts) != before {
		t.Fatalf("covered entry should be skipped, got %q", (*scripts)[len(*scripts)-1])
	}
	_ = n.Apply(ctx, []Entry{{net24, afp.ActionDrop, 2 * time.Hour}})
	last = (*scripts)[len(*scripts)-1]
	if !strings.Contains(last, "delete element") || !strings.Contains(last, "timeout 7200s") {
		t.Fatalf("refresh should delete then re-add:\n%s", last)
	}
	_ = n.Apply(ctx, []Entry{{netip.MustParsePrefix("2a0e:1:0:7::/64"), afp.ActionThrottle, time.Minute}})
	if !strings.Contains((*scripts)[len(*scripts)-1], "thr6 { 2a0e:1:0:7::/64 timeout 60s }") {
		t.Fatal("v6 throttle")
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
