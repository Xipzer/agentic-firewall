package guard

import (
	"testing"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/afp"
	"github.com/Xipzer/agentic-firewall/internal/netx"
)

var (
	fuzzTiers   = []afp.Tier{afp.TierFast, afp.TierPeer, afp.TierMedium, afp.TierSlow, afp.TierHuman, afp.TierDataplane, "bogus"}
	fuzzActions = []afp.Action{afp.ActionAllow, afp.ActionObserve, afp.ActionThrottle, afp.ActionDrop, afp.ActionReroute, afp.ActionQuarantine, "bogus"}
	fuzzKinds   = []afp.SubjectKind{afp.SubjectHost, afp.SubjectPrefix, afp.SubjectFlow, "bogus"}
)

// Whatever verdict reaches the guard, from any tier, what it lets through
// never touches a protected or internal subject, is never wider than policy,
// never outlasts its tier's cap, and is never harsher than what was asked.
func FuzzGuardRails(f *testing.F) {
	for _, s := range []string{"1.1.1.1", "::ffff:1.1.1.1", "::ffff:1.1.1.1/8", "1.1.1.0/24", "192.168.1.7", "0.0.0.0/0", "::/0", "45.9.20.7", "2001:db8::/16", "fe80::1%eth0", "::ffff:0.0.0.0/96"} {
		f.Add(uint8(0), uint8(1), uint8(3), s, "10m", false, int64(0))
		f.Add(uint8(4), uint8(1), uint8(3), s, "NaNd", true, int64(-86400))
	}
	f.Fuzz(func(t *testing.T, tier, kind, action uint8, value, ttl string, spoof bool, step int64) {
		gd := g(1000, 1000)
		// Earlier traffic, possibly before a clock step.
		gd.Check(verdict(afp.TierFast, afp.SubjectHost, "45.9.20.1", afp.ActionDrop, "10m", false), now)
		at := now.Add(time.Duration(step) * time.Second)
		v := verdict(fuzzTiers[int(tier)%len(fuzzTiers)], fuzzKinds[int(kind)%len(fuzzKinds)], value, fuzzActions[int(action)%len(fuzzActions)], ttl, spoof)
		asked := v.Action
		out := gd.Check(v, at)
		got := out.Verdict.Action
		if got.Severity() >= afp.ActionThrottle.Severity() && got.Severity() > asked.Severity() {
			t.Fatalf("guard made %s harsher: %s", asked, got)
		}
		if got == afp.ActionAllow && out.Enforce && v.Source.Tier != afp.TierHuman {
			t.Fatalf("%s tier lifted an action", v.Source.Tier)
		}
		if !out.Enforce || got.Severity() < afp.ActionThrottle.Severity() {
			return
		}
		p := out.Prefix
		switch {
		case !p.IsValid() || p != p.Masked() || p.Addr().Is4In6():
			t.Fatalf("enforced an unusable prefix %v from %q", p, value)
		case netx.Overlaps(p, gd.c.Protected):
			t.Fatalf("enforced %s on %v, which overlaps a protected subject", got, p)
		case netx.Overlaps(p, gd.c.Internal):
			t.Fatalf("enforced %s on internal %v", got, p)
		case p.Addr().Is4() && p.Bits() < 16 || p.Addr().Is6() && p.Bits() < 32:
			t.Fatalf("enforced %s on %v, wider than policy", got, p)
		case got == afp.ActionDrop && spoof && v.Source.Tier != afp.TierHuman:
			t.Fatalf("dropped on spoofable evidence alone")
		}
		d, err := afp.ParseTTL(out.Verdict.TTL)
		limit := map[afp.Tier]time.Duration{afp.TierFast: 24 * time.Hour, afp.TierPeer: time.Hour}[v.Source.Tier]
		if limit == 0 {
			limit = 24 * time.Hour
		}
		if err != nil || d <= 0 || d > limit {
			t.Fatalf("enforced with ttl %q (%v), limit %v", out.Verdict.TTL, err, limit)
		}
	})
}

// A wall clock stepped back must not drain the action budget or keep
// lapsed actions holding slots.
func TestClockStepBackDoesNotDrainTheBudget(t *testing.T) {
	gd := g(3, 3)
	for _, ip := range []string{"45.9.20.1", "45.9.20.2", "45.9.20.3"} {
		gd.Check(verdict(afp.TierFast, afp.SubjectHost, ip, afp.ActionDrop, "10m", false), now)
	}
	stepped := now.Add(-24 * time.Hour)
	gd.Check(verdict(afp.TierFast, afp.SubjectHost, "45.9.20.8", afp.ActionObserve, "10m", false), stepped)
	later := stepped.Add(15 * time.Minute)
	out := gd.Check(verdict(afp.TierFast, afp.SubjectHost, "45.9.20.9", afp.ActionDrop, "10m", false), later)
	if out.Verdict.Action != afp.ActionDrop || out.BudgetExhausted {
		t.Fatalf("after a clock step back: %s, notes %v", out.Verdict.Action, out.Notes)
	}
}

// A mapped prefix wider than the IPv4 space is not a prefix at all; it must
// not slip past the width and protection checks as an empty one.
func TestMappedPrefixTooWideIsNeverEnforced(t *testing.T) {
	gd := g(100, 100)
	out := gd.Check(verdict(afp.TierPeer, afp.SubjectPrefix, "::ffff:1.1.1.1/8", afp.ActionDrop, "10m", false), now)
	if out.Enforce && out.Verdict.Action.Severity() >= afp.ActionThrottle.Severity() {
		t.Fatalf("enforced %s on %v", out.Verdict.Action, out.Prefix)
	}
}
