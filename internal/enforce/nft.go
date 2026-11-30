package enforce

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/afp"
	"github.com/Xipzer/agentic-firewall/internal/netx"
)

// NFT drives nftables through `nft -f -`. Every change is one atomic
// transaction. Verdict, reputation and break-glass entries all carry kernel
// timeouts, so they lapse on their own even if afw dies: the system fails open.
type NFT struct {
	Binary       string
	Table        string
	LogGroup     uint16
	LogRate      int
	ThrottleRate string
	// SensitivePorts get a separate sampling budget.
	SensitivePorts []uint16
	Env            []string
	// Run executes an nft script; replaceable in tests.
	Run func(ctx context.Context, script string) ([]byte, error)
	// Query runs nft with args (JSON output); replaceable in tests.
	Query func(ctx context.Context, args ...string) ([]byte, error)

	mu sync.Mutex
	// mirror is what is in the kernel's verdict sets. want holds the range
	// decisions themselves: nested ranges are written to the kernel as
	// pieces that do not overlap, so the two can differ.
	mirror map[string]map[netip.Prefix]time.Time
	want   map[string]map[netip.Prefix]time.Time
}

// ReputationTTL is how long a reputation entry lasts unless afw loads the
// lists again. The daemon reloads them well within it, so they only lapse
// once afw has stopped.
const ReputationTTL = 2 * time.Hour

// BreakGlassTTL is how long the emergency lane stays on unless renewed.
const BreakGlassTTL = 2 * time.Minute

func NewNFT(binary, table string, logGroup uint16, logRate int, throttleRate string) *NFT {
	n := &NFT{Binary: binary, Table: table, LogGroup: logGroup, LogRate: logRate, ThrottleRate: throttleRate,
		mirror: map[string]map[netip.Prefix]time.Time{}, want: map[string]map[netip.Prefix]time.Time{}}
	n.Run = func(ctx context.Context, script string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, n.Binary, "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		cmd.Env = n.Env
		out, err := cmd.CombinedOutput()
		if err != nil {
			return out, fmt.Errorf("nft: %w: %s", err, bytes.TrimSpace(out))
		}
		return out, nil
	}
	n.Query = func(ctx context.Context, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, n.Binary, append([]string{"-j"}, args...)...)
		cmd.Env = n.Env
		return cmd.Output()
	}
	return n
}

// Verdict sets come in pairs: single sources (an IPv4 address, or an IPv6
// /64 as the fast tier keys them) in the sets ending in h, and ranges in the
// others. A host and the range around it are separate decisions: each keeps
// its own lifetime, and lifting one leaves the other in place.
var verdictSets = []string{"drop4h", "drop6h", "thr4h", "thr6h", "drop4", "drop6", "thr4", "thr6"}

func isHostSet(set string) bool { return strings.HasSuffix(set, "h") }

// target picks the set for an entry and normalises its prefix. It returns
// "" for anything nft could not read, which would fail the whole batch.
func target(a afp.Action, p netip.Prefix) (string, netip.Prefix) {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	if a != afp.ActionDrop && a != afp.ActionThrottle || !p.IsValid() || p.Addr().Is4In6() {
		return "", p
	}
	p = p.Masked()
	set := "thr"
	if a == afp.ActionDrop {
		set = "drop"
	}
	if p.Addr().Is4() {
		set += "4"
	} else {
		set += "6"
	}
	if netx.IsHost(p) {
		return set + "h", netx.HostKey(p.Addr())
	}
	return set, p
}

func actionOf(set string) afp.Action {
	if strings.HasPrefix(set, "drop") {
		return afp.ActionDrop
	}
	return afp.ActionThrottle
}

var rulesetTmpl = template.Must(template.New("ruleset").Parse(`add table inet {{.T}}
delete table inet {{.T}}
table inet {{.T}} {
	comment "agentic-firewall: every verdict entry expires; delete this table to disable afw"
	set protect4 { type ipv4_addr; flags interval; {{.P4}}}
	set protect6 { type ipv6_addr; flags interval; {{.P6}}}
	set repin4 { type ipv4_addr; flags interval,timeout; }
	set repin6 { type ipv6_addr; flags interval,timeout; }
	set repout4 { type ipv4_addr; flags interval,timeout; }
	set repout6 { type ipv6_addr; flags interval,timeout; }
	set repthr4 { type ipv4_addr; flags interval,timeout; }
	set repthr6 { type ipv6_addr; flags interval,timeout; }
	set drop4h { type ipv4_addr; flags timeout; }
	set drop6h { type ipv6_addr; flags interval,timeout; }
	set thr4h { type ipv4_addr; flags timeout; }
	set thr6h { type ipv6_addr; flags interval,timeout; }
	set drop4 { type ipv4_addr; flags interval,timeout; }
	set drop6 { type ipv6_addr; flags interval,timeout; }
	set thr4 { type ipv4_addr; flags interval,timeout; }
	set thr6 { type ipv6_addr; flags interval,timeout; }
	set trusted4 { type ipv4_addr; flags interval; }
	set trusted6 { type ipv6_addr; flags interval; }
	set bgon { type inet_proto; flags timeout; }
	set bgm4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 1m; }
	set bgm6 { type ipv6_addr; size 65535; flags dynamic,timeout; timeout 1m; }
	set thrm4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 1m; }
	set thrm6 { type ipv6_addr; size 65535; flags dynamic,timeout; timeout 1m; }
	set thrm4h { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 1m; }
	set thrm6h { type ipv6_addr; size 65535; flags dynamic,timeout; timeout 1m; }
	set qmac { type ether_addr; flags timeout; }
	set cmac { type ether_addr; flags timeout; }
	set callow4 { type ether_addr . ipv4_addr; flags timeout; }
	set callow6 { type ether_addr . ipv6_addr; flags timeout; }
	set lockp { type inet_service; flags timeout; }
	set lockok4 { type ipv4_addr; flags interval; }
	set lockok6 { type ipv6_addr; flags interval; }
	counter drop_verdict {}
	counter drop_reputation {}
	counter drop_egress {}
	counter throttled {}
	counter breakglass {}
	counter quarantined {}
	counter contained {}
	counter locked {}

	# Empty unless break-glass is on. Called before conntrack for TCP SYNs,
	# so shed connection attempts never take a slot in the connection table.
	# It is only entered while bgon holds an entry, which lapses unless afw
	# keeps renewing it.
	chain breakglass {
	}

	# Before conntrack: reputation drops (curated lists of hijacked or
	# criminal networks) so floods from them never create connection state.
	chain pre {
		type filter hook prerouting priority -300; policy accept;
		ip saddr @protect4 accept
		ip6 saddr @protect6 accept
{{- if not .ObserveOnly}}
		tcp flags & (fin | syn | rst | ack) == syn meta l4proto @bgon jump breakglass
		ip saddr @repin4 counter name drop_reputation drop
		ip6 saddr @repin6 counter name drop_reputation drop
		ip daddr @protect4 accept
		ip6 daddr @protect6 accept
		ip daddr @repout4 counter name drop_egress drop
		ip6 daddr @repout6 counter name drop_egress drop
{{- end}}
	}

	# Device holds are a person's decision about a machine inside the network,
	# matched on its hardware address so they follow the machine, not whoever
	# holds its IP. Only what the device starts is cut (ct direction original):
	# connections made to it still work, so it can be reached and cleaned.
	# Every entry expires unless afw keeps renewing it.
{{- if not .ObserveOnly}}
	chain hold_q {
		udp dport { 67, 547 } return
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } return
		counter name quarantined drop
	}
	chain hold_c {
		udp dport { 67, 547 } return
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } return
		ether saddr . ip daddr @callow4 return
		ether saddr . ip6 daddr @callow6 return
		counter name contained drop
	}

	# Locked ports take new connections only from the owner's own network and
	# the addresses the owner listed. Connections already open are untouched.
	chain lock {
		ip saddr @lockok4 return
		ip6 saddr @lockok6 return
		counter name locked drop
	}
{{- end}}

	# After conntrack. Sampling first, so evidence keeps flowing while a
	# source is restricted. Logins and admin ports get their own sampling
	# budget, so a noise flood cannot blind afw to a brute force.
	#
	# Verdicts act only on connections the subject starts (ct direction
	# original). Replies to connections we start are never touched, so an
	# attacker who gets a shared or spoofed address blocked cannot cut us off
	# from a service we use: the worst outcome is that address cannot open
	# new connections to us.
	chain observe {
		type filter hook prerouting priority -150; policy accept;
{{- if .Sensitive}}
		ct state new tcp dport { {{.Sensitive}} } limit rate {{.SensRate}}/second burst {{.SensRate}} packets log group {{.LogGroup}} snaplen 96
		ct state new meta l4proto { tcp, udp } th dport != { {{.Sensitive}} } limit rate {{.LogRate}}/second burst {{.LogRate}} packets log group {{.LogGroup}} snaplen 96
{{- else}}
		ct state new meta l4proto { tcp, udp } limit rate {{.LogRate}}/second burst {{.LogRate}} packets log group {{.LogGroup}} snaplen 96
{{- end}}
{{- if not .ObserveOnly}}
		ip saddr @protect4 accept
		ip6 saddr @protect6 accept
		meta iiftype ether ether saddr @qmac ct direction original jump hold_q
		meta iiftype ether ether saddr @cmac ct direction original jump hold_c
		ct state new meta l4proto { tcp, udp } th dport @lockp jump lock
		ip saddr @drop4h ct direction original counter name drop_verdict drop
		ip saddr @drop4 ct direction original counter name drop_verdict drop
		ip6 saddr @drop6h ct direction original counter name drop_verdict drop
		ip6 saddr @drop6 ct direction original counter name drop_verdict drop
		ct state new ip saddr @thr4h add @thrm4h { ip saddr limit rate over {{.Rate}} } counter name throttled drop
		ct state new ip6 saddr @thr6h add @thrm6h { ip6 saddr limit rate over {{.Rate}} } counter name throttled drop
		ct state new ip saddr @thr4 add @thrm4 { ip saddr limit rate over {{.Rate}} } counter name throttled drop
		ct state new ip6 saddr @thr6 add @thrm6 { ip6 saddr limit rate over {{.Rate}} } counter name throttled drop
		ct state new ip saddr @repthr4 add @thrm4 { ip saddr limit rate over {{.Rate}} } counter name throttled drop
		ct state new ip6 saddr @repthr6 add @thrm6 { ip6 saddr limit rate over {{.Rate}} } counter name throttled drop
{{- end}}
	}

	chain egress {
		type filter hook output priority -300; policy accept;
		ip daddr @protect4 accept
		ip6 daddr @protect6 accept
{{- if not .ObserveOnly}}
		ip daddr @repout4 counter name drop_egress drop
		ip6 daddr @repout6 counter name drop_egress drop
{{- end}}
	}
}
`))

func elements(ps []netip.Prefix) string {
	if len(ps) == 0 {
		return ""
	}
	ss := make([]string, len(ps))
	for i, p := range ps {
		ss[i] = elem(p)
	}
	return "elements = { " + strings.Join(ss, ", ") + " }; "
}

func elem(p netip.Prefix) string {
	if p.Bits() == p.Addr().BitLen() {
		return p.Addr().String()
	}
	return p.String()
}

func split(ps []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range netx.Collapse(ps) {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return
}

// Ruleset renders the full table definition.
func (n *NFT) Ruleset(protected []netip.Prefix, observeOnly bool) string {
	p4, p6 := split(protected)
	rate := n.ThrottleRate
	if rate == "" {
		rate = "5/second"
	}
	var ports []string
	for _, p := range n.SensitivePorts {
		ports = append(ports, fmt.Sprint(p))
	}
	sensRate := max(n.LogRate/4, 50)
	var b strings.Builder
	_ = rulesetTmpl.Execute(&b, map[string]any{"T": n.Table, "P4": elements(p4), "P6": elements(p6),
		"ObserveOnly": observeOnly, "LogGroup": n.LogGroup, "LogRate": n.LogRate, "Rate": rate,
		"Sensitive": strings.Join(ports, ", "), "SensRate": sensRate})
	return b.String()
}

func (n *NFT) Setup(ctx context.Context, protected []netip.Prefix, observeOnly bool) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	// Carry live verdicts across restarts. If the table is gone (an
	// nftables reload or `flush ruleset` removed it), put back what afw
	// had installed instead.
	keep, err := n.readSets(ctx)
	if err != nil {
		keep = map[string]map[netip.Prefix]time.Time{}
		for _, set := range verdictSets {
			if isHostSet(set) {
				keep[set] = live(n.mirror[set], now)
			} else {
				keep[set] = live(n.want[set], now)
			}
		}
	}
	var b strings.Builder
	b.WriteString(n.Ruleset(protected, observeOnly))
	n.mirror = map[string]map[netip.Prefix]time.Time{}
	n.want = map[string]map[netip.Prefix]time.Time{}
	commit := func() {}
	if !observeOnly {
		var entries []Entry
		for set, m := range keep {
			for p, until := range m {
				if ttl := until.Sub(now); ttl >= time.Second && !netx.Overlaps(p, protected) {
					entries = append(entries, Entry{Prefix: p, Action: actionOf(set), TTL: ttl})
				}
			}
		}
		var script string
		script, commit = n.plan(entries, now)
		b.WriteString(script)
	}
	if _, err := n.Run(ctx, b.String()); err != nil {
		return err
	}
	commit()
	return nil
}

func live(m map[netip.Prefix]time.Time, now time.Time) map[netip.Prefix]time.Time {
	out := map[netip.Prefix]time.Time{}
	for p, t := range m {
		if now.Before(t) {
			out[p] = t
		}
	}
	return out
}

func sub(m map[string]map[netip.Prefix]time.Time, set string) map[netip.Prefix]time.Time {
	if m[set] == nil {
		m[set] = map[netip.Prefix]time.Time{}
	}
	return m[set]
}

func sortedPrefixes(m map[netip.Prefix]time.Time) []netip.Prefix {
	ps := make([]netip.Prefix, 0, len(m))
	for p := range m {
		ps = append(ps, p)
	}
	sort.Slice(ps, func(i, j int) bool {
		if c := ps[i].Addr().Compare(ps[j].Addr()); c != 0 {
			return c < 0
		}
		return ps[i].Bits() < ps[j].Bits()
	})
	return ps
}

// pieces turns range decisions, which may nest, into kernel elements that do
// not overlap. Every address ends up blocked until the latest decision that
// covers it: a narrow range that outlives a wide one is cut out of it.
func pieces(want map[netip.Prefix]time.Time) map[netip.Prefix]time.Time {
	out := map[netip.Prefix]time.Time{}
	ps := sortedPrefixes(want)
	for i, p := range ps {
		root := true
		for _, q := range ps[:i] {
			if q.Bits() < p.Bits() && q.Contains(p.Addr()) {
				root = false
				break
			}
		}
		if !root {
			continue
		}
		var inner []netip.Prefix
		for _, q := range ps[i+1:] {
			if p.Contains(q.Addr()) {
				inner = append(inner, q)
			}
		}
		carve(p, want[p], inner, want, out)
	}
	return out
}

func carve(p netip.Prefix, until time.Time, inner []netip.Prefix, want, out map[netip.Prefix]time.Time) {
	var longer []netip.Prefix
	for _, q := range inner {
		if want[q].After(until) {
			longer = append(longer, q)
		}
	}
	if len(longer) == 0 {
		out[p] = until
		return
	}
	for _, h := range halves(p) {
		hu := until
		var rest []netip.Prefix
		for _, q := range longer {
			switch {
			case q == h:
				hu = want[q]
			case h.Contains(q.Addr()) && q.Bits() > h.Bits():
				rest = append(rest, q)
			}
		}
		carve(h, hu, rest, want, out)
	}
}

func halves(p netip.Prefix) [2]netip.Prefix {
	b := p.Addr().AsSlice()
	lo := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	hi, _ := netip.AddrFromSlice(b)
	return [2]netip.Prefix{lo, netip.PrefixFrom(hi, p.Bits()+1)}
}

// sync writes the commands that make the kernel's pieces of a range set
// match want, updating have to what the kernel will hold.
func (n *NFT) sync(b *strings.Builder, set string, want, have map[netip.Prefix]time.Time, now time.Time) {
	desired := pieces(want)
	for _, p := range sortedPrefixes(have) {
		if d, ok := desired[p]; !ok || d.Sub(have[p]).Abs() >= 2*time.Second {
			fmt.Fprintf(b, "delete element inet %s %s { %s }\n", n.Table, set, elem(p))
			delete(have, p)
		}
	}
	for _, p := range sortedPrefixes(desired) {
		if _, ok := have[p]; !ok {
			n.addLine(b, set, p, desired[p], now)
			have[p] = desired[p]
		}
	}
}

func (n *NFT) addLine(b *strings.Builder, set string, p netip.Prefix, until, now time.Time) {
	secs := max(int(until.Sub(now).Round(time.Second).Seconds()), 1)
	fmt.Fprintf(b, "add element inet %s %s { %s timeout %ds }\n", n.Table, set, elem(p), secs)
}

// plan writes the commands for entries against the mirror.
func (n *NFT) plan(entries []Entry, now time.Time) (string, func()) {
	var b strings.Builder
	mirror, want := map[string]map[netip.Prefix]time.Time{}, map[string]map[netip.Prefix]time.Time{}
	for _, set := range verdictSets {
		mirror[set], want[set] = live(n.mirror[set], now), live(n.want[set], now)
	}
	dirty := map[string]bool{}
	for _, e := range entries {
		set, p := target(e.Action, e.Prefix)
		if set == "" {
			continue
		}
		until := now.Add(e.TTL)
		if !isHostSet(set) {
			want[set][p] = until
			dirty[set] = true
			continue
		}
		if _, ok := mirror[set][p]; ok {
			fmt.Fprintf(&b, "delete element inet %s %s { %s }\n", n.Table, set, elem(p))
		}
		mirror[set][p] = until
		n.addLine(&b, set, p, until, now)
	}
	for _, set := range verdictSets {
		if dirty[set] {
			n.sync(&b, set, want[set], mirror[set], now)
		}
	}
	return b.String(), func() { n.mirror, n.want = mirror, want }
}

func (n *NFT) Apply(ctx context.Context, entries []Entry) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	for attempt := 0; ; attempt++ {
		script, commit := n.plan(entries, time.Now())
		if script == "" {
			commit() // a range inside a longer one changes nothing in the kernel, but is still a decision
			return nil
		}
		_, err := n.Run(ctx, script)
		if err == nil {
			commit()
			return nil
		}
		if attempt == 1 {
			return err
		}
		// Most likely an entry expired in the kernel between plan and run. Resync and retry once.
		if m, rerr := n.readSets(ctx); rerr == nil {
			n.mirror = m
		}
	}
}

// Remove lifts exactly the given subjects. A range around a lifted host,
// or a host inside a lifted range, is a separate decision and stays.
func (n *NFT) Remove(ctx context.Context, ps []netip.Prefix) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if m, err := n.readSets(ctx); err == nil {
		n.mirror = m
	}
	now := time.Now()
	var b strings.Builder
	mirror, want := map[string]map[netip.Prefix]time.Time{}, map[string]map[netip.Prefix]time.Time{}
	for _, set := range verdictSets {
		mirror[set], want[set] = live(n.mirror[set], now), live(n.want[set], now)
	}
	dirty := map[string]bool{}
	for _, q := range ps {
		for _, a := range []afp.Action{afp.ActionDrop, afp.ActionThrottle} {
			set, p := target(a, q)
			switch {
			case set == "":
			case isHostSet(set):
				if _, ok := mirror[set][p]; ok {
					fmt.Fprintf(&b, "delete element inet %s %s { %s }\n", n.Table, set, elem(p))
					delete(mirror[set], p)
				}
			default:
				if _, ok := want[set][p]; ok {
					delete(want[set], p)
					dirty[set] = true
				}
			}
		}
	}
	for _, set := range verdictSets {
		if dirty[set] {
			n.sync(&b, set, want[set], mirror[set], now)
		}
	}
	if b.Len() > 0 {
		if _, err := n.Run(ctx, b.String()); err != nil {
			return err
		}
	}
	n.mirror, n.want = mirror, want
	return nil
}

func (n *NFT) replaceSets(ctx context.Context, name string, ps []netip.Prefix) error {
	_, err := n.Run(ctx, n.setScript(name, ps, 0))
	return err
}

// setScript flushes and refills name4/name6 in one transaction. With a ttl,
// every element carries it as a timeout.
func (n *NFT) setScript(name string, ps []netip.Prefix, ttl time.Duration) string {
	suffix := ""
	if ttl > 0 {
		suffix = fmt.Sprintf(" timeout %ds", max(int(ttl.Seconds()), 1))
	}
	v4, v6 := split(ps)
	var b strings.Builder
	for _, x := range []struct {
		set string
		ps  []netip.Prefix
	}{{name + "4", v4}, {name + "6", v6}} {
		fmt.Fprintf(&b, "flush set inet %s %s\n", n.Table, x.set)
		for i := 0; i < len(x.ps); i += 512 {
			chunk := x.ps[i:min(i+512, len(x.ps))]
			ss := make([]string, len(chunk))
			for j, p := range chunk {
				ss[j] = elem(p) + suffix
			}
			fmt.Fprintf(&b, "add element inet %s %s { %s }\n", n.Table, x.set, strings.Join(ss, ", "))
		}
	}
	return b.String()
}

func (n *NFT) ReplaceReputation(ctx context.Context, r Reputation) error {
	var b strings.Builder
	b.WriteString(n.setScript("repin", r.DropIn, ReputationTTL))
	b.WriteString(n.setScript("repout", r.DropOut, ReputationTTL))
	b.WriteString(n.setScript("repthr", r.ThrottleIn, ReputationTTL))
	_, err := n.Run(ctx, b.String())
	return err
}

func (n *NFT) SetProtected(ctx context.Context, ps []netip.Prefix) error {
	return n.replaceSets(ctx, "protect", ps)
}

func (n *NFT) SetTrusted(ctx context.Context, ps []netip.Prefix) error {
	return n.replaceSets(ctx, "trusted", ps)
}

// BreakGlassScript renders the emergency lane. Exported for tests and `afw
// ruleset`. The lane is on only while bgon holds an entry, which lasts
// BreakGlassTTL: the daemon renews it, so it lapses if afw stops.
func (n *NFT) BreakGlassScript(spec *BreakGlassSpec) string {
	var b strings.Builder
	t := n.Table
	fmt.Fprintf(&b, "flush chain inet %s breakglass\n", t)
	fmt.Fprintf(&b, "flush set inet %s bgon\n", t)
	if spec == nil {
		return b.String()
	}
	rule := func(r string) { fmt.Fprintf(&b, "add rule inet %s breakglass %s\n", t, r) }
	rule("ip saddr @protect4 return")
	rule("ip6 saddr @protect6 return")
	rule("ip saddr @trusted4 return")
	rule("ip6 saddr @trusted6 return")
	v4, v6 := split(spec.Internal)
	if len(v4) > 0 {
		rule("ip saddr { " + joinElems(v4) + " } return")
	}
	if len(v6) > 0 {
		rule("ip6 saddr { " + joinElems(v6) + " } return")
	}
	per := spec.PerSource
	if per == "" {
		per = "2/second"
	}
	rule(fmt.Sprintf("meta nfproto ipv4 add @bgm4 { ip saddr limit rate over %s } counter name breakglass drop", per))
	rule(fmt.Sprintf("meta nfproto ipv6 add @bgm6 { ip6 saddr limit rate over %s } counter name breakglass drop", per))
	rule(fmt.Sprintf("limit rate over %d/second burst %d packets counter name breakglass drop", spec.NewcomerRate, spec.NewcomerRate))
	fmt.Fprintf(&b, "add element inet %s bgon { tcp timeout %ds }\n", t, int(BreakGlassTTL.Seconds()))
	return b.String()
}

func joinElems(ps []netip.Prefix) string {
	ss := make([]string, len(ps))
	for i, p := range ps {
		ss[i] = elem(p)
	}
	return strings.Join(ss, ", ")
}

func (n *NFT) BreakGlass(ctx context.Context, spec *BreakGlassSpec) error {
	_, err := n.Run(ctx, n.BreakGlassScript(spec))
	return err
}

var macRe = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)

// DeviceHoldsScript replaces the hold sets in one transaction. Hardware
// addresses reach this from the neighbour table, so anything that is not
// exactly one is dropped before it can become part of a script.
func (n *NFT) DeviceHoldsScript(h DeviceHolds) string {
	var b strings.Builder
	t := n.Table
	for _, set := range []string{"qmac", "cmac", "callow4", "callow6"} {
		fmt.Fprintf(&b, "flush set inet %s %s\n", t, set)
	}
	secs := max(int(h.TTL.Seconds()), 1)
	for _, m := range h.Quarantine {
		if macRe.MatchString(m) {
			fmt.Fprintf(&b, "add element inet %s qmac { %s timeout %ds }\n", t, m, secs)
		}
	}
	macs := make([]string, 0, len(h.Contain))
	for m := range h.Contain {
		if macRe.MatchString(m) {
			macs = append(macs, m)
		}
	}
	sort.Strings(macs)
	for _, m := range macs {
		fmt.Fprintf(&b, "add element inet %s cmac { %s timeout %ds }\n", t, m, secs)
		for _, a := range h.Contain[m] {
			set := "callow4"
			if a = a.Unmap(); !a.IsValid() {
				continue
			} else if a.Is6() {
				set = "callow6"
			}
			fmt.Fprintf(&b, "add element inet %s %s { %s . %s timeout %ds }\n", t, set, m, a, secs)
		}
	}
	return b.String()
}

func (n *NFT) SetDeviceHolds(ctx context.Context, h DeviceHolds) error {
	_, err := n.Run(ctx, n.DeviceHoldsScript(h))
	return err
}

// PortLocksScript replaces the locked ports and who may still open them.
func (n *NFT) PortLocksScript(l PortLocks) string {
	var b strings.Builder
	fmt.Fprintf(&b, "flush set inet %s lockp\n", n.Table)
	b.WriteString(n.setScript("lockok", l.Allow, 0))
	ports := make([]int, 0, len(l.Ports))
	for p := range l.Ports {
		ports = append(ports, int(p))
	}
	sort.Ints(ports)
	for _, p := range ports {
		if ttl := l.Ports[uint16(p)]; ttl > 0 {
			fmt.Fprintf(&b, "add element inet %s lockp { %d timeout %ds }\n", n.Table, p, max(int(ttl.Seconds()), 1))
		} else {
			fmt.Fprintf(&b, "add element inet %s lockp { %d }\n", n.Table, p)
		}
	}
	return b.String()
}

func (n *NFT) SetPortLocks(ctx context.Context, l PortLocks) error {
	_, err := n.Run(ctx, n.PortLocksScript(l))
	return err
}

func (n *NFT) Flush(ctx context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	var b strings.Builder
	for _, set := range append(verdictSets, "repin4", "repin6", "repout4", "repout6", "repthr4", "repthr6", "thrm4", "thrm6", "thrm4h", "thrm6h") {
		fmt.Fprintf(&b, "flush set inet %s %s\n", n.Table, set)
	}
	n.mirror = map[string]map[netip.Prefix]time.Time{}
	n.want = map[string]map[netip.Prefix]time.Time{}
	_, err := n.Run(ctx, b.String())
	return err
}

func (n *NFT) Teardown(ctx context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.mirror = map[string]map[netip.Prefix]time.Time{}
	n.want = map[string]map[netip.Prefix]time.Time{}
	_, err := n.Run(ctx, fmt.Sprintf("add table inet %s\ndelete table inet %s\n", n.Table, n.Table))
	return err
}

// Present reports whether afw's table is in the kernel. Something other
// than afw (an nftables reload, `flush ruleset`) can remove it.
func (n *NFT) Present(ctx context.Context) (bool, error) {
	out, err := n.Query(ctx, "list", "tables")
	if err != nil {
		return false, err
	}
	var doc nftJSON
	if err := json.Unmarshal(out, &doc); err != nil {
		return false, err
	}
	for _, obj := range doc.Nftables {
		var t struct{ Family, Name string }
		if raw, ok := obj["table"]; ok && json.Unmarshal(raw, &t) == nil && t.Family == "inet" && t.Name == n.Table {
			return true, nil
		}
	}
	return false, nil
}

type nftJSON struct {
	Nftables []map[string]json.RawMessage `json:"nftables"`
}

type nftSet struct {
	Name string            `json:"name"`
	Elem []json.RawMessage `json:"elem"`
}

type nftElem struct {
	Elem struct {
		Val     json.RawMessage `json:"val"`
		Expires float64         `json:"expires"`
	} `json:"elem"`
}

func parseVal(raw json.RawMessage) (netip.Prefix, bool) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		p, err := netx.ParsePrefixOrAddr(s)
		return p, err == nil
	}
	var pv struct {
		Prefix struct {
			Addr string `json:"addr"`
			Len  int    `json:"len"`
		} `json:"prefix"`
	}
	if json.Unmarshal(raw, &pv) == nil && pv.Prefix.Addr != "" {
		p, err := netx.ParsePrefixOrAddr(fmt.Sprintf("%s/%d", pv.Prefix.Addr, pv.Prefix.Len))
		return p, err == nil
	}
	return netip.Prefix{}, false
}

// readSets loads live verdict entries and their remaining lifetime from the kernel.
func (n *NFT) readSets(ctx context.Context) (map[string]map[netip.Prefix]time.Time, error) {
	out, err := n.Query(ctx, "list", "table", "inet", n.Table)
	if err != nil {
		return nil, err
	}
	var doc nftJSON
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, err
	}
	now := time.Now()
	res := map[string]map[netip.Prefix]time.Time{}
	for _, obj := range doc.Nftables {
		raw, ok := obj["set"]
		if !ok {
			continue
		}
		var s nftSet
		if json.Unmarshal(raw, &s) != nil || !strings.HasPrefix(s.Name, "drop") && !strings.HasPrefix(s.Name, "thr") || strings.HasPrefix(s.Name, "thrm") {
			continue
		}
		for _, e := range s.Elem {
			var el nftElem
			if json.Unmarshal(e, &el) != nil {
				continue
			}
			if p, ok := parseVal(el.Elem.Val); ok && el.Elem.Expires > 0 {
				// Filed by what it is, so entries from an older layout land in the right set.
				if set, p := target(actionOf(s.Name), p); set != "" {
					sub(res, set)[p] = now.Add(time.Duration(el.Elem.Expires * float64(time.Second)))
				}
			}
		}
	}
	return res, nil
}

func (n *NFT) Stats(ctx context.Context) (map[string]uint64, error) {
	out, err := n.Query(ctx, "list", "counters", "table", "inet", n.Table)
	if err != nil {
		return nil, err
	}
	var doc nftJSON
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, err
	}
	res := map[string]uint64{}
	for _, obj := range doc.Nftables {
		var c struct {
			Name    string `json:"name"`
			Packets uint64 `json:"packets"`
		}
		if raw, ok := obj["counter"]; ok && json.Unmarshal(raw, &c) == nil {
			res[c.Name+"_packets"] = c.Packets
		}
	}
	n.mu.Lock()
	now := time.Now()
	for _, s := range verdictSets {
		m := n.mirror[s]
		if !isHostSet(s) {
			m = n.want[s]
		}
		for _, t := range m {
			if now.Before(t) {
				res["active_"+s]++
			}
		}
	}
	n.mu.Unlock()
	return res, nil
}
