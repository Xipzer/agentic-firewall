package fast

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/afp"
	"github.com/Xipzer/agentic-firewall/internal/config"
)

var t0 = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

type fakeRep struct{ listed, benign map[netip.Addr]bool }

func (f fakeRep) Lookup(a netip.Addr) (string, float64, bool) {
	if f.listed[a] {
		return "test-feed", 0.3, true
	}
	return "", 0, false
}
func (f fakeRep) Benign(a netip.Addr) bool { return f.benign[a] }

func newEngine() *Engine {
	c := config.Default()
	return New(Params{H: c.Heuristics, P: c.Policy, Local: []netip.Prefix{netip.MustParsePrefix("192.168.1.2/32")},
		Internal: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, SensitivePorts: c.SensitivePorts,
		ServicePorts: []uint16{443}, MaxSubjects: 1024, Rep: fakeRep{}})
}

// sim drives an engine on a simulated clock with a 250 ms tick, like the daemon.
type sim struct {
	e   *Engine
	now time.Time
	out []Decision
}

func (s *sim) at(d time.Duration) time.Time { return t0.Add(d) }

func (s *sim) advance(to time.Time) {
	for s.now.Before(to) {
		s.now = s.now.Add(250 * time.Millisecond)
		s.out = append(s.out, s.e.Tick(s.now)...)
	}
}

func (s *sim) ev(at time.Time, k Kind, src, dst string) {
	s.advance(at)
	s.e.Ingest(Event{Time: at, Kind: k, Proto: ProtoTCP, Src: netip.MustParseAddrPort(src), Dst: netip.MustParseAddrPort(dst)})
}

func (s *sim) last(subject string) (Decision, bool) {
	p := netip.MustParsePrefix(subject)
	for i := len(s.out) - 1; i >= 0; i-- {
		if s.out[i].Subject == p {
			return s.out[i], true
		}
	}
	return Decision{}, false
}

func newSim() *sim { return &sim{e: newEngine(), now: t0} }

func addrport(ip string, port int) string {
	return netip.AddrPortFrom(netip.MustParseAddr(ip), uint16(port)).String()
}

func TestSYNPortScanIsThrottledNotDropped(t *testing.T) {
	s := newSim()
	for i := 0; i < 200; i++ {
		s.ev(s.at(time.Duration(i)*20*time.Millisecond), KindNew, "45.9.20.7:40000", addrport("192.168.1.2", 1000+i))
	}
	s.advance(s.at(10 * time.Second))
	d, ok := s.last("45.9.20.7/32")
	if !ok {
		t.Fatal("no decision for scanner")
	}
	if d.Action != afp.ActionThrottle || !d.SpoofLimited || !d.Escalate {
		t.Fatalf("want spoof-limited throttle with escalation, got %+v", d)
	}
	if d.NonSpoofScore != 0 {
		t.Errorf("SYN-only evidence must carry no non-spoofable weight, got %v", d.NonSpoofScore)
	}
}

func TestSSHBruteForceIsDropped(t *testing.T) {
	s := newSim()
	src := "103.77.1.9"
	for i := 0; i < 30; i++ {
		at := s.at(time.Duration(i) * 1500 * time.Millisecond)
		sp := addrport(src, 50000+i)
		s.ev(at, KindNew, sp, "192.168.1.2:22")
		s.ev(at.Add(40*time.Millisecond), KindEstablished, sp, "192.168.1.2:22")
		s.ev(at.Add(1200*time.Millisecond), KindEnd, sp, "192.168.1.2:22")
	}
	s.advance(s.at(50 * time.Second))
	d, ok := s.last(src + "/32")
	if !ok || d.Action != afp.ActionDrop {
		t.Fatalf("want drop for brute force, got %+v (ok=%v)", d, ok)
	}
	if d.TTL != 10*time.Minute {
		t.Errorf("first offence ttl = %v", d.TTL)
	}
}

func TestNormalUsageStaysQuiet(t *testing.T) {
	s := newSim()
	// An internal laptop loading pages: 40 hosts over 10 s, all handshakes complete.
	for i := 0; i < 40; i++ {
		at := s.at(time.Duration(i) * 250 * time.Millisecond)
		sp := addrport("192.168.1.50", 40000+i)
		dst := addrport("151.101.1."+itoa(i+1), 443)
		s.ev(at, KindNew, sp, dst)
		s.ev(at.Add(30*time.Millisecond), KindEstablished, sp, dst)
	}
	// A visitor to a published HTTPS service: 20 quick connections.
	for i := 0; i < 20; i++ {
		at := s.at(time.Duration(i) * 200 * time.Millisecond)
		sp := addrport("81.2.69.160", 30000+i)
		s.ev(at, KindNew, sp, "192.168.1.2:443")
		s.ev(at.Add(20*time.Millisecond), KindEstablished, sp, "192.168.1.2:443")
	}
	s.advance(s.at(20 * time.Second))
	for _, d := range s.out {
		if d.Action != afp.ActionObserve {
			t.Errorf("benign traffic produced %s on %s: %s", d.Action, d.Subject, d.Reason)
		}
	}
}

func itoa(i int) string { return netip.AddrFrom4([4]byte{0, 0, 0, byte(i)}).String()[6:] }

func TestDistributedScanCaughtAtAggregate(t *testing.T) {
	s := newSim()
	// 16 hosts in one /24, each touching only 6 ports: below host thresholds.
	for h := 0; h < 16; h++ {
		for p := 0; p < 6; p++ {
			at := s.at(time.Duration(h*6+p) * 90 * time.Millisecond)
			s.ev(at, KindNew, addrport("80.82.77."+itoa(h+10), 40000), addrport("192.168.1.2", 2000+h*6+p))
		}
	}
	s.advance(s.at(12 * time.Second))
	if _, ok := s.last("80.82.77.10/32"); ok {
		if d, _ := s.last("80.82.77.10/32"); d.Action.Severity() > afp.ActionObserve.Severity() {
			t.Errorf("single member should not be acted on: %+v", d)
		}
	}
	d, ok := s.last("80.82.77.0/24")
	if !ok || d.Action.Severity() < afp.ActionThrottle.Severity() || !d.Aggregate {
		t.Fatalf("want aggregate throttle on /24, got %+v ok=%v", d, ok)
	}
}

func TestSlowScanCaughtOverLongWindow(t *testing.T) {
	s := newSim()
	for i := 0; i < 130; i++ {
		s.ev(s.at(time.Duration(i)*4*time.Second), KindNew, "193.32.162.5:51000", addrport("192.168.1.2", 3000+i))
	}
	s.advance(s.at(9 * time.Minute))
	d, ok := s.last("193.32.162.5/32")
	if !ok || d.Action.Severity() < afp.ActionThrottle.Severity() {
		t.Fatalf("slow scan missed: %+v ok=%v", d, ok)
	}
	found := false
	for _, sg := range d.Signals {
		found = found || sg.Name == "slow_scan"
	}
	if !found {
		t.Errorf("slow_scan signal missing: %+v", d.Signals)
	}
}

func TestRepeatOffenderTTLGrowsAndCaps(t *testing.T) {
	s := newSim()
	src := "103.77.1.9"
	var ttls []time.Duration
	for round := 0; round < 5; round++ {
		base := time.Duration(round) * 3 * time.Hour
		for i := 0; i < 30; i++ {
			at := s.at(base + time.Duration(i)*1500*time.Millisecond)
			sp := addrport(src, 50000+i)
			s.ev(at, KindNew, sp, "192.168.1.2:22")
			s.ev(at.Add(40*time.Millisecond), KindEstablished, sp, "192.168.1.2:22")
			s.ev(at.Add(time.Second), KindEnd, sp, "192.168.1.2:22")
		}
		s.advance(s.at(base + time.Minute))
		d, _ := s.last(src + "/32")
		ttls = append(ttls, d.TTL)
		s.e.Release(netip.MustParsePrefix(src+"/32"), false, 0, s.now) // simulate expiry between rounds
	}
	want := []time.Duration{10 * time.Minute, 40 * time.Minute, 160 * time.Minute, 640 * time.Minute, 24 * time.Hour}
	for i := range want {
		if ttls[i] != want[i] {
			t.Fatalf("ttl progression %v, want %v", ttls, want)
		}
	}
}

func TestUnblockGraceHolds(t *testing.T) {
	s := newSim()
	src := "103.77.1.9"
	brute := func(base time.Duration) {
		for i := 0; i < 30; i++ {
			at := s.at(base + time.Duration(i)*1500*time.Millisecond)
			sp := addrport(src, 50000+i)
			s.ev(at, KindNew, sp, "192.168.1.2:22")
			s.ev(at.Add(40*time.Millisecond), KindEstablished, sp, "192.168.1.2:22")
			s.ev(at.Add(time.Second), KindEnd, sp, "192.168.1.2:22")
		}
	}
	brute(0)
	s.advance(s.at(46 * time.Second))
	s.e.Release(netip.MustParsePrefix(src+"/32"), false, time.Hour, s.now)
	n := len(s.out)
	brute(time.Minute)
	s.advance(s.at(2 * time.Minute))
	if len(s.out) != n {
		t.Fatalf("subject in grace was re-decided: %+v", s.out[n:])
	}
}

func TestPeerEvidenceSpoofabilityPropagates(t *testing.T) {
	s := newSim()
	p := netip.MustParsePrefix("185.220.101.4/32")
	s.e.AddPeer(p, "gw", 0.9*0.95, true, time.Hour, "peer throttle", s.now)
	s.advance(s.at(time.Second))
	d, _ := s.last(p.String())
	if d.Action != afp.ActionThrottle || !d.PeerDerived {
		t.Fatalf("spoofable peer evidence must cap at throttle, got %+v", d)
	}
	q := netip.MustParsePrefix("185.220.101.5/32")
	s.e.AddPeer(q, "gw", 0.9*0.95, false, time.Hour, "peer drop", s.now)
	s.advance(s.at(2 * time.Second))
	d, _ = s.last(q.String())
	if d.Action != afp.ActionDrop || !d.PeerDerived {
		t.Fatalf("trusted non-spoofable peer drop should drop, got %+v", d)
	}
	if !s.e.Release(q, true, 0, s.now) {
		t.Error("peer-only release should lift a peer-derived action")
	}
}

func TestBoundedMemory(t *testing.T) {
	s := newSim()
	for i := 0; i < 5000; i++ {
		ip := netip.AddrFrom4([4]byte{45, byte(i >> 8), byte(i), 1})
		s.e.Ingest(Event{Time: s.now, Kind: KindNew, Proto: ProtoTCP, Src: netip.AddrPortFrom(ip, 1), Dst: netip.MustParseAddrPort("192.168.1.2:80")})
	}
	if len(s.e.subjects) > 1024 {
		t.Fatalf("subjects unbounded: %d", len(s.e.subjects))
	}
	if s.e.Stats.Evicted == 0 {
		t.Error("expected evictions")
	}
}

func TestSelfTrafficIgnored(t *testing.T) {
	s := newSim()
	for i := 0; i < 300; i++ {
		s.ev(s.at(time.Duration(i)*10*time.Millisecond), KindNew, "192.168.1.2:40000", addrport("8.8.8.8", 1000+i))
	}
	s.advance(s.at(5 * time.Second))
	if len(s.out) != 0 {
		t.Fatalf("own traffic produced decisions: %+v", s.out)
	}
}

func TestIPv6RotationWithinSlash64(t *testing.T) {
	s := newSim()
	for i := 0; i < 150; i++ {
		src := netip.AddrPortFrom(netip.AddrFrom16([16]byte{0x2a, 0x0e, 0, 1, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, byte(i >> 8), byte(i)}), 40000)
		at := s.at(time.Duration(i) * 30 * time.Millisecond)
		s.advance(at)
		s.e.Ingest(Event{Time: at, Kind: KindNew, Proto: ProtoTCP, Src: src, Dst: netip.MustParseAddrPort("[2001:db8::2]:" + itoa(i%250+1))})
	}
	s.advance(s.at(8 * time.Second))
	d, ok := s.last("2a0e:1:0:7::/64")
	if !ok || d.Action.Severity() < afp.ActionThrottle.Severity() {
		t.Fatalf("rotating v6 scanner not grouped by /64: %+v ok=%v", d, ok)
	}
}

// longSession records a real, completed session from src lasting a minute.
func (s *sim) longSession(at time.Time, src string, port int) {
	sp := addrport(src, port)
	s.ev(at, KindNew, sp, "192.168.1.2:443")
	s.ev(at.Add(50*time.Millisecond), KindEstablished, sp, "192.168.1.2:443")
	s.ev(at.Add(time.Minute), KindEnd, sp, "192.168.1.2:443")
}

func TestIncumbentCannotBeFramedBySpoofing(t *testing.T) {
	s := newSim()
	phone := "82.132.1.50"
	// Three real sessions over two days earn trust. One day is not enough.
	s.longSession(s.at(0), phone, 40001)
	s.longSession(s.at(2*time.Hour), phone, 40002)
	s.longSession(s.at(4*time.Hour), phone, 40003)
	if s.e.Incumbent(netip.MustParsePrefix(phone+"/32"), s.now) {
		t.Fatal("trust earned in a single day")
	}
	s.longSession(s.at(26*time.Hour), phone, 40004)
	if !s.e.Incumbent(netip.MustParsePrefix(phone+"/32"), s.now) {
		t.Fatal("trust not earned after sessions on two days")
	}
	// Attacker spoofs a SYN scan "from" the phone.
	base := s.at(27 * time.Hour)
	for i := 0; i < 300; i++ {
		s.ev(base.Add(time.Duration(i)*10*time.Millisecond), KindNew, addrport(phone, 50000), addrport("192.168.1.2", 1000+i))
	}
	s.advance(base.Add(10 * time.Second))
	for _, d := range s.out {
		if d.Subject.Addr().String() == phone && d.Action != afp.ActionObserve {
			t.Fatalf("spoofed evidence acted on an incumbent: %+v", d)
		}
	}
	// Real brute force from the same address is still stopped.
	base = s.at(28 * time.Hour)
	for i := 0; i < 40; i++ {
		at := base.Add(time.Duration(i) * time.Second)
		sp := addrport(phone, 51000+i)
		s.ev(at, KindNew, sp, "192.168.1.2:22")
		s.ev(at.Add(40*time.Millisecond), KindEstablished, sp, "192.168.1.2:22")
		s.ev(at.Add(time.Second), KindEnd, sp, "192.168.1.2:22")
	}
	s.advance(base.Add(45 * time.Second))
	d, _ := s.last(phone + "/32")
	if d.Action != afp.ActionDrop || !d.Incumbent || !d.Escalate {
		t.Fatalf("proven abuse from an incumbent should drop and escalate: %+v", d)
	}
}

func TestSpoofedEvidenceNeverLengthensPunishment(t *testing.T) {
	s := newSim()
	victim := "8.8.4.4"
	for round := 0; round < 4; round++ {
		base := time.Duration(round) * time.Hour
		for i := 0; i < 200; i++ {
			s.ev(s.at(base+time.Duration(i)*20*time.Millisecond), KindNew, addrport(victim, 53), addrport("192.168.1.2", 1000+i))
		}
		s.advance(s.at(base + 15*time.Second))
		d, _ := s.last(victim + "/32")
		if d.Action != afp.ActionThrottle || d.TTL != 10*time.Minute {
			t.Fatalf("round %d: spoofable evidence gave %s for %v", round, d.Action, d.TTL)
		}
	}
}

func TestClassification(t *testing.T) {
	cases := map[string]Decision{
		"access.bruteforce":               {Signals: []afp.Signal{{Name: "short_sessions", Weight: 0.9}}},
		"recon.scan.vertical":             {Signals: []afp.Signal{{Name: "conn_rate", Weight: 0.8}, {Name: "port_fanout", Weight: 0.7}}},
		"dos.syn-flood":                   {Signals: []afp.Signal{{Name: "handshake_fail", Weight: 0.8}, {Name: "conn_rate", Weight: 0.7}}},
		"recon.scan.slow":                 {Signals: []afp.Signal{{Name: "slow_scan", Weight: 0.6}}},
		"lateral.scan.horizontal":         {Signals: []afp.Signal{{Name: "host_fanout", Weight: 0.6}}, Internal: true},
		"recon.scan.vertical.distributed": {Signals: []afp.Signal{{Name: "port_fanout", Weight: 0.7}}, Aggregate: true},
		"peer.reported":                   {Signals: []afp.Signal{{Name: "peer:gw", Weight: 0.7}}},
		"infra.known-bad":                 {Signals: []afp.Signal{{Name: "reputation", Weight: 0.3}}},
	}
	for want, d := range cases {
		if got := Classify(d); got != want {
			t.Errorf("Classify = %q, want %q", got, want)
		}
	}
}

// One completed connection to a decoy port is proven evidence: drop at once.
func TestDecoyTouchDropsImmediately(t *testing.T) {
	s := newSim()
	s.e.AddCanary(netip.MustParseAddrPort("45.9.20.7:40000"), netip.MustParseAddrPort("192.168.1.2:2323"), s.now)
	s.advance(s.at(250 * time.Millisecond))
	d, ok := s.last("45.9.20.7/32")
	if !ok || d.Action != afp.ActionDrop || d.SpoofLimited || d.Class != "recon.decoy" {
		t.Fatalf("want an immediate proven drop, got %+v ok=%v", d, ok)
	}
	// This machine's own address can never become a subject.
	s.e.AddCanary(netip.MustParseAddrPort("192.168.1.2:40000"), netip.MustParseAddrPort("192.168.1.2:2323"), s.now)
	s.advance(s.at(time.Second))
	if _, ok := s.last("192.168.1.2/32"); ok {
		t.Fatal("self became a subject")
	}
	// An inside device touching a decoy is a compromise symptom.
	s.e.AddCanary(netip.MustParseAddrPort("192.168.1.77:40000"), netip.MustParseAddrPort("192.168.1.2:2323"), s.now)
	s.advance(s.at(2 * time.Second))
	d, _ = s.last("192.168.1.77/32")
	if !d.Internal || d.Class != "lateral.decoy" || !d.Escalate {
		t.Fatalf("internal decoy touch: %+v", d)
	}
}

// Scan, then brute force, then a decoy: an automated intrusion chain.
func TestKillChainIsLinkedAndEscalated(t *testing.T) {
	s := newSim()
	src := "103.77.1.9"
	for i := 0; i < 40; i++ {
		s.ev(s.at(time.Duration(i)*50*time.Millisecond), KindNew, addrport(src, 40000), addrport("192.168.1.2", 1000+i))
	}
	for i := 0; i < 30; i++ {
		at := s.at(20*time.Second + time.Duration(i)*time.Second)
		sp := addrport(src, 50000+i)
		s.ev(at, KindNew, sp, "192.168.1.2:22")
		s.ev(at.Add(40*time.Millisecond), KindEstablished, sp, "192.168.1.2:22")
		s.ev(at.Add(900*time.Millisecond), KindEnd, sp, "192.168.1.2:22")
	}
	s.advance(s.at(55 * time.Second))
	d, _ := s.last(src + "/32")
	if d.Class != "chain.recon-access" || !d.Escalate || len(d.Stages) != 2 {
		t.Fatalf("want chain.recon-access, got class %q stages %v", d.Class, d.Stages)
	}
	if d.ProvenStages != 1 {
		t.Fatalf("recon is spoofable, access is proven: %d", d.ProvenStages)
	}
	n := len(s.out)
	s.e.AddCanary(netip.MustParseAddrPort(src+":41000"), netip.MustParseAddrPort("192.168.1.2:2323"), s.now)
	s.advance(s.at(56 * time.Second))
	if len(s.out) == n {
		t.Fatal("a chain that gained a stage must be re-issued")
	}
	d, _ = s.last(src + "/32")
	if d.Class != "chain.recon-access-decoy" || d.ProvenStages != 2 || d.Action != afp.ActionDrop {
		t.Fatalf("got class %q proven %d action %s", d.Class, d.ProvenStages, d.Action)
	}
	if d.TTL < 40*time.Minute {
		t.Fatalf("a proven chain is not a first offence: ttl %v", d.TTL)
	}
}

// A chain whose next stage starts within a minute of the last is machine
// speed (Unit 42: a tailored follow-up 21 s after a sweep). A person who
// reads the scan and starts a password guesser minutes later is still a
// chain, but not marked as machine speed.
func TestMachineSpeedChainIsMarked(t *testing.T) {
	run := func(gap time.Duration) Decision {
		s := newSim()
		src := "103.77.1.9"
		for i := 0; i < 40; i++ {
			s.ev(s.at(time.Duration(i)*50*time.Millisecond), KindNew, addrport(src, 40000), addrport("192.168.1.2", 1000+i))
		}
		for i := 0; i < 30; i++ {
			at := s.at(gap + time.Duration(i)*time.Second)
			sp := addrport(src, 50000+i)
			s.ev(at, KindNew, sp, "192.168.1.2:22")
			s.ev(at.Add(40*time.Millisecond), KindEstablished, sp, "192.168.1.2:22")
			s.ev(at.Add(900*time.Millisecond), KindEnd, sp, "192.168.1.2:22")
		}
		s.advance(s.at(gap + 35*time.Second))
		d, _ := s.last(src + "/32")
		if len(d.Stages) != 2 {
			t.Fatalf("gap %v: want a two-stage chain, got %v (%s)", gap, d.Stages, d.Class)
		}
		return d
	}
	fast := run(20 * time.Second)
	if !fast.MachineSpeed || !strings.Contains(fast.Reason, "machine speed") {
		t.Fatalf("a follow-up 20 s after the sweep is machine speed: %v %q", fast.MachineSpeed, fast.Reason)
	}
	slow := run(5 * time.Minute)
	if slow.MachineSpeed || strings.Contains(slow.Reason, "machine speed") {
		t.Fatalf("a follow-up 5 minutes later is not machine speed: %q", slow.Reason)
	}
	if !slow.Escalate || !fast.Escalate {
		t.Fatal("both are chains and must be escalated")
	}
}

// Forged scan traffic must not be stitched onto a source's real behaviour to
// turn what deserves a throttle into a drop.
func TestForgedStageCannotUpgradeToDrop(t *testing.T) {
	alone, framed := newSim(), newSim()
	victim := "82.132.1.50"
	sessions := func(s *sim) {
		for i := 0; i < 24; i++ { // enough for a throttle on its own, not a drop
			at := s.at(15*time.Second + time.Duration(i)*time.Second)
			sp := addrport(victim, 50000+i)
			s.ev(at, KindNew, sp, "192.168.1.2:8080")
			s.ev(at.Add(40*time.Millisecond), KindEstablished, sp, "192.168.1.2:8080")
			s.ev(at.Add(900*time.Millisecond), KindEnd, sp, "192.168.1.2:8080")
		}
	}
	sessions(alone)
	alone.advance(alone.at(45 * time.Second))
	base, _ := alone.last(victim + "/32")
	if base.Action != afp.ActionThrottle {
		t.Fatalf("baseline should be a throttle, got %s", base.Action)
	}
	for i := 0; i < 300; i++ { // attacker forges a scan in the victim's name
		framed.ev(framed.at(time.Duration(i)*20*time.Millisecond), KindNew, addrport(victim, 40000), addrport("192.168.1.2", 1000+i))
	}
	sessions(framed)
	framed.advance(framed.at(45 * time.Second))
	for _, d := range framed.out {
		if d.Subject.Addr().String() == victim && d.Action == afp.ActionDrop {
			t.Fatalf("forged recon upgraded a throttle to a drop: %+v", d.Signals)
		}
	}
	d, _ := framed.last(victim + "/32")
	if d.NonSpoofScore > base.NonSpoofScore {
		t.Fatalf("forged traffic raised the proven score from %v to %v", base.NonSpoofScore, d.NonSpoofScore)
	}
}

// session records a completed session from src lasting dur, with the byte
// count conntrack reports at its end (zero when byte counting is off).
func (s *sim) session(at time.Time, src string, port int, dur time.Duration, bytes uint64) {
	sp, dst := netip.MustParseAddrPort(addrport(src, port)), netip.MustParseAddrPort("192.168.1.2:443")
	s.ev(at, KindNew, sp.String(), dst.String())
	s.ev(at.Add(50*time.Millisecond), KindEstablished, sp.String(), dst.String())
	s.advance(at.Add(dur))
	s.e.Ingest(Event{Time: at.Add(dur), Kind: KindEnd, Proto: ProtoTCP, Src: sp, Dst: dst, Bytes: bytes, Packets: bytes / 500})
}

// Trust needs real use spread over most of a day. Sessions either side of
// midnight are minutes apart, not two days; idle sessions are not real use.
func TestTrustNeedsARealSpreadAndRealUse(t *testing.T) {
	inc := func(s *sim, ip string) bool { return s.e.Incumbent(netip.MustParsePrefix(ip+"/32"), s.now) }
	s := newSim()
	mid := time.Date(2026, 11, 18, 23, 57, 0, 0, time.UTC)
	s.now = mid
	for i, at := range []time.Duration{0, 40 * time.Second, 4 * time.Minute} {
		s.session(mid.Add(at), "45.9.20.7", 40001+i, 31*time.Second, 0)
	}
	if inc(s, "45.9.20.7") {
		t.Fatal("trust earned in minutes across midnight")
	}
	// Spread over a day, but every session idle: no real use with byte counting on.
	s = newSim()
	for i, at := range []time.Duration{0, 2 * time.Hour, 21 * time.Hour} {
		s.session(s.at(at), "45.9.20.8", 40001+i, 31*time.Second, 400)
	}
	if inc(s, "45.9.20.8") {
		t.Fatal("trust earned by idle sessions")
	}
	// Spread over less than a day of real use: still not trusted.
	s = newSim()
	for i, at := range []time.Duration{0, 2 * time.Hour, 12 * time.Hour, 19 * time.Hour} {
		s.session(s.at(at), "45.9.20.9", 40001+i, 5*time.Minute, 1<<20)
	}
	if inc(s, "45.9.20.9") {
		t.Fatal("trust earned in under a day")
	}
	s.session(s.at(21*time.Hour), "45.9.20.9", 40009, 5*time.Minute, 1<<20)
	if !inc(s, "45.9.20.9") {
		t.Fatal("real use over a day did not earn trust")
	}
	// A record saved before this rule, claiming two days, must earn it again.
	s = newSim()
	day := s.now.Unix() / 86400
	s.e.LoadTrust(map[string]TrustRecord{"45.9.20.10/32": {Sessions: 3, Days: 2, LastDay: day, LastSeen: s.now},
		"45.9.20.11/32": {Sessions: 9, Days: 4, LastDay: day, LastSeen: s.now}})
	if inc(s, "45.9.20.10") || !inc(s, "45.9.20.11") {
		t.Fatalf("saved trust: two-day record trusted=%v, four-day record trusted=%v", inc(s, "45.9.20.10"), inc(s, "45.9.20.11"))
	}
}

// One range (an IPv6 /48 holds 65 536 /64 subjects) cannot fill the trust
// table and push real regulars out, and a flood from many ranges evicts
// newcomers before anyone who has earned trust.
func TestTrustTableCannotBeWipedFromOneRange(t *testing.T) {
	s := newSim()
	regular := netip.MustParsePrefix("45.9.20.7/32")
	for d := 0; d < 3; d++ {
		s.longSession(s.at(time.Duration(d)*25*time.Hour), "45.9.20.7", 40000+d)
	}
	if !s.e.Incumbent(regular, s.now) {
		t.Fatal("the regular did not earn trust")
	}
	flood := func(prefix string, n int) {
		base := s.now.Add(time.Minute)
		for i := 0; i < n; i++ {
			sp := netip.MustParseAddrPort(fmt.Sprintf("[%s:%x::1]:30000", prefix, i))
			at := base.Add(time.Duration(i) * time.Millisecond)
			dst := netip.MustParseAddrPort("[2001:db8:1::2]:443")
			s.e.Ingest(Event{Time: at, Kind: KindNew, Proto: ProtoTCP, Src: sp, Dst: dst})
			s.e.Ingest(Event{Time: at, Kind: KindEstablished, Proto: ProtoTCP, Src: sp, Dst: dst})
			s.e.Ingest(Event{Time: at.Add(31 * time.Second), Kind: KindEnd, Proto: ProtoTCP, Src: sp, Dst: dst})
		}
		s.now = base.Add(time.Hour)
	}
	flood("2001:db8:77", maxTrust)
	n := 0
	for k := range s.e.trust {
		if k.Addr().Is6() {
			n++
		}
	}
	if n > maxTrustPerRange || !s.e.Incumbent(regular, s.now) {
		t.Fatalf("one /48 holds %d trust records (cap %d); regular still trusted=%v", n, maxTrustPerRange, s.e.Incumbent(regular, s.now))
	}
	for r := 0; r < maxTrust/maxTrustPerRange+16; r++ { // past the table cap
		flood(fmt.Sprintf("2001:db8:%x", 0x100+r), maxTrustPerRange)
	}
	if len(s.e.trust) > maxTrust || !s.e.Incumbent(regular, s.now) {
		t.Fatalf("after a flood from many ranges: %d records, regular still trusted=%v", len(s.e.trust), s.e.Incumbent(regular, s.now))
	}
}

// Failed attempts that conntrack reports can carry any source address, so a
// flood of them is cheap. It must not push a real brute forcer's evidence
// out of memory: proven evidence is evicted last.
func TestForgedNoiseCannotEraseProvenEvidence(t *testing.T) {
	s := newSim() // MaxSubjects 1024
	n := 0
	for i := 0; i < 40; i++ {
		at := s.at(time.Duration(i) * 1500 * time.Millisecond)
		sp := addrport("103.77.1.9", 50000+i)
		s.ev(at, KindNew, sp, "192.168.1.2:22")
		s.ev(at.Add(40*time.Millisecond), KindEstablished, sp, "192.168.1.2:22")
		s.ev(at.Add(1200*time.Millisecond), KindEnd, sp, "192.168.1.2:22")
		for j := 0; j < 1100; j++ {
			n++
			src := fmt.Sprintf("%d.%d.%d.%d:1234", 11+n%200, (n/200)%250, (n/50000)%250, 1+n%250)
			s.e.Ingest(Event{Time: at.Add(1300 * time.Millisecond), Kind: KindEnd, Proto: ProtoTCP,
				Src: netip.MustParseAddrPort(src), Dst: netip.MustParseAddrPort("192.168.1.2:80")})
		}
	}
	s.advance(s.at(70 * time.Second))
	if len(s.e.subjects) > 1024 {
		t.Fatalf("subjects unbounded: %d", len(s.e.subjects))
	}
	if d, ok := s.last("103.77.1.9/32"); !ok || d.Action != afp.ActionDrop {
		t.Fatalf("forged noise hid a real brute force: %+v (evicted %d)", d, s.e.Stats.Evicted)
	}
}

// Found on the first real network (2 Dec 2026): a server whose own health
// checks to a sleeping peer on the same private network never completed was
// reported as an inside device flooding. The machine afw runs on is never a
// subject, whoever it was calling.
func TestOwnFailedCallsToInsidePeersAreNeverASubject(t *testing.T) {
	s := newSim()
	for i := 0; i < 70; i++ {
		at := s.at(time.Duration(i) * 800 * time.Millisecond)
		// Outgoing calls are not sampled, so only the close is seen, unanswered.
		s.ev(at, KindEnd, addrport("192.168.1.2", 40000+i), "192.168.1.9:8792")
		s.ev(at, KindNew, addrport("192.168.1.2", 50000+i), "192.168.1.9:8793")
	}
	s.advance(s.at(70 * time.Second))
	if d, ok := s.last("192.168.1.2/32"); ok {
		t.Fatalf("this machine became a subject: %+v", d)
	}
	// A different inside device doing the same is still noticed.
	for i := 0; i < 70; i++ {
		s.ev(s.at(70*time.Second+time.Duration(i)*800*time.Millisecond), KindEnd, addrport("192.168.1.77", 40000+i), "192.168.1.9:8792")
	}
	s.advance(s.at(140 * time.Second))
	if _, ok := s.last("192.168.1.77/32"); !ok {
		t.Fatal("another inside device with the same behaviour went unnoticed: the test would pass on a deaf engine")
	}
}
