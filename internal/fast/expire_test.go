package fast

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// conn plays one complete TCP session of the given length.
func (s *sim) conn(at time.Time, src, dst string, length time.Duration) {
	s.ev(at, KindNew, src, dst)
	s.ev(at.Add(20*time.Millisecond), KindEstablished, src, dst)
	s.ev(at.Add(length), KindEnd, src, dst)
}

// Found on the real-network trial: a public server meets thousands of
// one-off scanners a day, and with eviction only at the cap the table grew
// until the memory limit killed afw every day or two.
func TestIdleSubjectsAreForgotten(t *testing.T) {
	s := newSim()
	for i := 0; i < 600; i++ {
		src := netip.AddrPortFrom(netip.AddrFrom4([4]byte{45, byte(i >> 8), byte(i), 9}), 40000).String()
		s.ev(s.at(time.Duration(i)*100*time.Millisecond), KindNew, src, "192.168.1.2:80")
	}
	if n := len(s.e.subjects); n < 600 {
		t.Fatalf("setup: %d subjects", n)
	}
	s.advance(s.at(30 * time.Minute))
	if n := len(s.e.subjects); n != 0 || s.e.Stats.Expired == 0 {
		t.Fatalf("idle subjects kept: %d left, %d expired", n, s.e.Stats.Expired)
	}
	if len(s.e.localFlag) != 0 {
		t.Errorf("lapsed flags kept: %d", len(s.e.localFlag))
	}
}

func TestStageHistoryOutlivesIdleExpiry(t *testing.T) {
	s := newSim()
	src := "103.77.1.9"
	for i := 0; i < 200; i++ {
		s.ev(s.at(time.Duration(i)*20*time.Millisecond), KindNew, addrport(src, 40000), addrport("192.168.1.2", 1000+i))
	}
	s.advance(s.at(10 * time.Second))
	if _, ok := s.last(src + "/32"); !ok {
		t.Fatal("setup: scan not flagged")
	}
	// Quiet for 40 minutes, then back to guess passwords: still one chain.
	s.advance(s.at(40 * time.Minute))
	subj, ok := s.e.subjects[netip.MustParsePrefix(src+"/32")]
	if !ok {
		t.Fatal("a source with attack stages on record was forgotten before ChainWindow")
	}
	if len(subj.ports.m) != 0 {
		t.Errorf("idle subject kept %d port entries", len(subj.ports.m))
	}
	base := s.at(40 * time.Minute)
	for i := 0; i < 30; i++ {
		s.conn(base.Add(time.Duration(i)*1500*time.Millisecond), addrport(src, 50000+i), "192.168.1.2:22", 1200*time.Millisecond)
	}
	s.advance(base.Add(50 * time.Second))
	d, _ := s.last(src + "/32")
	if len(d.Stages) < 2 {
		t.Fatalf("chain lost across the idle gap: %+v", d.Stages)
	}
	// After ChainWindow of silence it goes.
	s.advance(base.Add(ChainWindow + 20*time.Minute))
	if _, ok := s.e.subjects[netip.MustParsePrefix(src+"/32")]; ok {
		t.Error("subject kept past ChainWindow")
	}
}

func TestLongSessionEarnsTrustAfterItsSubjectWentIdle(t *testing.T) {
	s := newSim()
	src := "81.2.69.160"
	s.ev(s.at(0), KindNew, addrport(src, 50000), "192.168.1.2:22")
	s.ev(s.at(20*time.Millisecond), KindEstablished, addrport(src, 50000), "192.168.1.2:22")
	s.advance(s.at(40 * time.Minute))
	if _, ok := s.e.subjects[netip.MustParsePrefix(src+"/32")]; ok {
		t.Fatal("setup: subject should have gone idle")
	}
	s.ev(s.at(40*time.Minute), KindEnd, addrport(src, 50000), "192.168.1.2:22")
	if r, ok := s.e.trust[netip.MustParsePrefix(src+"/32")]; !ok || r.Sessions != 1 {
		t.Fatalf("long session not counted toward trust: %+v", r)
	}
}

func TestActionHoldsSubjectInMemory(t *testing.T) {
	s := newSim()
	src := "103.77.1.9"
	for i := 0; i < 30; i++ {
		s.conn(s.at(time.Duration(i)*1500*time.Millisecond), addrport(src, 50000+i), "192.168.1.2:22", 1200*time.Millisecond)
	}
	s.advance(s.at(50 * time.Second))
	if d, ok := s.last(src + "/32"); !ok || d.TTL < 10*time.Minute {
		t.Fatalf("setup: %+v", d)
	}
	s.e.active[netip.MustParsePrefix(src+"/32")] = activeAction{action: "drop", proposed: "drop", until: s.at(5 * time.Hour)}
	s.advance(s.at(4 * time.Hour))
	if _, ok := s.e.subjects[netip.MustParsePrefix(src+"/32")]; !ok {
		t.Fatal("subject with a live action was forgotten")
	}
}

// Found on the real-network trial: the backend's own database client on the
// private network opened pooled Postgres sessions and called peer health
// ports that were sometimes down, and was flagged as an inside device
// guessing passwords 216 times a day.
func TestFamiliarServiceIsNotBruteForce(t *testing.T) {
	burst := func(s *sim, base time.Time) {
		for i := 0; i < 20; i++ {
			s.conn(base.Add(time.Duration(i)*2*time.Second), addrport("192.168.1.50", 30000+i), "192.168.1.2:5432", 300*time.Millisecond)
		}
		for i := 0; i < 30; i++ {
			s.ev(base.Add(time.Duration(i)*time.Second), KindNew, addrport("192.168.1.50", 31000+i), "192.168.1.2:5432")
		}
		s.advance(base.Add(70 * time.Second))
	}
	fresh := newSim()
	burst(fresh, fresh.at(0))
	d, ok := fresh.last("192.168.1.50/32")
	if !ok || !strings.HasPrefix(d.Class, "lateral.") {
		t.Fatalf("control: an unknown inside client bursting should be flagged, got %+v", d)
	}

	s := newSim()
	for i := 0; i < 12; i++ {
		s.conn(s.at(time.Duration(i)*15*time.Minute), addrport("192.168.1.50", 20000+i), "192.168.1.2:5432", 2*time.Minute)
	}
	if !s.e.isFamiliar(netip.MustParsePrefix("192.168.1.50/32"), netip.MustParseAddrPort("192.168.1.2:5432"), s.now) {
		t.Fatal("12 sessions over 2 h 45 min did not make the service familiar")
	}
	s.out = nil
	burst(s, s.at(3*time.Hour))
	if d, ok := s.last("192.168.1.50/32"); ok {
		t.Fatalf("familiar service flagged: %s (%s)", d.Class, d.Reason)
	}

	// Familiarity is per service: the same device hammering SSH is still seen.
	s.out = nil
	base := s.at(4 * time.Hour)
	for i := 0; i < 30; i++ {
		s.conn(base.Add(time.Duration(i)*1500*time.Millisecond), addrport("192.168.1.50", 40000+i), "192.168.1.2:22", 1200*time.Millisecond)
	}
	s.advance(base.Add(50 * time.Second))
	if d, ok := s.last("192.168.1.50/32"); !ok || d.Class != "lateral.bruteforce" {
		t.Fatalf("guessing on an unfamiliar port missed: %+v", d)
	}
}

func TestFamiliarityNeedsSpreadAndCompletedSessions(t *testing.T) {
	s := newSim()
	k, svc := netip.MustParsePrefix("192.168.1.50/32"), netip.MustParseAddrPort("192.168.1.2:5432")
	for i := 0; i < 50; i++ { // many sessions in one sitting
		s.conn(s.at(time.Duration(i)*time.Minute), addrport("192.168.1.50", 20000+i), svc.String(), 10*time.Second)
	}
	if s.e.isFamiliar(k, svc, s.now) {
		t.Fatal("familiar within one sitting")
	}
	s2 := newSim()
	for i := 0; i < 50; i++ { // failures and short sessions over hours
		at := s2.at(time.Duration(i) * 5 * time.Minute)
		s2.ev(at, KindNew, addrport("192.168.1.50", 20000+i), svc.String())
		s2.conn(at.Add(time.Second), addrport("192.168.1.50", 30000+i), svc.String(), time.Second)
	}
	if s2.e.isFamiliar(k, svc, s2.now) {
		t.Fatal("familiar from failures and short sessions")
	}
	// External sources never become familiar.
	s3 := newSim()
	for i := 0; i < 12; i++ {
		s3.conn(s3.at(time.Duration(i)*15*time.Minute), addrport("81.2.69.160", 20000+i), svc.String(), 2*time.Minute)
	}
	if len(s3.e.familiar) != 0 {
		t.Fatal("external source learned as familiar")
	}
}

func TestFamiliarSurvivesRestartAndLapses(t *testing.T) {
	s := newSim()
	for i := 0; i < 12; i++ {
		s.conn(s.at(time.Duration(i)*15*time.Minute), addrport("192.168.1.50", 20000+i), "192.168.1.2:5432", 2*time.Minute)
	}
	snap := s.e.FamiliarSnapshot()
	n := newSim()
	n.e.LoadFamiliar(snap)
	n.e.LoadFamiliar(map[string]map[string]FamiliarRecord{"8.8.8.8/32": {"192.168.1.2:22": {Sessions: 99, First: t0, Last: t0.Add(5 * time.Hour)}}})
	k, svc := netip.MustParsePrefix("192.168.1.50/32"), netip.MustParseAddrPort("192.168.1.2:5432")
	if !n.e.isFamiliar(k, svc, s.now) {
		t.Fatal("familiarity lost across restart")
	}
	if _, ok := n.e.familiar[netip.MustParsePrefix("8.8.8.8/32")]; ok {
		t.Fatal("loaded familiarity for an outside address")
	}
	n.now = s.now.Add(FamiliarKeep + time.Hour)
	n.e.Tick(n.now)
	if n.e.isFamiliar(k, svc, n.now) || len(n.e.familiar) != 0 {
		t.Fatal("familiarity kept after FamiliarKeep unused")
	}
}
