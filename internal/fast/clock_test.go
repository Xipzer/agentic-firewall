package fast

import (
	"fmt"
	"testing"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/afp"
)

func (s *sim) brute(src string, from time.Time) {
	for i := 0; i < 30; i++ {
		at := from.Add(time.Duration(i) * 1500 * time.Millisecond)
		sp := addrport(src, 50000+i)
		s.ev(at, KindNew, sp, "192.168.1.2:22")
		s.ev(at.Add(40*time.Millisecond), KindEstablished, sp, "192.168.1.2:22")
		s.ev(at.Add(1200*time.Millisecond), KindEnd, sp, "192.168.1.2:22")
	}
	s.advance(from.Add(50 * time.Second))
}

// The wall clock can be stepped (NTP correcting a Pi with no battery clock,
// a VM snapshot restored). Backwards or forwards, afw must keep detecting,
// keep punishment proportional, and keep its memory bounded.
func TestClockStepsKeepDetectionAndPunishmentProportional(t *testing.T) {
	for _, step := range []time.Duration{-24 * time.Hour, -time.Hour, -2 * time.Minute, 24 * time.Hour} {
		t.Run(fmt.Sprint(step), func(t *testing.T) {
			s := newSim()
			s.brute("103.77.1.9", s.at(0))
			if d, ok := s.last("103.77.1.9/32"); !ok || d.Action != afp.ActionDrop {
				t.Fatalf("no drop before the step: %+v", d)
			}
			s.now = s.now.Add(step)
			// The same attacker returns once its 10-minute block has lapsed in the
			// kernel (whose timers do not follow the wall clock).
			s.out = nil
			s.brute("103.77.1.9", s.now.Add(15*time.Minute))
			d, ok := s.last("103.77.1.9/32")
			if !ok || d.Action != afp.ActionDrop {
				t.Fatalf("returning attacker not blocked again after the clock step: %+v ok=%v", d, ok)
			}
			if d.TTL > 40*time.Minute {
				t.Fatalf("second offence ttl %v: the clock step lengthened the punishment", d.TTL)
			}
			s.out = nil
			s.brute("103.77.1.10", s.now.Add(time.Second))
			if d, ok := s.last("103.77.1.10/32"); !ok || d.Action != afp.ActionDrop {
				t.Fatalf("new attacker not blocked after the clock step: %+v", d)
			}
			// Half-open floods are still noticed, and the handshake queue drains.
			s.out = nil
			from := s.now.Add(time.Second)
			for i := 0; i < 200; i++ {
				s.ev(from.Add(time.Duration(i)*20*time.Millisecond), KindNew, addrport("45.9.20.7", 40000+i), "192.168.1.2:443")
			}
			s.advance(from.Add(20 * time.Second))
			if _, ok := s.last("45.9.20.7/32"); !ok {
				t.Fatal("half-open flood after the clock step went unnoticed")
			}
			if n := len(s.e.pending); n > 10 {
				t.Fatalf("%d handshakes still pending: the sweep stalled", n)
			}
			for _, a := range s.e.ActiveList(s.now) {
				if a.Until.Sub(s.now) > 24*time.Hour+time.Minute {
					t.Fatalf("%s restricted until %v, more than a day after now %v", a.Subject, a.Until, s.now)
				}
			}
		})
	}
}
