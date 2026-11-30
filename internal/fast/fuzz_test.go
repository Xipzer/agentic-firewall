package fast

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/afp"
	"github.com/Xipzer/agentic-firewall/internal/netx"
)

// A journaled observation reads back as the event it came from, so replays
// see what the live engine saw.
func FuzzObservationRoundTrip(f *testing.F) {
	f.Add(`{"afp":"0.1","type":"observation","id":"o","ts":"2026-11-18T03:00:00Z","source":{"tier":"dataplane","agent":"s"},"event":"new","flow":{"src":"::ffff:45.9.20.7:5","dst":"[fd00::1]:22","proto":"tcp"}}`)
	f.Add(`{"afp":"0.1","type":"observation","id":"o","ts":"2026-11-18T03:00:00Z","source":{"tier":"dataplane","agent":"s"},"event":"destroy","flow":{"src":"1.2.3.4","dst":"5.6.7.8","proto":"300"}}`)
	f.Add(`{"afp":"0.1","type":"observation","id":"o","ts":"2026-11-18T03:00:00Z","source":{"tier":"dataplane","agent":"s"},"event":"x","flow":{"src":"[fe80::1%eth0]:1","dst":"1.2.3.4:0","proto":"ICMPv6"}}`)
	f.Fuzz(func(t *testing.T, s string) {
		msg, err := afp.Decode([]byte(s))
		if err != nil {
			return
		}
		o, ok := msg.(*afp.Observation)
		if !ok || o.Flow == nil {
			return
		}
		ev, err := EventFromObservation(o)
		if err != nil {
			t.Fatalf("a valid observation does not convert: %v", err)
		}
		back := ev.Observation(afp.Source{Tier: afp.TierDataplane, Agent: "s"}, DirInbound)
		b, _ := json.Marshal(back)
		msg2, err := afp.Decode(b)
		if err != nil {
			t.Fatalf("converted observation is invalid: %v\n%s", err, b)
		}
		ev2, err := EventFromObservation(msg2.(*afp.Observation))
		if err != nil {
			t.Fatal(err)
		}
		if ev2.key() != ev.key() || ev2.Kind != ev.Kind || ev2.Proto != ev.Proto || !ev2.Time.Equal(ev.Time) {
			t.Fatalf("round trip changed the event:\n%+v\n%+v", ev, ev2)
		}
	})
}

var fuzzSrcs = []string{"103.77.1.9", "103.77.1.10", "45.9.20.7", "192.168.1.50", "192.168.1.2", "1.1.1.1", "::ffff:45.9.20.8", "2a01:4f8::1", "2a01:4f8::2", "fd00::9", "0.0.0.0", "255.255.255.255", "::"}

// Feed the engine arbitrary event sequences, with clock steps, and check it
// never decides against this machine, stays within its memory bounds, and
// only drops on proven evidence.
func FuzzEngine(f *testing.F) {
	f.Add([]byte{0, 0, 22, 0, 1, 0, 22, 0, 2, 0, 22, 40, 3, 5, 0, 0})
	f.Add([]byte{0, 4, 22, 0, 0, 4, 23, 0, 0, 4, 24, 0, 7, 200, 0, 0})
	f.Fuzz(func(t *testing.T, ops []byte) {
		e := newEngine()
		e.p.MaxSubjects, e.p.MaxFlows = 16, 64
		now := t0
		for i := 0; i+4 <= len(ops) && i < 4096; i += 4 {
			op, who, port, dt := ops[i], ops[i+1], ops[i+2], ops[i+3]
			now = now.Add(time.Duration(dt) * 50 * time.Millisecond)
			src := netip.MustParseAddr(fuzzSrcs[int(who)%len(fuzzSrcs)])
			sp := netip.AddrPortFrom(src, 40000+uint16(port))
			dp := netip.AddrPortFrom(netip.MustParseAddr("192.168.1.2"), uint16(port)%32)
			switch op % 8 {
			case 0, 1, 2:
				e.Ingest(Event{Time: now, Kind: Kind(op%3 + 1), Proto: ProtoTCP, Src: sp, Dst: dp})
			case 3:
				e.Ingest(Event{Time: now, Kind: KindNew, Proto: ProtoUDP, Src: sp, Dst: dp})
			case 4:
				e.AddCanary(sp, dp, now)
			case 5:
				e.AddPeer(netx.HostKey(src), "peer", float64(port)/255, port%2 == 0, time.Duration(dt)*time.Minute, "r", now)
			case 6:
				e.Release(netx.HostKey(src), port%2 == 0, time.Minute, now)
			case 7:
				now = now.Add(-time.Duration(dt) * time.Minute) // the wall clock is stepped back
			}
			for _, d := range e.Tick(now) {
				if netx.Contains(e.p.Local, d.Subject.Addr()) || !d.Subject.IsValid() {
					t.Fatalf("decision on this machine or an invalid subject: %+v", d)
				}
				if d.Action == afp.ActionDrop && d.SpoofLimited {
					t.Fatalf("drop on spoofable evidence: %+v", d)
				}
				if d.TTL <= 0 || d.TTL > e.p.P.MaxTTL.D() {
					t.Fatalf("ttl %v outside (0, %v]", d.TTL, e.p.P.MaxTTL.D())
				}
			}
			if len(e.subjects) > e.p.MaxSubjects || len(e.flows) > e.p.MaxFlows {
				t.Fatalf("unbounded: %d subjects, %d flows", len(e.subjects), len(e.flows))
			}
			for _, p := range e.pending {
				if e.clock.Sub(p.start) > e.p.H.HandshakeWait.D()+clockStep {
					t.Fatalf("handshake queue stalled: an item from %v still waits at %v", p.start, e.clock)
				}
			}
		}
	})
}
