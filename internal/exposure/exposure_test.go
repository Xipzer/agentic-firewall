package exposure

import (
	"net/netip"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)

func visit(l *Ledger, port uint16, src string, at time.Time) {
	a := netip.MustParseAddr(src)
	p, _ := a.Prefix(24)
	l.Observe(port, "tcp", netip.MustParseAddr("192.0.2.1"), a, p, at)
}

func TestDoorsCountDistinctVisitorsAndGoStale(t *testing.T) {
	l := New()
	visit(l, 22, "45.9.20.7", t0)
	visit(l, 22, "45.9.20.8", t0) // same range: one visitor
	visit(l, 22, "103.77.1.9", t0)
	visit(l, 443, "81.2.69.160", t0)
	ds := l.Doors(t0)
	if len(ds) != 2 || ds[0].Port != 22 || ds[0].Sources != 2 || ds[0].Recent[0].Addr.String() != "103.77.1.9" {
		t.Fatalf("doors: %+v", ds)
	}
	for i := 0; i < maxSources+50; i++ {
		visit(l, 22, netip.AddrFrom4([4]byte{100, byte(i >> 8), byte(i), 1}).String(), t0)
	}
	if d := l.Doors(t0)[0]; d.Sources != maxSources || !d.Many || len(d.Recent) != maxRecent {
		t.Fatalf("bounds: sources=%d many=%v recent=%d", d.Sources, d.Many, len(d.Recent))
	}
	if len(l.Doors(t0.Add(Stale+time.Hour))) != 0 {
		t.Error("a door nobody has reached for two weeks should drop off the list")
	}
}

func TestSnapshotKeepsConfirmedLocksOnly(t *testing.T) {
	l := New()
	visit(l, 22, "45.9.20.7", t0)
	l.SetIntended(22, true)
	_ = l.SetLock(22, []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}, t0, time.Time{})
	_ = l.SetLock(3389, nil, t0, t0.Add(10*time.Minute))
	b, err := l.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	l2 := New()
	l2.Load(b)
	if l2.Locked(22) == nil || len(l2.Locked(22).Allow) != 1 {
		t.Fatal("a confirmed lock was lost across a restart")
	}
	if l2.Locked(3389) != nil {
		t.Fatal("a lock still on trial survived a restart")
	}
	if ds := l2.Doors(t0); len(ds) != 1 || !ds[0].Intended || ds[0].Sources != 1 {
		t.Fatalf("doors after reload: %+v", ds)
	}
	l3 := New()
	l3.Load([]byte(`{"locks":[{"port":0}],"doors":[{"port":22,"proto":"smoke"}]}`))
	if len(l3.Locks()) != 0 || len(l3.Doors(t0)) != 0 {
		t.Fatal("a malformed file was accepted")
	}
}
