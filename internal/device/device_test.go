package device

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

var (
	t0   = time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)
	cam  = netip.MustParseAddr("192.168.1.77")
	nas  = netip.MustParseAddr("192.168.1.10")
	ok   = func(*Device) error { return nil }
	camM = "02:00:00:00:00:77"
)

// Trust follows the hardware: a device that is handed a new address keeps
// its record, and the address it gave up does not carry the stain.
func TestTrustFollowsHardwareNotAddress(t *testing.T) {
	r := New()
	r.Seen(cam, t0)
	r.Neighbours([]Neighbour{{cam, camM}}, t0)
	d, changed := r.Flag(cam, "lateral.decoy", "touched a decoy", true, t0)
	if !changed || d.State != Untrusted || d.ID != "mac:"+camM {
		t.Fatalf("flag: %+v", d)
	}
	moved := netip.MustParseAddr("192.168.1.90")
	r.Neighbours([]Neighbour{{moved, camM}, {cam, "02:00:00:00:00:99"}}, t0.Add(time.Hour))
	if got := r.Get(moved.String()); got == nil || got.State != Untrusted {
		t.Fatalf("the device lost its record with its address: %+v", got)
	}
	if got := r.Seen(cam, t0.Add(time.Hour)); got.State != Trusted || got.MAC != "02:00:00:00:00:99" {
		t.Fatalf("the next holder of the address inherited the distrust: %+v", got)
	}
}

func TestProvenDistrustIsStickyAndSuspicionLapses(t *testing.T) {
	r := New()
	r.Flag(cam, "lateral.scan", "tried many ports", false, t0)
	r.Flag(nas, "c2.known-bad", "contacted a listed address", true, t0)
	if d, changed := r.Flag(nas, "lateral.scan", "tried many ports", false, t0.Add(time.Minute)); changed || d.State != Untrusted {
		t.Fatalf("weaker evidence must not raise trust: %+v", d)
	}
	r.Expire(t0.Add(WatchFor + time.Minute))
	if r.Get(cam.String()).State != Trusted {
		t.Error("unproven suspicion should lapse after a quiet day")
	}
	r.Expire(t0.Add(30 * 24 * time.Hour))
	if r.Get(nas.String()).State != Untrusted {
		t.Error("proven distrust must stay until a person clears it")
	}
	r.Trust(r.Get(nas.String()), t0)
	if d := r.Get(nas.String()); d.State != Trusted || d.Hold != HoldNone {
		t.Errorf("trust again: %+v", d)
	}
}

// A hold cuts a machine off, so every way it could land on the wrong
// machine is refused.
func TestHoldNeedsOneKnownMachine(t *testing.T) {
	r := New()
	d := r.Seen(cam, t0)
	if err := r.SetHold(d, Quarantine, t0, ok); !errors.Is(err, ErrNoHardware) {
		t.Fatalf("held a device known only by address: %v", err)
	}
	// An extender answers for several addresses from one hardware address.
	r.Neighbours([]Neighbour{{cam, camM}, {netip.MustParseAddr("192.168.1.78"), camM}}, t0)
	d = r.Get(cam.String())
	if err := r.SetHold(d, Quarantine, t0, ok); !errors.Is(err, ErrShared) {
		t.Fatalf("held a shared hardware address: %v", err)
	}
	r.Neighbours([]Neighbour{{cam, camM}}, t0)
	veto := errors.New("never blocked")
	if err := r.SetHold(d, Quarantine, t0, func(*Device) error { return veto }); !errors.Is(err, veto) {
		t.Fatalf("the daemon's veto was ignored: %v", err)
	}
	if err := r.SetHold(d, Contain, t0, ok); !errors.Is(err, ErrNoPeers) {
		t.Fatalf("contained a device with no known destinations: %v", err)
	}
	if err := r.SetHold(d, Quarantine, t0, ok); err != nil || len(r.Held()) != 1 {
		t.Fatalf("quarantine: %v", err)
	}
	_ = r.SetHold(d, HoldNone, t0, ok)
	if len(r.Held()) != 0 {
		t.Fatal("release did not release")
	}
}

// Containing freezes a device to what it did before it went wrong.
// Destinations it first used after that are exactly what must be cut.
func TestContainAllowsOnlyDestinationsFromBeforeTheFlag(t *testing.T) {
	r := New()
	plc, hist, c2 := netip.MustParseAddr("192.168.1.50"), netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("203.0.113.66")
	r.Seen(plc, t0)
	r.Neighbours([]Neighbour{{plc, "02:00:00:00:00:50"}}, t0)
	r.Peer(plc, hist, t0)
	r.Flag(plc, "lateral.decoy", "touched a decoy", true, t0.Add(time.Hour))
	r.Peer(plc, c2, t0.Add(2*time.Hour))
	d := r.Get(plc.String())
	if err := r.SetHold(d, Contain, t0.Add(3*time.Hour), ok); err != nil {
		t.Fatal(err)
	}
	if len(d.Allowed) != 1 || d.Allowed[0] != hist {
		t.Fatalf("allowed %v, want only %v", d.Allowed, hist)
	}
	for i := 0; i < MaxPeers+5; i++ {
		r.Peer(nas, netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), t0)
	}
	r.Neighbours([]Neighbour{{plc, "02:00:00:00:00:50"}, {nas, "02:00:00:00:00:10"}}, t0)
	if err := r.SetHold(r.Get(nas.String()), Contain, t0, ok); !errors.Is(err, ErrBusy) {
		t.Fatalf("contained a device with unbounded destinations: %v", err)
	}
}

func TestSnapshotRoundTripAndBadFile(t *testing.T) {
	r := New()
	r.Seen(cam, t0)
	r.Neighbours([]Neighbour{{cam, camM}}, t0)
	r.Flag(cam, "lateral.decoy", "touched a decoy", true, t0)
	_ = r.SetHold(r.Get(cam.String()), Quarantine, t0, ok)
	b, err := r.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	r2 := New()
	r2.Load(b)
	if d := r2.Get(cam.String()); d == nil || d.State != Untrusted || d.Hold != Quarantine {
		t.Fatalf("round trip: %+v", d)
	}
	r3 := New()
	r3.Load([]byte(`[{"id":"mac:zz","mac":"zz","state":"untrusted","hold":"quarantine"},{"id":"ip:10.0.0.1","state":"trusted","hold":"quarantine"},{"id":"x","state":"hacked"}]`))
	if len(r3.Held()) != 0 {
		t.Fatalf("a tampered file put devices on hold: %+v", r3.Held())
	}
}

func TestNeighbourParsers(t *testing.T) {
	arp := "IP address       HW type     Flags       HW address            Mask     Device\n" +
		"192.168.1.1      0x1         0x2         AA:BB:CC:DD:EE:01     *        eth0\n" +
		"192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        eth0\n"
	if ns := parseARP([]byte(arp)); len(ns) != 1 || NormMAC(ns[0].MAC) != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("arp: %+v", ns)
	}
	v6 := "2001:db8::5 dev eth0 lladdr aa:bb:cc:dd:ee:05 REACHABLE\nfe80::1 dev eth0 FAILED\n2001:db8::6 dev eth0 INCOMPLETE\n"
	if ns := parseIPNeigh([]byte(v6)); len(ns) != 1 || ns[0].Addr.String() != "2001:db8::5" {
		t.Fatalf("ip neigh: %+v", ns)
	}
	for _, bad := range []string{"", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "01:00:5e:00:00:01", "aa:bb", "aa:bb:cc:dd:ee:ff; drop"} {
		if NormMAC(bad) != "" {
			t.Errorf("accepted %q as a device", bad)
		}
	}
}

// Anyone on the network can send attempts carrying made-up inside
// addresses. Evidence that can be forged that way may put an address on
// watch, but a flood of it must never push real devices, and the history
// "contain" depends on, out of the register.
func TestForgedFlagsCannotEvictRealDevices(t *testing.T) {
	r := New()
	r.Neighbours([]Neighbour{{cam, camM}}, t0)
	r.Peer(cam, netip.MustParseAddr("93.184.215.1"), t0)
	for i := 1; i < MaxDevices/2; i++ {
		r.Peer(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), netip.MustParseAddr("93.184.215.2"), t0.Add(time.Minute))
	}
	for i := 0; i < 2*MaxDevices; i++ {
		r.Flag(netip.AddrFrom4([4]byte{10, 9, byte(i >> 8), byte(i)}), "lateral.scan", "tried many ports", false, t0.Add(time.Hour))
	}
	if len(r.devs) > MaxDevices {
		t.Fatalf("register holds %d devices", len(r.devs))
	}
	d := r.Get(cam.String())
	if d == nil || len(d.UsualPeers()) != 1 {
		t.Fatalf("a flood of forged flags evicted a real device: %+v", d)
	}
	for i := 1; i < MaxDevices/2; i++ {
		if r.Get(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}).String()) == nil {
			t.Fatalf("real device %d evicted by forged flags", i)
		}
	}
	// A real device arriving later still gets a record, in place of a forged one.
	late := netip.MustParseAddr("10.2.0.1")
	r.Peer(late, netip.MustParseAddr("93.184.215.3"), t0.Add(2*time.Hour))
	if r.Get(late.String()) == nil {
		t.Fatal("a real device found no room")
	}
	// Proof still makes a record, and a completed connection confirms one.
	if d, _ := r.Flag(netip.MustParseAddr("10.3.0.1"), "lateral.decoy", "touched a decoy", true, t0.Add(3*time.Hour)); d == nil || d.State != Untrusted {
		t.Fatalf("proven flag: %+v", d)
	}
}
