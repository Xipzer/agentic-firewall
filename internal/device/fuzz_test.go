package device

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"
)

var canonMAC = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)

// Whatever the neighbour table says, the register only ever keeps
// canonical, unicast hardware addresses (they end up in nft scripts), and a
// hardware address answering for several IPv4 addresses is never holdable.
func FuzzNeighbours(f *testing.F) {
	f.Add([]byte("IP address       HW type     Flags       HW address            Mask     Device\n192.168.1.77     0x1         0x2         02:00:00:00:00:77     *        eth0\n192.168.1.78     0x1         0x2         02:00:00:00:00:77     *        eth0\n192.168.1.79     0x1         0x0         00:00:00:00:00:00     *        eth0\n"),
		[]byte("fe80::1 dev eth0 lladdr 02:00:00:00:00:01 router STALE\nfd00::5 dev eth0 lladdr 02:00:00:00:00:77 REACHABLE\nfd00::6 dev eth0  FAILED\n"))
	f.Add([]byte("192.168.1.5 0x1 0x2 02:00:00:00:00:05;flush *\n"), []byte("fd00::7 lladdr 0200.0000.0007 REACHABLE\n::ffff:192.168.1.5 lladdr 01:00:5e:00:00:01 x\n"))
	f.Fuzz(func(t *testing.T, arp, ip6 []byte) {
		ns := append(parseARP(arp), parseIPNeigh(ip6)...)
		r := New()
		now := time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)
		for _, n := range ns {
			if n.Addr.IsValid() {
				r.Seen(n.Addr, now)
			}
		}
		r.Neighbours(ns, now)
		r.Neighbours(ns, now.Add(time.Minute)) // a second pass must settle, not churn
		v4 := map[string]map[netip.Addr]bool{}
		for _, n := range ns {
			if m, a := NormMAC(n.MAC), n.Addr.Unmap(); m != "" && a.Is4() && !a.IsLinkLocalUnicast() {
				if v4[m] == nil {
					v4[m] = map[netip.Addr]bool{}
				}
				v4[m][a] = true
			}
		}
		for _, d := range r.List() {
			if d.MAC != "" && !canonMAC.MatchString(d.MAC) {
				t.Fatalf("device %s keeps hardware address %q", d.ID, d.MAC)
			}
			if d.MAC != "" && d.ID != "mac:"+d.MAC {
				t.Fatalf("device id %q does not match its hardware address %q", d.ID, d.MAC)
			}
			if len(v4[d.MAC]) > 1 {
				if !d.Shared {
					t.Fatalf("%s answers for %d IPv4 addresses but is not marked shared", d.MAC, len(v4[d.MAC]))
				}
				if err := r.SetHold(d, Quarantine, now, ok); err == nil {
					t.Fatalf("held %s, which answers for several IPv4 addresses", d.MAC)
				}
			}
		}
	})
}

// A huge neighbour table (a flat /16, or an attacker spraying ARP replies)
// must keep the register bounded and fast.
func TestHugeNeighbourTableStaysBounded(t *testing.T) {
	var arp strings.Builder
	arp.WriteString("IP address       HW type     Flags       HW address            Mask     Device\n")
	for i := 0; i < 100000; i++ {
		fmt.Fprintf(&arp, "10.%d.%d.%d 0x1 0x2 02:00:%02x:%02x:%02x:01 * eth0\n", i>>16, (i>>8)&255, i&255, i>>16, (i>>8)&255, i&255)
	}
	start := time.Now()
	ns := parseARP([]byte(arp.String()))
	if len(ns) != 100000 {
		t.Fatalf("parsed %d of 100000 entries", len(ns))
	}
	r := New()
	for _, n := range ns {
		r.Seen(n.Addr, t0) // every one of them was also seen in traffic
	}
	r.Neighbours(ns, t0)
	r.Neighbours(ns, t0.Add(time.Minute))
	if n := len(r.devs); n > MaxDevices {
		t.Fatalf("%d devices kept, cap %d", n, MaxDevices)
	}
	if n := len(r.byAddr); n > MaxDevices*16 {
		t.Fatalf("%d addresses indexed for at most %d devices", n, MaxDevices)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("took %v", took)
	}
}

// IPv6-only networks have no ARP. Devices are still keyed by hardware, a
// device with many privacy addresses is one device and stays holdable, and
// a stepped-back clock cannot make a new destination look like an old one.
func TestIPv6OnlyNetworkAndClockStepForContain(t *testing.T) {
	r := New()
	var ns []Neighbour
	for i := 1; i <= 20; i++ {
		a := netip.MustParseAddr(fmt.Sprintf("2001:db8:1:2::%x", i))
		r.Seen(a, t0)
		ns = append(ns, Neighbour{a, camM})
	}
	r.Neighbours(append(parseIPNeigh([]byte("fe80::77 dev eth0 lladdr 02:00:00:00:00:77 STALE\n")), ns...), t0)
	d := r.Get(camM)
	if d == nil || d.Shared || len(d.Addrs) > 16 {
		t.Fatalf("IPv6-only device: %+v", d)
	}
	usual := netip.MustParseAddr("2606:4700::1")
	r.Peer(d.Addrs[0], usual, t0)
	r.Flag(d.Addrs[0], "lateral.c2", "talked to listed infrastructure", true, t0.Add(time.Hour))
	c2 := netip.MustParseAddr("2a00:1::666")
	r.Peer(d.Addrs[0], c2, t0.Add(-24*time.Hour)) // clock stepped back a day
	got := d.UsualPeers()
	if len(got) != 1 || got[0] != usual {
		t.Fatalf("usual destinations %v: a destination first used after the flag got in", got)
	}
	if err := r.SetHold(d, Contain, t0.Add(2*time.Hour), ok); err != nil {
		t.Fatal(err)
	}
}
