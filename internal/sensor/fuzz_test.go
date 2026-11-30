package sensor

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/fast"
)

// Any bytes NFLOG hands over parse without panicking, and what comes out
// is the packet's own addresses and ports, nothing invented.
func FuzzParsePacket(f *testing.F) {
	f.Add([]byte{0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 45, 9, 20, 7, 192, 168, 1, 2, 0xc3, 0x50, 0x00, 0x16})
	v6 := make([]byte, 60)
	v6[0], v6[6], v6[40], v6[41] = 0x60, 0, 44, 0
	v6[48] = 6
	f.Add(v6)
	f.Add([]byte{0x4f})
	f.Add(append([]byte{0x60, 0, 0, 0, 0, 0, 60, 0}, bytes.Repeat([]byte{60, 255}, 40)...))
	t0 := time.Date(2026, 11, 18, 3, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, b []byte) {
		ev, err := ParsePacket(b, t0)
		if err != nil {
			return
		}
		if ev.Kind != fast.KindNew || !ev.Sampled || !ev.Time.Equal(t0) {
			t.Fatalf("bad event %+v", ev)
		}
		switch b[0] >> 4 {
		case 4:
			if !ev.Src.Addr().Is4() || ev.Src.Addr() != netip.AddrFrom4([4]byte(b[12:16])) || ev.Dst.Addr() != netip.AddrFrom4([4]byte(b[16:20])) || ev.Proto != b[9] {
				t.Fatalf("ipv4 header misread: %+v", ev)
			}
		case 6:
			if !ev.Src.Addr().Is6() || ev.Src.Addr() != netip.AddrFrom16([16]byte(b[8:24])) || ev.Dst.Addr() != netip.AddrFrom16([16]byte(b[24:40])) {
				t.Fatalf("ipv6 header misread: %+v", ev)
			}
		default:
			t.Fatalf("version %d accepted", b[0]>>4)
		}
		if ev.Proto != fast.ProtoTCP && ev.Proto != fast.ProtoUDP && (ev.Src.Port() != 0 || ev.Dst.Port() != 0) {
			t.Fatalf("ports invented for protocol %d", ev.Proto)
		}
		if ev.Src.Port() != 0 || ev.Dst.Port() != 0 {
			// the ports are two big-endian words somewhere in the packet
			var want [4]byte
			binary.BigEndian.PutUint16(want[:2], ev.Src.Port())
			binary.BigEndian.PutUint16(want[2:], ev.Dst.Port())
			if !bytes.Contains(b, want[:]) {
				t.Fatalf("ports %d/%d are not in the packet", ev.Src.Port(), ev.Dst.Port())
			}
		}
	})
}
