// Package device keeps a register of the machines inside the network: which
// hardware each address belongs to, whether afw still trusts it, and whether
// a person has put it on hold.
//
// Trust belongs to the hardware, not the address. A device keeps its record
// when DHCP hands it a new address, and a hold is enforced on its hardware
// address, so a compromised device cannot shed it by re-addressing and
// nobody can get another device held by borrowing its IP.
//
// afw only ever lowers trust. It never holds a device on its own: a hold
// cuts something off, and inside the network that something may be essential.
// Holding and trusting again are a person's decisions.
package device

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"
)

type State string

const (
	Trusted State = "trusted"
	// Watch means afw saw something odd it cannot prove. It lapses by itself.
	Watch State = "watch"
	// Untrusted means proven evidence. It stays until a person clears it,
	// because a device that goes quiet has not become clean.
	Untrusted State = "untrusted"
)

type Hold string

const (
	HoldNone Hold = ""
	// Contain: the device may only start connections to the destinations it
	// already used before it was flagged. For devices too important to cut off.
	Contain Hold = "contain"
	// Quarantine: the device may not start any connection through afw.
	// Connections made to it still work, so it can be reached and cleaned.
	Quarantine Hold = "quarantine"
)

const (
	MaxDevices = 4096
	MaxPeers   = 64
	MaxHolds   = 64
	maxReasons = 8
	// maxUnproven bounds the records known only from evidence that could be
	// forged, so a flood of made-up addresses cannot fill the register.
	maxUnproven = MaxDevices / 8
	// WatchFor is how long unproven suspicion lasts without fresh evidence.
	WatchFor = 24 * time.Hour
)

// Neighbour is one line of the kernel's neighbour table.
type Neighbour struct {
	Addr netip.Addr
	MAC  string
}

type Reason struct {
	TS     time.Time `json:"ts"`
	Class  string    `json:"class"`
	Detail string    `json:"detail"`
	Proven bool      `json:"proven"`
}

type Peer struct {
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Days    int       `json:"days"`
	LastDay int64     `json:"last_day"`
}

type Device struct {
	ID    string       `json:"id"`
	MAC   string       `json:"mac,omitempty"`
	Addrs []netip.Addr `json:"addrs"`
	First time.Time    `json:"first"`
	Last  time.Time    `json:"last"`
	State State        `json:"state"`
	Since time.Time    `json:"since"`
	// FirstFlag is when afw first found fault with it since it was last clean.
	FirstFlag time.Time `json:"first_flag"`
	// Reasons are the evidence behind the state, oldest first.
	Reasons   []Reason     `json:"reasons,omitempty"`
	Hold      Hold         `json:"hold,omitempty"`
	HoldSince time.Time    `json:"hold_since"`
	Allowed   []netip.Addr `json:"allowed,omitempty"`
	// Shared is set while more than one IPv4 address answers from this
	// hardware address: a Wi-Fi extender or a router, not one device.
	Shared bool                 `json:"shared,omitempty"`
	Peers  map[netip.Addr]*Peer `json:"peers,omitempty"`
	// Busy is set once the device has used more destinations than afw keeps.
	Busy bool `json:"busy,omitempty"`
	// Unproven is set while afw knows the address only from evidence that
	// could be forged: it has never completed a connection.
	Unproven bool `json:"unproven,omitempty"`
}

// Label is what the owner said about a device in the config.
type Label struct {
	Name     string
	Critical bool
}

// Registry is not safe for concurrent use; the daemon calls it from its event loop.
type Registry struct {
	devs   map[string]*Device
	byAddr map[netip.Addr]string
	macOf  map[netip.Addr]string
	labels map[string]Label
}

func New() *Registry {
	return &Registry{devs: map[string]*Device{}, byAddr: map[netip.Addr]string{}, macOf: map[netip.Addr]string{}, labels: map[string]Label{}}
}

// NormMAC returns a hardware address in canonical form, or "" if it is not one.
func NormMAC(s string) string {
	hw, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil || len(hw) != 6 {
		return ""
	}
	zero, ones := true, true
	for _, b := range hw {
		zero, ones = zero && b == 0, ones && b == 0xff
	}
	if zero || ones || hw[0]&1 == 1 { // incomplete entries, broadcast and multicast are not devices
		return ""
	}
	return hw.String()
}

// SetLabel names a device by hardware address or by address.
func (r *Registry) SetLabel(key string, l Label) {
	if m := NormMAC(key); m != "" {
		key = m
	}
	r.labels[strings.ToLower(key)] = l
}

func (r *Registry) LabelOf(d *Device) Label {
	if l, ok := r.labels[d.MAC]; ok && d.MAC != "" {
		return l
	}
	for _, a := range d.Addrs {
		if l, ok := r.labels[a.String()]; ok {
			return l
		}
	}
	return Label{}
}

func (r *Registry) add(id, mac string, now time.Time) *Device {
	if len(r.devs) >= MaxDevices {
		r.evict()
	}
	d := &Device{ID: id, MAC: mac, First: now, Last: now, State: Trusted, Since: now}
	r.devs[id] = d
	return d
}

// evict forgets the longest-silent devices, preferring addresses that never
// completed a connection, then ones nothing is known against. A device on
// hold is never forgotten. It frees a sixteenth of the
// register at once: one at a time costs a full scan per new device, which a
// flood of new (or forged) inside addresses would turn into a stall.
func (r *Registry) evict() {
	rank := func(d *Device) int {
		if d.Unproven {
			return -1
		}
		switch d.State {
		case Watch:
			return 1
		case Untrusted:
			return 2
		}
		return 0
	}
	var cands []*Device
	for _, d := range r.devs {
		if d.Hold == HoldNone {
			cands = append(cands, d)
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		if ra, rb := rank(a), rank(b); ra != rb {
			return ra < rb
		}
		if !a.Last.Equal(b.Last) {
			return a.Last.Before(b.Last)
		}
		return a.ID < b.ID
	})
	for _, d := range cands[:min(len(cands), max(1, len(r.devs)/16))] {
		r.remove(d)
	}
}

func (r *Registry) remove(d *Device) {
	for _, a := range d.Addrs {
		if r.byAddr[a] == d.ID {
			delete(r.byAddr, a)
		}
	}
	delete(r.devs, d.ID)
}

func (d *Device) has(a netip.Addr) bool {
	for _, x := range d.Addrs {
		if x == a {
			return true
		}
	}
	return false
}

func (d *Device) drop(a netip.Addr) {
	for i, x := range d.Addrs {
		if x == a {
			d.Addrs = append(d.Addrs[:i], d.Addrs[i+1:]...)
			return
		}
	}
}

func (r *Registry) attach(d *Device, a netip.Addr) {
	if old, ok := r.byAddr[a]; ok && old != d.ID {
		if o := r.devs[old]; o != nil {
			o.drop(a)
		}
	}
	r.byAddr[a] = d.ID
	if !d.has(a) {
		if len(d.Addrs) >= 16 { // IPv6 privacy addresses rotate; keep the recent ones
			delete(r.byAddr, d.Addrs[0])
			d.Addrs = d.Addrs[1:]
		}
		d.Addrs = append(d.Addrs, a)
	}
}

// Seen returns the device behind an inside address, creating its record.
func (r *Registry) Seen(a netip.Addr, now time.Time) *Device {
	a = a.Unmap()
	if id, ok := r.byAddr[a]; ok {
		if d := r.devs[id]; d != nil {
			d.Last = now
			return d
		}
	}
	id, mac := "ip:"+a.String(), r.macOf[a]
	if mac != "" {
		id = "mac:" + mac
	}
	d := r.devs[id]
	if d == nil {
		d = r.add(id, mac, now)
	}
	d.Last = now
	r.attach(d, a)
	return d
}

func worse(a, b State) State {
	rank := map[State]int{Trusted: 0, Watch: 1, Untrusted: 2}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// Neighbours folds in the kernel's view of which hardware holds which
// address. A record kept by address moves under its hardware address once
// that is known, and an address that changes hands moves with it.
func (r *Registry) Neighbours(ns []Neighbour, now time.Time) {
	r.macOf = map[netip.Addr]string{}
	v4 := map[string]int{}
	for _, n := range ns {
		mac, a := NormMAC(n.MAC), n.Addr.Unmap()
		if mac == "" || !a.IsValid() || a.IsLinkLocalUnicast() {
			continue
		}
		r.macOf[a] = mac
		if a.Is4() {
			v4[mac]++
		}
		id := "mac:" + mac
		cur := r.devs[r.byAddr[a]]
		if cur != nil && cur.ID == id {
			continue
		}
		d := r.devs[id]
		if d == nil {
			if cur == nil {
				continue // never seen in traffic: not worth a record yet
			}
			d = r.add(id, mac, now)
			d.Unproven = cur.Unproven
			if cur.MAC == "" {
				d.First = cur.First
			}
		}
		if cur != nil && cur.MAC == "" {
			// The same machine, known only by address until now.
			if s := worse(d.State, cur.State); s != d.State {
				d.State, d.Since = s, cur.Since
			}
			if d.FirstFlag.IsZero() || !cur.FirstFlag.IsZero() && cur.FirstFlag.Before(d.FirstFlag) {
				d.FirstFlag = cur.FirstFlag
			}
			d.Reasons = append(d.Reasons, cur.Reasons...)
			for k, p := range cur.Peers {
				if d.Peers == nil {
					d.Peers = map[netip.Addr]*Peer{}
				}
				if _, ok := d.Peers[k]; !ok && len(d.Peers) < MaxPeers {
					d.Peers[k] = p
				}
			}
			d.Busy = d.Busy || cur.Busy
			d.Unproven = d.Unproven && cur.Unproven
			r.remove(cur)
		}
		r.attach(d, a)
	}
	for _, d := range r.devs {
		if d.MAC != "" {
			d.Shared = v4[d.MAC] > 1
		}
	}
}

// MACOf is the hardware address currently answering for a.
func (r *Registry) MACOf(a netip.Addr) string { return r.macOf[a.Unmap()] }

// Peer records a destination the device completed a connection to.
func (r *Registry) Peer(src, dst netip.Addr, now time.Time) {
	d := r.Seen(src, now)
	d.Unproven = false
	dst = dst.Unmap()
	p, ok := d.Peers[dst]
	if !ok {
		if d.Peers == nil {
			d.Peers = map[netip.Addr]*Peer{}
		}
		if len(d.Peers) >= MaxPeers {
			d.Busy = true
			var oldest netip.Addr
			var ot time.Time
			for k, x := range d.Peers {
				if ot.IsZero() || x.Last.Before(ot) {
					oldest, ot = k, x.Last
				}
			}
			delete(d.Peers, oldest)
		}
		p = &Peer{First: now}
		if !d.FirstFlag.IsZero() && now.Before(d.FirstFlag) {
			// The clock was stepped back. A destination first used after the
			// flag must never count as one the device already used before it.
			p.First = d.FirstFlag
		}
		d.Peers[dst] = p
	}
	p.Last = now
	if day := now.Unix() / 86400; day != p.LastDay {
		p.Days++
		p.LastDay = day
	}
}

// Flag lowers a device's trust on new evidence. It reports whether the state
// changed. It never raises trust and never touches a hold. Evidence that
// could be forged only makes a record in the share of the register kept for
// such records; with no room it is dropped (nil), never at a real device's cost.
func (r *Registry) Flag(a netip.Addr, class, detail string, proven bool, now time.Time) (*Device, bool) {
	fresh := r.known(a) == nil
	if fresh && !proven && !r.roomForUnproven() {
		return nil, false
	}
	d := r.Seen(a, now)
	if proven {
		d.Unproven = false
	} else if fresh {
		d.Unproven = true
	}
	if n := len(d.Reasons); n == 0 || d.Reasons[n-1].Class != class || now.Sub(d.Reasons[n-1].TS) > time.Hour || proven && !d.Reasons[n-1].Proven {
		if n >= maxReasons {
			d.Reasons = d.Reasons[1:]
		}
		d.Reasons = append(d.Reasons, Reason{TS: now, Class: class, Detail: detail, Proven: proven})
	} else {
		d.Reasons[n-1].TS = now
	}
	want := Watch
	if proven {
		want = Untrusted
	}
	if d.FirstFlag.IsZero() {
		d.FirstFlag = now
	}
	if worse(d.State, want) == d.State {
		return d, false
	}
	d.State, d.Since = want, now
	return d, true
}

func (r *Registry) known(a netip.Addr) *Device {
	a = a.Unmap()
	if d := r.devs[r.byAddr[a]]; d != nil {
		return d
	}
	if mac := r.macOf[a]; mac != "" {
		return r.devs["mac:"+mac]
	}
	return r.devs["ip:"+a.String()]
}

// roomForUnproven makes space for one more record backed only by forgeable
// evidence. Such records only ever displace each other.
func (r *Registry) roomForUnproven() bool {
	n := 0
	var oldest *Device
	for _, d := range r.devs {
		if d.Unproven && d.Hold == HoldNone {
			n++
			if oldest == nil || d.Last.Before(oldest.Last) || d.Last.Equal(oldest.Last) && d.ID < oldest.ID {
				oldest = d
			}
		}
	}
	if n < maxUnproven && len(r.devs) < MaxDevices {
		return true
	}
	if oldest == nil {
		return false
	}
	r.remove(oldest)
	return true
}

// Expire lets unproven suspicion lapse. Proven distrust never lapses.
func (r *Registry) Expire(now time.Time) (cleared []*Device) {
	for _, d := range r.devs {
		if d.State != Watch || len(d.Reasons) == 0 || now.Sub(d.Reasons[len(d.Reasons)-1].TS) < WatchFor {
			continue
		}
		d.State, d.Since, d.Reasons, d.FirstFlag = Trusted, now, nil, time.Time{}
		cleared = append(cleared, d)
	}
	return cleared
}

// Get finds a device by id, hardware address or address.
func (r *Registry) Get(q string) *Device {
	q = strings.TrimSpace(q)
	if d := r.devs[q]; d != nil {
		return d
	}
	if m := NormMAC(q); m != "" {
		return r.devs["mac:"+m]
	}
	if a, err := netip.ParseAddr(q); err == nil {
		return r.devs[r.byAddr[a.Unmap()]]
	}
	return nil
}

// UsualPeers lists the destinations a contained device may keep using: the
// ones it had already used before afw first found fault with it.
func (d *Device) UsualPeers() []netip.Addr {
	cut := d.FirstFlag
	var out []netip.Addr
	for a, p := range d.Peers {
		if cut.IsZero() || p.First.Before(cut) {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

var (
	ErrNoHardware = errors.New("afw cannot see this device's hardware address from here (it is behind another router), so it can flag it but not hold it")
	ErrShared     = errors.New("several addresses answer from this hardware address, which means a Wi-Fi extender or router, not one device; holding it would cut off everything behind it")
	ErrBusy       = errors.New("this device talks to too many places for containing to work; quarantine it or leave it")
	ErrNoPeers    = errors.New("afw has not seen this device talk to anything yet, so containing it would be the same as quarantine")
	ErrTooMany    = fmt.Errorf("at most %d devices can be on hold at once", MaxHolds)
)

// SetHold puts a device on hold or releases it. safe is the daemon's veto:
// it refuses anything on the never-blocked list.
func (r *Registry) SetHold(d *Device, h Hold, now time.Time, safe func(*Device) error) error {
	if h == HoldNone {
		d.Hold, d.Allowed, d.HoldSince = HoldNone, nil, time.Time{}
		return nil
	}
	if d.MAC == "" {
		return ErrNoHardware
	}
	if d.Shared {
		return ErrShared
	}
	if err := safe(d); err != nil {
		return err
	}
	if d.Hold == HoldNone {
		n := 0
		for _, x := range r.devs {
			if x.Hold != HoldNone {
				n++
			}
		}
		if n >= MaxHolds {
			return ErrTooMany
		}
	}
	var allowed []netip.Addr
	if h == Contain {
		if d.Busy {
			return ErrBusy
		}
		if allowed = d.UsualPeers(); len(allowed) == 0 {
			return ErrNoPeers
		}
	}
	d.Hold, d.Allowed, d.HoldSince = h, allowed, now
	return nil
}

// Trust is a person saying the device is clean again.
func (r *Registry) Trust(d *Device, now time.Time) {
	d.State, d.Since, d.Reasons, d.FirstFlag = Trusted, now, nil, time.Time{}
	d.Hold, d.Allowed, d.HoldSince = HoldNone, nil, time.Time{}
}

// Held lists every device on hold.
func (r *Registry) Held() []*Device {
	var out []*Device
	for _, d := range r.devs {
		if d.Hold != HoldNone {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// List returns every device, the ones needing attention first.
func (r *Registry) List() []*Device {
	out := make([]*Device, 0, len(r.devs))
	for _, d := range r.devs {
		out = append(out, d)
	}
	rank := func(d *Device) int {
		switch {
		case d.State == Untrusted && d.Hold == HoldNone:
			return 0
		case d.Hold != HoldNone:
			return 1
		case d.State == Watch:
			return 2
		}
		return 3
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := rank(out[i]), rank(out[j]); a != b {
			return a < b
		}
		if !out[i].Last.Equal(out[j].Last) {
			return out[i].Last.After(out[j].Last)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Snapshot and Load keep the register across restarts. Trusted devices with
// nothing learned about them are not worth storing.
func (r *Registry) Snapshot() ([]byte, error) {
	var keep []*Device
	for _, d := range r.List() {
		if d.State != Trusted || d.Hold != HoldNone || len(d.Peers) > 0 {
			keep = append(keep, d)
		}
	}
	return json.Marshal(keep)
}

// Load restores a snapshot. A corrupt file restores nothing: every device
// starts trusted and unheld, which is the direction that cuts nobody off.
func (r *Registry) Load(b []byte) {
	var ds []*Device
	if json.Unmarshal(b, &ds) != nil {
		return
	}
	for _, d := range ds {
		if d == nil || d.ID == "" || len(r.devs) >= MaxDevices {
			continue
		}
		if d.MAC != "" && (NormMAC(d.MAC) != d.MAC || d.ID != "mac:"+d.MAC) {
			continue
		}
		switch d.State {
		case Trusted, Watch, Untrusted:
		default:
			continue
		}
		if d.Hold != HoldNone && d.Hold != Contain && d.Hold != Quarantine || d.Hold != HoldNone && d.MAC == "" {
			d.Hold, d.Allowed = HoldNone, nil
		}
		if len(d.Allowed) > MaxPeers {
			d.Allowed = d.Allowed[:MaxPeers]
		}
		d.Shared = false
		r.devs[d.ID] = d
		for _, a := range d.Addrs {
			r.byAddr[a] = d.ID
		}
	}
}
