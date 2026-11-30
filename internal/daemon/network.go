package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/afp"
	"github.com/Xipzer/agentic-firewall/internal/device"
	"github.com/Xipzer/agentic-firewall/internal/enforce"
	"github.com/Xipzer/agentic-firewall/internal/exposure"
	"github.com/Xipzer/agentic-firewall/internal/fast"
	"github.com/Xipzer/agentic-firewall/internal/netx"
)

// This file is the part of afw that looks at the owner's own side: the
// machines inside the network and the doors the outside world has reached.
//
// Two rules hold throughout. afw only reports and lowers trust by itself;
// every action that cuts something off here (holding a device, locking a
// port) is a person's, arrives over the root-only socket or the loopback
// interface, and refuses the never-blocked list. And each of those actions
// undoes itself if afw stops (holds) or if nobody proves it is safe (locks).

const (
	holdTTL       = 5 * time.Minute
	holdRenew     = 120 // ticks: 30 s
	neighbourSkew = 2 * time.Second
)

var portNames = map[uint16]string{21: "FTP", 22: "SSH", 23: "Telnet", 445: "File sharing", 1433: "SQL Server", 2323: "Telnet", 3306: "MySQL",
	3389: "Remote desktop", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8291: "Router admin", 9200: "Elasticsearch", 27017: "MongoDB"}

func portLabel(p uint16) string {
	if n, ok := portNames[p]; ok {
		return fmt.Sprintf("%s (port %d)", n, p)
	}
	return fmt.Sprintf("port %d", p)
}

func (d *Daemon) initNetwork() {
	d.Devices, d.Doors = device.New(), exposure.New()
	for _, l := range d.Cfg.Devices {
		key := l.MAC
		if key == "" {
			key = l.Addr
		}
		d.Devices.SetLabel(key, device.Label{Name: l.Name, Critical: l.Critical})
	}
	d.adminPort, d.lockProof = map[uint16]bool{}, map[uint16]exposure.Visit{}
	for _, p := range d.Cfg.SensitivePorts {
		d.adminPort[p] = true
	}
	if d.NoState {
		return
	}
	if b, err := os.ReadFile(filepath.Join(d.Cfg.StateDir, "devices.json")); err == nil {
		d.Devices.Load(b)
	}
	if b, err := os.ReadFile(filepath.Join(d.Cfg.StateDir, "doors.json")); err == nil {
		d.Doors.Load(b)
	}
}

func (d *Daemon) saveNetwork() {
	if d.NoState || os.MkdirAll(d.Cfg.StateDir, 0o750) != nil {
		return
	}
	write := func(name string, b []byte, err error) {
		if err != nil {
			return
		}
		tmp := filepath.Join(d.Cfg.StateDir, name+".tmp")
		if os.WriteFile(tmp, b, 0o640) == nil {
			_ = os.Rename(tmp, filepath.Join(d.Cfg.StateDir, name))
		}
	}
	b, err := d.Devices.Snapshot()
	write("devices.json", b, err)
	b, err = d.Doors.Snapshot()
	write("doors.json", b, err)
}

func (d *Daemon) event(now time.Time, kind string, kv map[string]any) {
	m := map[string]any{"afp": afp.Version, "type": "event", "ts": now.UTC(), "event": kind, "node": d.Cfg.Node}
	for k, v := range kv {
		m[k] = v
	}
	d.record(m)
}

func (d *Daemon) inside(a netip.Addr) bool {
	return netx.Contains(d.internal, a) && !netx.Contains(d.local, a)
}

// observeNetwork learns from one sensor event: which inside devices exist
// and who they usually talk to, and which of our ports the outside reaches.
func (d *Daemon) observeNetwork(ev fast.Event, dir fast.Direction) {
	src, dst := ev.Src.Addr().Unmap(), ev.Dst.Addr().Unmap()
	done := ev.Kind == fast.KindEstablished && ev.Proto == fast.ProtoTCP || ev.Kind == fast.KindEnd && ev.Proto == fast.ProtoUDP && ev.Assured
	if (dir == fast.DirOutbound || dir == fast.DirInternal) && d.inside(src) {
		// A record is made only once a device completes a connection. A bare
		// attempt can carry a forged address, and a flood of those must not
		// be able to fill the register.
		if done {
			d.Devices.Peer(src, dst, ev.Time)
		}
	}
	port := ev.Dst.Port()
	if !done || port == 0 || dir != fast.DirInbound && dir != fast.DirInternal {
		return
	}
	if lk := d.Doors.Locked(port); lk != nil && !lk.Trial.IsZero() && ev.Time.After(lk.Since.Add(neighbourSkew)) {
		// Someone the lock allows has got through since it began.
		d.lockProof[port] = exposure.Visit{Addr: src, Last: ev.Time}
	}
	if dir != fast.DirInbound || netx.Contains(d.Guard.Protected(), src) {
		return
	}
	for _, p := range d.Cfg.Canary.Ports {
		if p == port {
			return // our own decoy, not a door
		}
	}
	proto := "tcp"
	if ev.Proto == fast.ProtoUDP {
		proto = "udp"
	}
	d.Doors.Observe(port, proto, dst, src, netx.AggKey(src), ev.Time)
}

// flagDevice lowers an inside device's trust when the fast tier's own
// evidence says it is behaving like an attacker. A peer's or an adviser's
// word is not enough: they could be pointing at a victim.
func (d *Daemon) flagDevice(dec fast.Decision, now time.Time) {
	if !dec.Internal || dec.Aggregate || dec.PeerDerived || !(strings.HasPrefix(dec.Class, "lateral.") || strings.HasPrefix(dec.Class, "c2.")) {
		return
	}
	a := dec.Subject.Addr()
	for i := len(dec.Evidence) - 1; i >= 0; i-- {
		if s := dec.Evidence[i].Src.Addr().Unmap(); dec.Subject.Contains(s) {
			a = s
			break
		}
	}
	if !d.inside(a) {
		return
	}
	// Proof here means the device completed connections: to a decoy, or in
	// the quick-fire pattern of password guessing. Anything a neighbour could
	// produce by sending packets that carry this device's address is not proof,
	// and neither is a high rate of completed connections: a game update or a
	// busy browser tab looks the same.
	miss := 1.0
	for _, s := range dec.Signals {
		if !s.Spoofable && (s.Name == "canary" || s.Name == "short_sessions") {
			miss *= 1 - min(max(s.Weight, 0), 0.999)
		}
	}
	dev, changed := d.Devices.Flag(a, dec.Class, dec.Reason, 1-miss >= d.Cfg.Policy.Throttle, now)
	if !changed {
		return
	}
	d.Log.Warn("device trust lowered", "device", dev.ID, "address", a, "state", dev.State, "class", dec.Class)
	d.event(now, "device", map[string]any{"device": dev.ID, "address": a.String(), "state": dev.State, "class": dec.Class, "by": "afw"})
	d.saveNetwork()
}

// holdVeto refuses a hold that could land on something that must stay up.
func (d *Daemon) holdVeto(dev *device.Device) error {
	now := d.Now()
	if d.never == nil || now.Sub(d.neverAt) > 30*time.Second || now.Before(d.neverAt) {
		d.never, d.neverAt = append(d.Guard.Protected(), d.discover().Gateways...), now
	}
	never := d.never
	for _, a := range dev.Addrs {
		if netx.Contains(never, a) || netx.Contains(d.local, a) {
			return fmt.Errorf("%s is on the never-blocked list", a)
		}
	}
	for _, p := range never {
		if netx.IsHost(p) && p.Addr().Is4() || p.Bits() == 128 {
			if d.Devices.MACOf(p.Addr()) == dev.MAC {
				return fmt.Errorf("its hardware address also answers for %s, which is never blocked (it may be your router)", p.Addr())
			}
		}
	}
	return nil
}

func (d *Daemon) pushHolds(ctx context.Context) {
	if !d.enforcing() {
		return
	}
	h := enforce.DeviceHolds{TTL: holdTTL, Contain: map[string][]netip.Addr{}}
	for _, dev := range d.Devices.Held() {
		if dev.Hold == device.Quarantine {
			h.Quarantine = append(h.Quarantine, dev.MAC)
		} else {
			h.Contain[dev.MAC] = dev.Allowed
		}
	}
	if err := d.Enforcer.SetDeviceHolds(ctx, h); err != nil {
		d.Log.Error("device holds", "err", err)
	}
}

func (d *Daemon) lockAllow() []netip.Prefix {
	// This machine's own addresses always pass: a lock is against the
	// outside, and must not break a local program talking to a local port.
	out := append([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}, d.internal...)
	out = append(out, d.local...)
	out = append(out, d.Cfg.LockAllow()...)
	for _, l := range d.Doors.Locks() {
		out = append(out, l.Allow...)
	}
	return netx.Collapse(out)
}

func (d *Daemon) pushLocks(ctx context.Context, now time.Time) {
	if !d.enforcing() {
		return
	}
	l := enforce.PortLocks{Ports: map[uint16]time.Duration{}, Allow: d.lockAllow()}
	for _, k := range d.Doors.Locks() {
		if k.Trial.IsZero() {
			l.Ports[k.Port] = 0
		} else {
			// The kernel removes a trial lock by itself, a little after afw would.
			l.Ports[k.Port] = max(k.Trial.Sub(now), 0) + 10*time.Second
		}
	}
	if err := d.Enforcer.SetPortLocks(ctx, l); err != nil {
		d.Log.Error("port locks", "err", err)
	}
}

// pushNetwork re-applies holds and locks after the table was rebuilt.
func (d *Daemon) pushNetwork(ctx context.Context) {
	d.pushHolds(ctx)
	d.pushLocks(ctx, d.Now())
}

func (d *Daemon) networkTick(ctx context.Context, now time.Time) {
	if d.ticks%4 == 0 {
		lapsed := false
		for _, k := range d.Doors.Locks() {
			if !k.Trial.IsZero() && now.After(k.Trial) {
				d.Doors.Unlock(k.Port)
				delete(d.lockProof, k.Port)
				lapsed = true
				d.Log.Warn("lock on trial removed itself: nobody confirmed it", "port", k.Port)
				d.event(now, "lock", map[string]any{"port": k.Port, "state": "lapsed", "by": "afw"})
			}
		}
		if lapsed {
			d.pushLocks(ctx, now)
		}
	}
	if d.ticks%holdRenew == 0 {
		for _, dev := range d.Devices.Expire(now) {
			d.event(now, "device", map[string]any{"device": dev.ID, "state": dev.State, "by": "afw"})
		}
		if len(d.Devices.Held()) > 0 {
			d.pushHolds(ctx) // renew: holds expire in the kernel unless afw keeps saying so
		}
	}
	if d.ticks%2400 == 0 {
		d.saveNetwork()
	}
}

// neighbourLoop re-reads the neighbour table every half minute. Reading it
// can be slow on a large network, so it happens off the event loop.
func (d *Daemon) neighbourLoop(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		var read func() []device.Neighbour
		d.do(func() { read = d.Neigh })
		if read == nil {
			continue
		}
		ns := read()
		if ctx.Err() == nil {
			d.do(func() { d.neighbours(ctx, ns, d.Now()) })
		}
	}
}

// neighbours folds in a fresh neighbour table, then re-checks every hold
// against it: a hold whose hardware address has started answering for a
// protected address, or for several addresses, is released at once.
func (d *Daemon) neighbours(ctx context.Context, ns []device.Neighbour, now time.Time) {
	d.Devices.Neighbours(ns, now)
	for _, dev := range d.Devices.Held() {
		err := d.holdVeto(dev)
		if err == nil && dev.Shared {
			err = device.ErrShared
		}
		if err == nil {
			continue
		}
		_ = d.Devices.SetHold(dev, device.HoldNone, now, nil)
		dev.Reasons = append(dev.Reasons, device.Reason{TS: now, Class: "hold.released", Detail: "afw released its hold on this device: " + err.Error(), Proven: true})
		d.Log.Warn("device hold released", "device", dev.ID, "why", err)
		d.event(now, "device", map[string]any{"device": dev.ID, "hold": "", "why": err.Error(), "by": "afw"})
		d.saveNetwork()
	}
	d.pushHolds(ctx)
}

// ---- what a person can do --------------------------------------------------

// DeviceAction applies a person's decision about one inside device.
func (d *Daemon) DeviceAction(ctx context.Context, q, do string, force bool) (DeviceView, error) {
	var v DeviceView
	var err error
	d.do(func() {
		now := d.Now()
		dev := d.Devices.Get(q)
		if dev == nil {
			err = errors.New("afw has not seen a device with that address")
			return
		}
		label := d.Devices.LabelOf(dev)
		switch do {
		case "quarantine":
			if label.Critical && !force {
				err = errors.New("this device is marked critical. Contain it to keep it working with the places it already talks to, or confirm that you want it cut off")
				return
			}
			err = d.Devices.SetHold(dev, device.Quarantine, now, d.holdVeto)
		case "contain":
			err = d.Devices.SetHold(dev, device.Contain, now, d.holdVeto)
		case "release":
			err = d.Devices.SetHold(dev, device.HoldNone, now, nil)
		case "trust":
			d.Devices.Trust(dev, now)
		default:
			err = errors.New("want quarantine, contain, release or trust")
		}
		if err != nil {
			return
		}
		d.Log.Warn("device decision", "device", dev.ID, "do", do)
		d.event(now, "device", map[string]any{"device": dev.ID, "state": dev.State, "hold": dev.Hold, "allowed": len(dev.Allowed), "by": "operator"})
		d.pushHolds(ctx)
		d.saveNetwork()
		v = d.deviceView(dev)
	})
	return v, err
}

func (d *Daemon) lockPasses(a netip.Addr, extra []netip.Prefix) bool {
	return netx.Contains(d.Guard.Protected(), a) || netx.Contains(d.local, a) || netx.Contains(d.lockAllow(), a) || netx.Contains(extra, a)
}

// LockPort limits new connections to a port to the owner's own network and
// listed addresses. It starts on trial and removes itself unless confirmed.
// from is where the person asking is connected from, when that is known.
func (d *Daemon) LockPort(ctx context.Context, port uint16, allow []string, from string) error {
	var extra []netip.Prefix
	for _, s := range allow {
		p, err := netx.ParsePrefixOrAddr(strings.TrimSpace(s))
		if err != nil {
			return fmt.Errorf("%q is not an address or a range", s)
		}
		if p.Addr().Is4() && p.Bits() < d.Cfg.Policy.MinPrefix4 || p.Addr().Is6() && p.Bits() < d.Cfg.Policy.MinPrefix6 {
			return fmt.Errorf("%s is too wide to be a list of your own addresses", p)
		}
		extra = append(extra, p)
	}
	var err error
	d.do(func() {
		now := d.Now()
		switch {
		case !d.enforcing():
			err = errors.New("locks need blocking to be on")
		case d.Tarpit != nil && slicesHas(d.Cfg.Canary.Ports, port):
			err = errors.New("that port is one of afw's decoys")
		case d.Doors.Locked(port) != nil:
			err = errors.New("that port is already locked. Remove the lock first to change who it allows")
		}
		if a, perr := netip.ParseAddr(from); err == nil && perr == nil && !d.lockPasses(a.Unmap(), extra) {
			err = fmt.Errorf("you are connected from %s, which this lock would turn away. Allow it as well, or you will not get back in", a)
		}
		if err != nil {
			return
		}
		trial := d.Cfg.Lock.Trial.D()
		if err = d.Doors.SetLock(port, extra, now, now.Add(trial)); err != nil {
			return
		}
		delete(d.lockProof, port)
		d.pushLocks(ctx, now)
		d.Log.Warn("port locked on trial", "port", port, "allow", extra, "removes itself at", now.Add(trial).Format(time.RFC3339))
		d.event(now, "lock", map[string]any{"port": port, "state": "trial", "allow": len(extra), "by": "operator"})
	})
	return err
}

func slicesHas(ps []uint16, p uint16) bool {
	for _, x := range ps {
		if x == p {
			return true
		}
	}
	return false
}

// ConfirmLock makes a trial lock permanent. Without force it needs proof:
// a connection that got through after the lock began.
func (d *Daemon) ConfirmLock(ctx context.Context, port uint16, force bool) error {
	var err error
	d.do(func() {
		now := d.Now()
		lk := d.Doors.Locked(port)
		switch {
		case lk == nil:
			err = errors.New("that port is not locked")
		case lk.Trial.IsZero():
			return
		case d.lockProof[port].Addr.IsValid() || force:
			_ = d.Doors.SetLock(port, lk.Allow, lk.Since, time.Time{})
			delete(d.lockProof, port)
			d.pushLocks(ctx, now)
			d.saveNetwork()
			d.event(now, "lock", map[string]any{"port": port, "state": "kept", "by": "operator"})
		default:
			err = errors.New("nobody has connected to that port since it was locked, so afw cannot tell that you can still get in. Open a new connection first")
		}
	})
	return err
}

func (d *Daemon) UnlockPort(ctx context.Context, port uint16) error {
	var err error
	d.do(func() {
		if !d.Doors.Unlock(port) {
			err = errors.New("that port is not locked")
			return
		}
		delete(d.lockProof, port)
		d.pushLocks(ctx, d.Now())
		d.saveNetwork()
		d.event(d.Now(), "lock", map[string]any{"port": port, "state": "removed", "by": "operator"})
	})
	return err
}

// DoorIntended records that an open admin port is meant to be open.
func (d *Daemon) DoorIntended(port uint16, yes bool) error {
	var err error
	d.do(func() {
		if !d.Doors.SetIntended(port, yes) {
			err = errors.New("afw has not seen that port reached from outside")
			return
		}
		d.saveNetwork()
		d.event(d.Now(), "door", map[string]any{"port": port, "intended": yes, "by": "operator"})
	})
	return err
}

// ---- views -----------------------------------------------------------------

type DeviceView struct {
	ID        string          `json:"id"`
	Name      string          `json:"name,omitempty"`
	MAC       string          `json:"mac,omitempty"`
	Addrs     []string        `json:"addrs"`
	Critical  bool            `json:"critical,omitempty"`
	State     device.State    `json:"state"`
	Since     time.Time       `json:"since"`
	Hold      device.Hold     `json:"hold,omitempty"`
	HoldSince time.Time       `json:"hold_since"`
	Last      time.Time       `json:"last"`
	Reasons   []device.Reason `json:"reasons,omitempty"`
	// Allowed is where a contained device may still connect; Usual is where
	// it would be allowed to if it were contained now.
	Allowed []string `json:"allowed,omitempty"`
	Usual   []string `json:"usual,omitempty"`
	// NoHold and NoContain say, in words, why an action is not on offer.
	NoHold    string `json:"no_hold,omitempty"`
	NoContain string `json:"no_contain,omitempty"`
}

func strs[T fmt.Stringer](xs []T) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = x.String()
	}
	return out
}

func (d *Daemon) deviceView(dev *device.Device) DeviceView {
	l := d.Devices.LabelOf(dev)
	v := DeviceView{ID: dev.ID, Name: l.Name, MAC: dev.MAC, Addrs: strs(dev.Addrs), Critical: l.Critical, State: dev.State, Since: dev.Since.UTC(),
		Hold: dev.Hold, HoldSince: dev.HoldSince.UTC(), Last: dev.Last.UTC(), Reasons: dev.Reasons, Allowed: strs(dev.Allowed)}
	switch err := d.holdVeto(dev); {
	case dev.MAC == "":
		v.NoHold = device.ErrNoHardware.Error()
	case dev.Shared:
		v.NoHold = device.ErrShared.Error()
	case err != nil:
		v.NoHold = err.Error()
	}
	if dev.Hold == device.HoldNone {
		v.Usual = strs(dev.UsualPeers())
		switch {
		case dev.Busy:
			v.NoContain = device.ErrBusy.Error()
		case len(v.Usual) == 0:
			v.NoContain = device.ErrNoPeers.Error()
		}
	}
	return v
}

type DoorView struct {
	Port    uint16    `json:"port"`
	Proto   string    `json:"proto"`
	Admin   bool      `json:"admin,omitempty"`
	Sources int       `json:"sources"`
	Many    bool      `json:"many,omitempty"`
	Last    time.Time `json:"last"`
	// Regulars are recent outside visitors with a history of real sessions here.
	Regulars []string  `json:"regulars,omitempty"`
	Intended bool      `json:"intended,omitempty"`
	Lock     *LockView `json:"lock,omitempty"`
}

type LockView struct {
	Since time.Time `json:"since"`
	Trial time.Time `json:"trial"`
	Allow []string  `json:"allow,omitempty"`
	// Proof is the latest connection that got through a lock on trial.
	Proof *exposure.Visit `json:"proof,omitempty"`
}

type NetworkView struct {
	Devices []DeviceView `json:"devices"`
	Doors   []DoorView   `json:"doors"`
	// OwnNetwork and Listed are who a locked port still answers.
	OwnNetwork []string `json:"own_network"`
	Listed     []string `json:"listed"`
	Enforcing  bool     `json:"enforcing"`
	// Hardware is false when afw has no neighbour table to read, so no
	// device can be told apart at hardware level.
	Hardware bool `json:"hardware"`
}

func (d *Daemon) lockView(port uint16) *LockView {
	lk := d.Doors.Locked(port)
	if lk == nil {
		return nil
	}
	v := &LockView{Since: lk.Since.UTC(), Trial: lk.Trial, Allow: strs(lk.Allow)}
	if p, ok := d.lockProof[port]; ok && !lk.Trial.IsZero() {
		v.Proof = &p
	}
	return v
}

// NetworkView is the owner's side of the picture, for the interface and CLI.
func (d *Daemon) NetworkView() NetworkView {
	v := NetworkView{Devices: []DeviceView{}, Doors: []DoorView{}}
	d.do(func() {
		now := d.Now()
		v.Enforcing, v.Hardware = d.enforcing(), d.Neigh != nil
		v.OwnNetwork, v.Listed = strs(netx.Collapse(d.internal)), strs(d.Cfg.LockAllow())
		for i, dev := range d.Devices.List() {
			if i == 500 {
				break
			}
			v.Devices = append(v.Devices, d.deviceView(dev))
		}
		shown := map[uint16]bool{}
		for _, door := range d.Doors.Doors(now) {
			dv := DoorView{Port: door.Port, Proto: door.Proto, Admin: d.adminPort[door.Port], Sources: door.Sources, Many: door.Many,
				Last: door.Last.UTC(), Intended: door.Intended, Lock: d.lockView(door.Port)}
			for _, r := range door.Recent {
				if d.Engine.Incumbent(netx.HostKey(r.Addr), now) && len(dv.Regulars) < 5 {
					dv.Regulars = append(dv.Regulars, r.Addr.String())
				}
			}
			shown[door.Port] = true
			v.Doors = append(v.Doors, dv)
		}
		for _, lk := range d.Doors.Locks() {
			if !shown[lk.Port] { // locked before anyone outside was seen reaching it
				v.Doors = append(v.Doors, DoorView{Port: lk.Port, Proto: "tcp", Admin: d.adminPort[lk.Port], Lock: d.lockView(lk.Port)})
			}
		}
		sort.SliceStable(v.Doors, func(i, j int) bool {
			rank := func(x DoorView) int {
				switch {
				case x.Admin && x.Lock == nil && !x.Intended:
					return 0
				case x.Lock != nil:
					return 1
				case x.Admin:
					return 2
				}
				return 3
			}
			return rank(v.Doors[i]) < rank(v.Doors[j])
		})
	})
	return v
}

func deviceName(v DeviceView) string {
	if v.Name != "" {
		return v.Name
	}
	if len(v.Addrs) > 0 {
		return v.Addrs[0]
	}
	return strings.TrimPrefix(strings.TrimPrefix(v.ID, "mac:"), "ip:")
}

// networkAttention lists what on the owner's side needs a person. It must
// run on the event loop.
func (d *Daemon) networkAttention(now time.Time) []Attention {
	var out []Attention
	for _, dev := range d.Devices.List() {
		if dev.State == device.Trusted || dev.Hold != device.HoldNone {
			continue
		}
		v := d.deviceView(dev)
		a := Attention{Level: "act", Title: deviceName(v) + " is no longer trusted", Do: "device", Since: dev.Since.UTC().Format(time.RFC3339)}
		if dev.State == device.Watch {
			a.Level, a.Title = "check", deviceName(v)+" is acting oddly"
		}
		if n := len(dev.Reasons); n > 0 {
			a.Detail = sentence(dev.Reasons[n-1].Detail)
		}
		a.Detail = strings.TrimSpace(a.Detail + " afw is watching it, not blocking it.")
		if len(v.Addrs) > 0 {
			a.Subject = v.Addrs[len(v.Addrs)-1]
		}
		out = append(out, a)
		if len(out) == 8 {
			break
		}
	}
	var open []string
	for _, door := range d.Doors.Doors(now) {
		if d.adminPort[door.Port] && !door.Intended && d.Doors.Locked(door.Port) == nil && door.Proto == "tcp" {
			open = append(open, portLabel(door.Port))
		}
	}
	if n := len(open); n > 0 {
		t := "An admin port is reachable from the internet"
		if n > 1 {
			t = strconv.Itoa(n) + " admin ports are reachable from the internet"
		}
		sort.Strings(open)
		out = append(out, Attention{Level: "check", Title: t, Do: "open-network",
			Detail: "Outside addresses have connected to " + strings.Join(open, ", ") + ". Lock each one to your own addresses, or mark it as meant to be open."})
	}
	for _, lk := range d.Doors.Locks() {
		if lk.Trial.IsZero() {
			continue
		}
		a := Attention{Level: "act", Title: "The lock on " + portLabel(lk.Port) + " is on trial", Do: "lock-confirm", Subject: strconv.Itoa(int(lk.Port))}
		if p, ok := d.lockProof[lk.Port]; ok {
			a.Ready = true
			a.Detail = fmt.Sprintf("%s got through at %s. If that was you, keep the lock.", p.Addr, p.Last.Local().Format("15:04"))
		} else {
			a.Detail = "Nobody has connected since it was locked. Open a new connection now to check you can still get in."
		}
		a.Detail += " The lock removes itself at " + lk.Trial.Local().Format("15:04") + " unless you keep it."
		out = append(out, a)
	}
	return out
}
