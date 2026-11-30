package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/canary"
	"github.com/Xipzer/agentic-firewall/internal/device"
	"github.com/Xipzer/agentic-firewall/internal/enforce"
	"github.com/Xipzer/agentic-firewall/internal/exposure"
	"github.com/Xipzer/agentic-firewall/internal/fast"
	"github.com/Xipzer/agentic-firewall/internal/netx"
)

const (
	camera, cameraMAC = "192.168.1.77", "02:00:00:00:00:77"
	router, routerMAC = "192.168.1.1", "02:00:00:00:00:01"
	plc, plcMAC       = "192.168.1.50", "02:00:00:00:00:50"
)

var bg = context.Background()

func (r *rig) lan() {
	r.d.neighbours(bg, []device.Neighbour{{Addr: netip.MustParseAddr(camera), MAC: cameraMAC},
		{Addr: netip.MustParseAddr(router), MAC: routerMAC}, {Addr: netip.MustParseAddr(plc), MAC: plcMAC}}, r.clock)
}

func (r *rig) decoy(src string) {
	r.d.onCanary(canary.Hit{Time: r.clock, Src: netip.MustParseAddrPort(src + ":41000"), Dst: netip.MustParseAddrPort("192.168.1.2:2323")})
	r.step(r.clock.Add(time.Second))
}

func (r *rig) session(src, dst string) {
	r.ev(r.clock, fast.KindNew, src, dst)
	r.ev(r.clock.Add(40*time.Millisecond), fast.KindEstablished, src, dst)
	r.step(r.clock.Add(time.Second))
}

func (r *rig) attention(do string) *Attention {
	for _, a := range r.d.uiState(bg, false).Attention {
		if a.Do == do {
			return &a
		}
	}
	return nil
}

// A device that proves itself hostile stays "not trusted" until a person
// clears it: going quiet does not make it clean. And afw, on its own, only
// ever says so. It never cuts an inside device off by itself.
func TestDeviceDistrustIsStickyAndAfwNeverHoldsByItself(t *testing.T) {
	r, _ := newRig(t)
	r.session(camera+":40000", plc+":502") // seen before it went wrong
	r.lan()
	r.decoy(camera)
	dev := r.d.Devices.Get(camera)
	if dev == nil || dev.State != device.Untrusted || dev.MAC != cameraMAC {
		t.Fatalf("a decoy touch from inside should end trust in the device: %+v", dev)
	}
	if r.action(camera) != "" || len(r.mem.Holds.Quarantine)+len(r.mem.Holds.Contain) != 0 {
		t.Fatalf("afw restricted an inside device by itself: action=%q holds=%+v", r.action(camera), r.mem.Holds)
	}
	a := r.attention("device")
	if a == nil || a.Level != "act" || a.Subject != camera {
		t.Fatalf("the owner was not told: %+v", a)
	}
	// A week of silence and a new address later, it is still the same untrusted machine.
	r.step(r.clock.Add(2 * time.Hour))
	r.clock = r.clock.Add(7 * 24 * time.Hour)
	r.d.Devices.Expire(r.clock)
	r.d.neighbours(bg, []device.Neighbour{{Addr: netip.MustParseAddr("192.168.1.90"), MAC: cameraMAC}}, r.clock)
	if d := r.d.Devices.Get("192.168.1.90"); d == nil || d.State != device.Untrusted {
		t.Fatalf("distrust did not survive silence and a new address: %+v", d)
	}
	if r.attention("device") == nil {
		t.Fatal("the owner stopped being told")
	}
	if _, err := r.d.DeviceAction(bg, cameraMAC, "trust", false); err != nil {
		t.Fatal(err)
	}
	if r.attention("device") != nil || r.d.Devices.Get(cameraMAC).State != device.Trusted {
		t.Fatal("a person's all-clear did not clear it")
	}
}

// Anyone on the local network can send packets carrying another device's
// address. Evidence that can be forged that way may put a device on watch
// for a day. It must never mark it as proven hostile.
func TestForgeableEvidenceOnlyPutsADeviceOnWatch(t *testing.T) {
	r, _ := newRig(t)
	t0 := r.clock
	for i := 0; i < 80; i++ { // unanswered connection attempts across many ports
		r.ev(t0.Add(time.Duration(i)*50*time.Millisecond), fast.KindNew, plc+":40000", fmt.Sprintf("192.168.1.2:%d", 1000+i))
	}
	r.step(t0.Add(10 * time.Second))
	dev := r.d.Devices.Get(plc)
	if dev == nil || dev.State != device.Watch {
		t.Fatalf("want watch, got %+v", dev)
	}
	if a := r.attention("device"); a == nil || a.Level != "check" {
		t.Fatalf("attention: %+v", a)
	}
	r.d.Devices.Expire(r.clock.Add(device.WatchFor + time.Hour))
	if dev.State != device.Trusted {
		t.Fatal("forgeable suspicion must lapse by itself")
	}
	// Sweeping hundreds of addresses needs no answers, so it can be forged too.
	t1 := r.clock
	for i := 0; i < 700; i++ {
		r.ev(t1.Add(time.Duration(i)*10*time.Millisecond), fast.KindNew, camera+":40000", fmt.Sprintf("192.168.%d.%d:445", 2+i/250, 1+i%250))
	}
	r.step(t1.Add(12 * time.Second))
	if d := r.d.Devices.Get(camera); d == nil || d.State != device.Watch {
		t.Fatalf("a sweep that could be forged gave lasting distrust: %+v", d)
	}
	_, _ = r.d.DeviceAction(bg, camera, "trust", false)
	// Another node's word about one of our devices is not proof either.
	r.d.Engine.AddPeer(netip.MustParsePrefix(camera+"/32"), "peer-b", 0.99, false, time.Hour, "peer says so", r.clock)
	r.step(r.clock.Add(2 * time.Second))
	if d := r.d.Devices.Get(camera); d != nil && d.State != device.Trusted {
		t.Fatalf("a peer lowered trust in our device: %+v", d)
	}
}

// Holding a device is a person's decision, and every way it could cut off
// something essential is refused: the router, a hardware address shared by
// several machines, a critical device without a second confirmation.
func TestHoldsAreAPersonsAndNeverLandOnWhatMustStayUp(t *testing.T) {
	r, _ := newRig(t)
	r.d.Devices.SetLabel(plcMAC, device.Label{Name: "Heating controller", Critical: true})
	r.d.Guard.SetProtected(append(r.d.Guard.Protected(), netip.MustParsePrefix(router+"/32")))
	r.session(camera+":40000", router+":53")
	r.session(router+":40000", "192.168.1.2:22")
	r.session(plc+":40000", "192.168.1.10:502")
	r.lan()
	r.decoy(camera)
	r.decoy(plc)

	// The adviser can say what it likes about a flagged device: nothing is held.
	for _, act := range []string{"drop", "throttle", "quarantine"} {
		r.propose(camera, act, 0.99, "hold it")
	}
	if len(r.mem.Holds.Quarantine)+len(r.mem.Holds.Contain) != 0 || r.action(camera) != "" {
		t.Fatalf("an adviser got an inside device restricted: %+v", r.mem.Holds)
	}
	if _, err := r.d.DeviceAction(bg, router, "quarantine", true); err == nil || !strings.Contains(err.Error(), "never-blocked") {
		t.Fatalf("quarantined the router: %v", err)
	}
	if _, err := r.d.DeviceAction(bg, plc, "quarantine", false); err == nil || !strings.Contains(err.Error(), "critical") {
		t.Fatalf("cut off a critical device without confirmation: %v", err)
	}
	if _, err := r.d.DeviceAction(bg, "192.168.1.200", "quarantine", false); err == nil {
		t.Fatal("held a device afw has never seen")
	}

	// A critical device is contained instead: it keeps the one place it used before.
	v, err := r.d.DeviceAction(bg, plc, "contain", false)
	if err != nil || len(v.Allowed) != 1 || v.Allowed[0] != "192.168.1.10" {
		t.Fatalf("contain: %v %+v", err, v)
	}
	if kind, allow := r.mem.HoldOf(plcMAC); kind != "contain" || len(allow) != 1 {
		t.Fatalf("enforcer: %s %v", kind, allow)
	}
	if _, err := r.d.DeviceAction(bg, camera, "quarantine", false); err != nil {
		t.Fatal(err)
	}
	if kind, _ := r.mem.HoldOf(cameraMAC); kind != "quarantine" {
		t.Fatal("quarantine did not reach the enforcer")
	}
	if r.attention("device") != nil {
		t.Fatal("held devices should stop asking for a decision")
	}

	// Holds expire in the kernel, so afw has to keep renewing them while it runs.
	_ = r.mem.SetDeviceHolds(bg, enforce.DeviceHolds{})
	r.d.ticks = holdRenew
	r.d.networkTick(bg, r.clock)
	if kind, _ := r.mem.HoldOf(cameraMAC); kind != "quarantine" {
		t.Fatal("afw stopped renewing a hold, so the device would come back by itself")
	}

	// Watch-only mode holds nothing, and the holds come back with blocking.
	if err := r.d.SetMode(bg, "shadow"); err != nil {
		t.Fatal(err)
	}
	r.lan() // the periodic renewal must not smuggle holds in either
	if kind, _ := r.mem.HoldOf(cameraMAC); kind != "" {
		t.Fatal("a hold was enforced in watch-only mode")
	}
	_ = r.d.SetMode(bg, "enforce")
	if kind, _ := r.mem.HoldOf(cameraMAC); kind != "quarantine" {
		t.Fatal("holds were lost across a mode change")
	}

	// The camera's hardware address starts answering for the router's address
	// (an extender, or an attacker trying to get the router cut off).
	r.d.never = nil
	r.d.neighbours(bg, []device.Neighbour{{Addr: netip.MustParseAddr(camera), MAC: cameraMAC}, {Addr: netip.MustParseAddr(router), MAC: cameraMAC},
		{Addr: netip.MustParseAddr(plc), MAC: plcMAC}}, r.clock)
	if kind, _ := r.mem.HoldOf(cameraMAC); kind != "" {
		t.Fatal("a hold stayed on a hardware address that now answers for the router")
	}
	if a := r.attention("device"); a == nil || !strings.Contains(a.Detail, "released") {
		t.Fatalf("the owner was not told the hold was released: %+v", a)
	}
	if kind, _ := r.mem.HoldOf(plcMAC); kind != "contain" {
		t.Fatal("an unrelated hold was dropped")
	}
	if _, err := r.d.DeviceAction(bg, plc, "release", false); err != nil {
		t.Fatal(err)
	}
	if kind, _ := r.mem.HoldOf(plcMAC); kind != "" || r.d.Devices.Get(plc).State != device.Untrusted {
		t.Fatal("release should lift the hold and leave the distrust")
	}
}

// A machine with many addresses can push an old one out of its record. The
// hardware address still answers for it, so the hold must still be refused.
func TestHoldRefusedWhenHardwareAnswersForAProtectedAddress(t *testing.T) {
	r, _ := newRig(t)
	gw := netip.MustParseAddr("2001:db8::1")
	r.d.Guard.SetProtected(append(r.d.Guard.Protected(), netip.PrefixFrom(gw, 128)))
	r.session(camera+":40000", plc+":502")
	ns := []device.Neighbour{{Addr: netip.MustParseAddr(camera), MAC: cameraMAC}, {Addr: gw, MAC: cameraMAC}}
	for i := 0; i < 20; i++ {
		ns = append(ns, device.Neighbour{Addr: netip.MustParseAddr(fmt.Sprintf("2001:db8::a:%x", i+1)), MAC: cameraMAC})
	}
	r.d.neighbours(bg, ns, r.clock)
	for _, a := range r.d.Devices.Get(cameraMAC).Addrs {
		if a == gw {
			t.Fatal("test setup: the protected address should have been pushed out of the record")
		}
	}
	if _, err := r.d.DeviceAction(bg, cameraMAC, "quarantine", false); err == nil || !strings.Contains(err.Error(), "also answers for") {
		t.Fatalf("held hardware that answers for a protected address: %v", err)
	}
}

// Holds and trust survive a restart; a tampered state file holds nothing.
func TestDeviceStateSurvivesRestart(t *testing.T) {
	r, _ := newRig(t)
	r.session(camera+":40000", plc+":502")
	r.lan()
	r.decoy(camera)
	if _, err := r.d.DeviceAction(bg, camera, "quarantine", false); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(r.d.Cfg.StateDir, "devices.json"))
	if err != nil {
		t.Fatal(err)
	}
	r2 := device.New()
	r2.Load(b)
	if d := r2.Get(cameraMAC); d == nil || d.Hold != device.Quarantine || d.State != device.Untrusted {
		t.Fatalf("after restart: %+v", d)
	}
}

// The door list is built from proof only: an outside address completed a
// connection. Inside traffic, protected addresses and afw's own decoys are
// not doors, and the owner is asked about an admin port once, not forever.
func TestDoorsListOnlyWhatTheOutsideReached(t *testing.T) {
	r, _ := newRig(t)
	r.d.Cfg.Canary.Ports = []uint16{2323}
	r.session("81.2.69.160:40000", "192.168.1.2:443")
	r.session("45.9.20.7:40000", "192.168.1.2:22")
	r.session("1.1.1.1:40000", "192.168.1.2:3389")                     // protected
	r.session(camera+":40000", "192.168.1.2:5432")                     // inside
	r.session("45.9.20.7:40001", "192.168.1.2:2323")                   // decoy
	r.ev(r.clock, fast.KindNew, "45.9.20.7:40002", "192.168.1.2:5900") // never completed
	r.step(r.clock.Add(time.Second))
	got := map[uint16]DoorView{}
	for _, d := range r.d.NetworkView().Doors {
		got[d.Port] = d
	}
	if len(got) != 2 || !got[22].Admin || got[443].Admin || got[22].Sources != 1 {
		t.Fatalf("doors: %+v", got)
	}
	a := r.attention("open-network")
	if a == nil || !strings.Contains(a.Detail, "SSH (port 22)") || strings.Contains(a.Detail, "443") {
		t.Fatalf("attention: %+v", a)
	}
	if err := r.d.DoorIntended(22, true); err != nil {
		t.Fatal(err)
	}
	if r.attention("open-network") != nil {
		t.Fatal("afw kept asking about a port the owner said is meant to be open")
	}
}

// A lock that shuts out its owner is the defence turned on the defender.
// So: it refuses to start if the person asking would be refused, it runs on
// trial and removes itself, and it only becomes permanent once someone the
// lock allows has actually got through.
func TestLockIsOnTrialAndCannotShutOutItsOwner(t *testing.T) {
	r, _ := newRig(t)
	const me = "198.51.100.4"
	trial := r.d.Cfg.Lock.Trial.D()
	_ = r.d.SetMode(bg, "shadow")
	if err := r.d.LockPort(bg, 22, nil, ""); err == nil {
		t.Fatal("locked a port while nothing is enforced")
	}
	_ = r.d.SetMode(bg, "enforce")
	if err := r.d.LockPort(bg, 22, nil, me); err == nil || !strings.Contains(err.Error(), me) {
		t.Fatalf("the lock would have shut out the person asking: %v", err)
	}
	if err := r.d.LockPort(bg, 22, []string{"0.0.0.0/0"}, me); err == nil {
		t.Fatal("accepted the whole internet as a list of own addresses")
	}
	if err := r.d.LockPort(bg, 22, []string{me}, me); err != nil {
		t.Fatal(err)
	}
	if ttl, ok := r.mem.Locks.Ports[22]; !ok || ttl <= 0 || ttl > trial+time.Minute {
		t.Fatalf("a new lock must expire by itself in the kernel: %v %v", ttl, ok)
	}
	for _, a := range []string{me, "192.168.1.9", "10.1.2.3"} { // the listed address and the owner's own network
		if !netx.Contains(r.mem.Locks.Allow, netip.MustParseAddr(a)) {
			t.Errorf("%s would be refused by the lock", a)
		}
	}
	if !netx.Contains(r.mem.Locks.Allow, netip.MustParseAddr("127.0.0.1")) {
		t.Error("the lock would refuse this machine talking to itself")
	}
	if err := r.d.LockPort(bg, 22, nil, ""); err == nil {
		t.Fatal("a second lock request replaced the first, dropping the owner's address")
	}
	if netx.Contains(r.mem.Locks.Allow, netip.MustParseAddr("45.9.20.7")) {
		t.Fatal("the lock allows a stranger")
	}
	if a := r.attention("lock-confirm"); a == nil || a.Ready {
		t.Fatalf("attention: %+v", a)
	}
	if err := r.d.ConfirmLock(bg, 22, false); err == nil {
		t.Fatal("kept a lock nobody has proved they can get through")
	}

	// Nobody confirms: it removes itself.
	r.clock = r.clock.Add(trial + time.Second)
	r.d.ticks = 4
	r.d.networkTick(bg, r.clock)
	if _, ok := r.mem.Locks.Ports[22]; ok || r.d.Doors.Locked(22) != nil {
		t.Fatal("an unconfirmed lock outlived its trial")
	}

	// Second try: a new connection gets through, so it can be kept.
	if err := r.d.LockPort(bg, 22, []string{me}, me); err != nil {
		t.Fatal(err)
	}
	r.step(r.clock.Add(5 * time.Second))
	r.session(me+":40000", "192.168.1.2:22")
	if a := r.attention("lock-confirm"); a == nil || !a.Ready || !strings.Contains(a.Detail, me) {
		t.Fatalf("attention after proof: %+v", a)
	}
	if err := r.d.ConfirmLock(bg, 22, false); err != nil {
		t.Fatal(err)
	}
	if ttl, ok := r.mem.Locks.Ports[22]; !ok || ttl != 0 {
		t.Fatalf("a kept lock should not expire: %v %v", ttl, ok)
	}
	r.clock = r.clock.Add(trial * 3)
	r.d.networkTick(bg, r.clock)
	if r.d.Doors.Locked(22) == nil {
		t.Fatal("a kept lock was removed")
	}
	// Kept locks survive a restart; they also come back after watch-only mode.
	b, _ := os.ReadFile(filepath.Join(r.d.Cfg.StateDir, "doors.json"))
	l2 := exposure.New()
	l2.Load(b)
	if l2.Locked(22) == nil {
		t.Fatalf("lock not saved: %s", b)
	}
	_ = r.d.SetMode(bg, "shadow")
	if len(r.mem.Locks.Ports) != 0 {
		t.Fatal("a lock was enforced in watch-only mode")
	}
	_ = r.d.SetMode(bg, "enforce")
	if _, ok := r.mem.Locks.Ports[22]; !ok {
		t.Fatal("lock lost across a mode change")
	}
	if err := r.d.UnlockPort(bg, 22); err != nil || len(r.mem.Locks.Ports) != 0 {
		t.Fatalf("unlock: %v", err)
	}
}

// The read-only interface can look at the network but change nothing in it,
// and the adviser's door has none of these powers at all.
func TestNetworkActionsNeedTheOwnersInterface(t *testing.T) {
	r, _ := newRig(t)
	r.session(camera+":40000", plc+":502")
	r.lan()
	r.decoy(camera)
	const host = "127.0.0.1:7844"
	ro := r.d.UIHandler(host, uiTok, true)
	for _, body := range []string{`{"action":"device","subject":"` + camera + `","value":"quarantine"}`, `{"action":"lock","subject":"22"}`} {
		if w := uiReq(ro, "POST", "/api/do", host, uiTok, body); w.Code != 403 {
			t.Errorf("read-only interface accepted %s: %d", body, w.Code)
		}
	}
	if w := uiReq(ro, "GET", "/api/network", host, "", ""); w.Code != 401 {
		t.Errorf("network view without a token: %d", w.Code)
	}
	w := uiReq(ro, "GET", "/api/network", host, uiTok, "")
	var v NetworkView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || len(v.Devices) == 0 || v.Devices[0].State != device.Untrusted {
		t.Fatalf("network view: %v %s", err, w.Body.String())
	}
	rw := r.d.UIHandler(host, uiTok, false)
	if w := uiReq(rw, "POST", "/api/do", host, uiTok, `{"action":"device","subject":"`+camera+`","value":"quarantine"}`); w.Code != 200 {
		t.Fatalf("owner's interface: %d %s", w.Code, w.Body.String())
	}
	if kind, _ := r.mem.HoldOf(cameraMAC); kind != "quarantine" {
		t.Fatal("the owner's decision did not reach the enforcer")
	}
}

// A busy inside device (a game update, a torrent client, a browser tab)
// completes many outbound connections. That is not proof it is hostile: at
// most it is watched. A decoy touch still is proof.
func TestBusyInsideDeviceIsOnlyWatched(t *testing.T) {
	r, _ := newRig(t)
	busy := "192.168.1.60"
	start := r.clock
	for i := 0; i < 300; i++ {
		at := start.Add(time.Duration(i) * 33 * time.Millisecond)
		sp := fmt.Sprintf("%s:%d", busy, 30000+i)
		dst := fmt.Sprintf("93.184.215.%d:443", 1+i%40)
		r.ev(at, fast.KindNew, sp, dst)
		r.ev(at.Add(20*time.Millisecond), fast.KindEstablished, sp, dst)
	}
	r.step(start.Add(11 * time.Second))
	dev := r.d.Devices.Get(busy)
	if dev == nil {
		t.Fatal("the busy device was not seen")
	}
	if dev.State == device.Untrusted {
		t.Fatalf("a busy device was marked proven hostile: %+v", dev)
	}
	r.decoy(busy)
	if dev := r.d.Devices.Get(busy); dev == nil || dev.State != device.Untrusted {
		t.Fatalf("a decoy touch is still proof: %+v", dev)
	}
}
