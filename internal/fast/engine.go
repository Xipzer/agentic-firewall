// Package fast is the fast tier: per-flow heuristics that score sources in
// milliseconds and propose verdicts. It never blocks the data path; the
// kernel enforces, this package only decides.
package fast

import (
	"container/list"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/afp"
	"github.com/Xipzer/agentic-firewall/internal/config"
	"github.com/Xipzer/agentic-firewall/internal/netx"
)

// Reputation looks up an address in observe-class feeds.
type Reputation interface {
	Lookup(a netip.Addr) (feed string, weight float64, ok bool)
	// Benign reports known research scanners (Shodan, Censys and similar).
	// They are still scored and acted on, but never escalated.
	Benign(a netip.Addr) bool
}

type Params struct {
	H              config.Heuristics
	P              config.Policy
	Local          []netip.Prefix // this machine's addresses
	Internal       []netip.Prefix // LAN ranges
	SensitivePorts []uint16
	ServicePorts   []uint16
	MaxSubjects    int
	MaxFlows       int
	Rep            Reputation
}

// Decision is the fast tier's proposal for one subject. The guard turns it
// into an AFP verdict after applying the safety rails.
type Decision struct {
	Subject       netip.Prefix
	Action        afp.Action
	Score         float64
	NonSpoofScore float64
	TTL           time.Duration
	Signals       []afp.Signal
	Internal      bool
	Aggregate     bool
	Escalate      bool
	SpoofLimited  bool
	PeerDerived   bool
	Offences      int
	// Incumbent subjects have a proven history of legitimate sessions with us.
	Incumbent bool
	// Class names the attack in the taxonomy of docs/attack-universe.md.
	Class string
	// Stages lists the attack stages this subject went through, oldest first,
	// when there are at least two (an intrusion chain).
	Stages       []string
	ProvenStages int
	// MachineSpeed marks a chain whose every stage began within MachineGap
	// of the one before: an agent or a script, not a person at a keyboard.
	MachineSpeed bool
	Reason       string
	Evidence     []Event
	Direction    Direction
}

type flowRec struct {
	subj, agg   netip.Prefix
	start       time.Time
	established bool
	failed      bool
	sensitive   bool
	// familiar: an inside device calling a service it uses every day, so a
	// refusal or a short session there is not evidence (see FamiliarRecord).
	familiar bool
	internal bool
}

type pendingItem struct {
	key   flowKey
	start time.Time
}

type peerEvidence struct {
	weight    float64
	spoofable bool
	until     time.Time
	reason    string
}

type subject struct {
	key       netip.Prefix
	agg       bool
	internal  bool
	dir       Direction
	elem      *list.Element
	proven    bool // in the proven pool: see prove
	lastSeen  time.Time
	newConns  counter // all new flows, short window
	estConns  counter // completed handshakes, short window
	attempts  counter // tcp attempts, long-ish window
	fails     counter
	short     counter // short established sessions, weighted
	repHits   counter
	ports     distinct[uint16]
	hosts     distinct[netip.Addr]
	sources   distinct[netip.Addr] // aggregates only: distinct members
	repFeed   string
	repWeight float64
	benign    bool
	peers     map[string]peerEvidence
	evidence  []Event
	// decoy touches (completed handshakes to a port nothing legitimate uses)
	canary     counter
	canaryPort uint16
	// attack stages seen from this subject within ChainWindow
	stages map[string]*stageRec
}

type stageRec struct {
	first, last time.Time
	proven      bool
}

// ChainWindow is how long attack stages are remembered when linking them
// into a chain. Automated intrusion tools go from first probe to privileged
// access in under three hours; a chain that takes longer is still caught by
// the per-stage signals.
const ChainWindow = 3 * time.Hour

// MachineGap is the longest pause between the start of one stage and the
// start of the next that still counts as machine speed. Agent-run intrusions
// follow a sweep with a tailored probe in about 21 s (Unit 42, Nov 2026); a
// person reading scan output takes minutes.
const MachineGap = time.Minute

type activeAction struct {
	// action is what the guard admitted (see Settle); proposed is what the
	// fast tier asked for, which decides whether to propose again.
	action, proposed afp.Action
	until            time.Time
	// retry is when a proposal the guard refused for lack of budget is made again
	retry   time.Time
	counted bool // this proposal added an offence
	peer    bool
	spoof   bool
	stages  int
}

// RetryRefused is how soon a proposal the action budget refused is made
// again while the evidence keeps coming.
const RetryRefused = 10 * time.Second

type Engine struct {
	p        Params
	subjects map[netip.Prefix]*subject
	// Subjects are kept in two least-recently-used pools. lru holds those
	// with only forgeable evidence and is evicted first; proven holds those
	// with evidence that cannot be forged (see prove).
	lru, proven *list.List
	flows       map[flowKey]*flowRec
	pending     []pendingItem
	dirty       map[netip.Prefix]struct{}
	active      map[netip.Prefix]activeAction
	offences    map[netip.Prefix]int
	grace       map[netip.Prefix]time.Time
	ended       map[flowKey]time.Time
	trust       map[netip.Prefix]*TrustRecord
	// trustRange indexes trust records by /24 (IPv4) or /48 (IPv6)
	trustRange map[netip.Prefix]map[netip.Prefix]struct{}
	// localFlag records until when the fast tier's own evidence flagged a subject
	localFlag map[netip.Prefix]time.Time
	// network-wide inbound pressure, read by the posture controller
	gNew, gAttempts, gFails counter
	sensitivity             float64
	sens                    map[uint16]bool
	svc                     map[uint16]bool
	Stats                   Stats
	// clock is the latest time seen and off is added to every time given to
	// the engine, so its own time never runs backwards (see at).
	clock time.Time
	off   time.Duration
	// nextExpire is when idle subjects are next forgotten (see expire).
	nextExpire time.Time
	// familiar holds the services each inside device uses every day (see FamiliarRecord).
	familiar map[netip.Prefix]map[netip.AddrPort]*FamiliarRecord
}

type Stats struct {
	Events, Evicted, Expired, FlowsDropped, Decisions, ClockSteps uint64
}

// Sizes reports how much state the engine holds, for the status page.
func (e *Engine) Sizes() map[string]uint64 {
	n := 0
	for _, m := range e.familiar {
		n += len(m)
	}
	return map[string]uint64{"subjects": uint64(len(e.subjects)), "proven": uint64(e.proven.Len()), "flows": uint64(len(e.flows)),
		"pending": uint64(len(e.pending)), "ended": uint64(len(e.ended)), "active": uint64(len(e.active)), "trust": uint64(len(e.trust)),
		"offences": uint64(len(e.offences)), "flagged": uint64(len(e.localFlag)), "familiar": uint64(n)}
}

// expireEvery is how often idle subjects are swept out of memory.
const expireEvery = time.Minute

// idleFor is how long a subject must have been silent before it is
// forgotten. Every window it is judged on has emptied by then; one with
// attack stages on record is kept for ChainWindow so a returning source is
// still linked into a chain.
func (e *Engine) idleFor(s *subject) time.Duration {
	d := max(e.p.H.LongWindow.D(), e.p.H.Window.D(), failWindow)
	if len(s.stages) > 0 {
		d = max(d, ChainWindow)
	}
	return d
}

// expire forgets subjects that have gone quiet. The LRU cap alone bounds
// memory only once the table is full, and a public server meets tens of
// thousands of one-off scanners a day, so without this the table always
// grows to the cap and sits there. Subjects with a live action or a peer's
// report are kept until those lapse.
func (e *Engine) expire(now time.Time) {
	if now.Before(e.nextExpire) {
		return
	}
	e.nextExpire = now.Add(expireEvery)
	for _, l := range []*list.List{e.lru, e.proven} {
		for el := l.Back(); el != nil; {
			prev := el.Prev()
			k := el.Value.(netip.Prefix)
			s := e.subjects[k]
			idle := now.Sub(s.lastSeen)
			if idle < max(e.p.H.LongWindow.D(), e.p.H.Window.D(), failWindow) {
				break // the lists are ordered by last activity
			}
			_, active := e.active[k]
			if idle >= e.idleFor(s) && !active && !e.peerLive(s, now) {
				l.Remove(el)
				delete(e.subjects, k)
				delete(e.dirty, k)
				e.Stats.Expired++
			} else if len(s.ports.m)+len(s.hosts.m)+len(s.sources.m) > 0 {
				// Kept for its stage history only: every window has emptied,
				// so the per-port and per-host sets are dead weight. A
				// scanner's can hold a thousand entries.
				s.ports, s.hosts, s.sources = newDistinct[uint16](s.ports.cap), newDistinct[netip.Addr](s.hosts.cap), newDistinct[netip.Addr](s.sources.cap)
			}
			el = prev
		}
	}
	for k, t := range e.localFlag {
		if !now.Before(t) {
			delete(e.localFlag, k)
		}
	}
	for k, t := range e.grace {
		if !now.Before(t) {
			delete(e.grace, k)
		}
	}
	e.forgetFamiliar(now)
}

func (e *Engine) peerLive(s *subject, now time.Time) bool {
	for _, pe := range s.peers {
		if now.Before(pe.until) {
			return true
		}
	}
	return false
}

// clockStep is how far time may go backwards before it counts as the wall
// clock being stepped (NTP on a Pi without a battery clock, a VM restored)
// rather than events arriving a little late.
const clockStep = time.Minute

// at maps a wall-clock time onto the engine's own time. Windows, deadlines
// and remembered actions are all wall-clock times, so a clock stepped back
// would freeze them: counters would ignore new events, the handshake sweep
// would stall, and a source blocked an hour ago would look blocked for the
// whole step while the kernel has long released it. Instead the engine
// carries on from where it was and keeps measuring durations correctly.
func (e *Engine) at(t time.Time) time.Time {
	if t.IsZero() {
		return e.clock
	}
	t = t.Add(e.off)
	if !e.clock.IsZero() && t.Before(e.clock.Add(-clockStep)) {
		e.off += e.clock.Sub(t)
		t = e.clock
		e.Stats.ClockSteps++
	}
	if t.After(e.clock) {
		e.clock = t
	}
	return t
}

const failWindow = 60 * time.Second

func New(p Params) *Engine {
	if p.MaxFlows == 0 {
		p.MaxFlows = p.MaxSubjects * 8
	}
	e := &Engine{p: p, subjects: map[netip.Prefix]*subject{}, lru: list.New(), proven: list.New(), flows: map[flowKey]*flowRec{},
		dirty: map[netip.Prefix]struct{}{}, active: map[netip.Prefix]activeAction{}, offences: map[netip.Prefix]int{},
		grace: map[netip.Prefix]time.Time{}, ended: map[flowKey]time.Time{}, trust: map[netip.Prefix]*TrustRecord{}, trustRange: map[netip.Prefix]map[netip.Prefix]struct{}{}, localFlag: map[netip.Prefix]time.Time{}, sens: map[uint16]bool{}, svc: map[uint16]bool{}}
	for _, port := range p.SensitivePorts {
		e.sens[port] = true
	}
	e.gNew, e.gAttempts, e.gFails = newCounter(p.H.Window.D()), newCounter(failWindow), newCounter(failWindow)
	e.sensitivity = 1
	for _, port := range p.ServicePorts {
		e.svc[port] = true
	}
	return e
}

func (e *Engine) classify(a netip.Addr) (local, internal bool) {
	return netx.Contains(e.p.Local, a), netx.Contains(e.p.Internal, a)
}

// Direction classifies a flow by its initiator and responder.
func (e *Engine) Direction(src, dst netip.Addr) Direction {
	sl, si := e.classify(src)
	dl, di := e.classify(dst)
	switch {
	case sl && dl:
		return DirLocal
	case !sl && !si && (dl || di):
		return DirInbound
	case (sl || si) && !dl && !di:
		return DirOutbound
	case (sl || si) && (dl || di):
		return DirInternal
	}
	return DirTransit
}

func (e *Engine) get(key netip.Prefix, agg, internal bool, now time.Time) *subject {
	if s, ok := e.subjects[key]; ok {
		e.pool(s).MoveToFront(s.elem)
		s.lastSeen = now
		return s
	}
	h := e.p.H
	s := &subject{key: key, agg: agg, internal: internal, lastSeen: now,
		newConns: newCounter(h.Window.D()), estConns: newCounter(h.Window.D()),
		attempts: newCounter(failWindow), fails: newCounter(failWindow), short: newCounter(failWindow),
		repHits: newCounter(h.Window.D()), canary: newCounter(h.LongWindow.D()),
		ports: newDistinct[uint16](1024), hosts: newDistinct[netip.Addr](1024), sources: newDistinct[netip.Addr](256)}
	s.elem = e.lru.PushFront(key)
	e.subjects[key] = s
	for len(e.subjects) > e.p.MaxSubjects {
		// Forgeable-only subjects go first, so a flood of forged addresses
		// cannot push proven evidence about a real attacker out of memory.
		l := e.lru
		if l.Len() <= 1 && e.proven.Len() > 0 {
			l = e.proven
		}
		old := l.Back()
		k := old.Value.(netip.Prefix)
		l.Remove(old)
		delete(e.subjects, k)
		delete(e.dirty, k)
		e.Stats.Evicted++
	}
	return s
}

func (e *Engine) pool(s *subject) *list.List {
	if s.proven {
		return e.proven
	}
	return e.lru
}

// prove moves a subject into the proven pool once it has evidence that
// cannot be forged: a decoy touch, password-guessing sessions, or a peer's
// proven report. Only other proven subjects can push it out of memory.
func (e *Engine) prove(s *subject) {
	if s.proven || e.subjects[s.key] != s {
		return
	}
	e.lru.Remove(s.elem)
	s.elem, s.proven = e.proven.PushFront(s.key), true
}

// Ingest folds one sensor event into the per-subject state.
func (e *Engine) Ingest(ev Event) {
	e.Stats.Events++
	ev.Time = e.at(ev.Time)
	src, dst := ev.Src.Addr().Unmap(), ev.Dst.Addr().Unmap()
	if !src.IsValid() || !dst.IsValid() {
		return
	}
	dir := e.Direction(src, dst)
	if netx.Contains(e.p.Local, src) {
		return // this machine's own traffic is never a subject, whoever it calls
	}
	internal := dir == DirOutbound || dir == DirInternal
	key := ev.key()
	switch ev.Kind {
	case KindNew:
		e.onNew(ev, key, src, dst, dir, internal)
	case KindEstablished:
		e.onEstablished(ev, key, src, dir, internal)
	case KindEnd:
		e.onEnd(ev, key, src, dst, dir, internal)
	}
}

func (e *Engine) subjectsFor(src netip.Addr, dir Direction, internal bool, now time.Time) (*subject, *subject) {
	s := e.get(netx.HostKey(src), false, internal, now)
	s.dir = dir
	var a *subject
	if !internal {
		a = e.get(netx.AggKey(src), true, false, now)
		a.dir = dir
		a.sources.add(src, now, e.p.H.LongWindow.D())
	}
	return s, a
}

func (e *Engine) onNew(ev Event, key flowKey, src, dst netip.Addr, dir Direction, internal bool) {
	now := ev.Time
	s, a := e.subjectsFor(src, dir, internal, now)
	port := ev.Dst.Port()
	if dir == DirInbound {
		e.gNew.add(now, 1)
		if ev.Proto == ProtoTCP {
			e.gAttempts.add(now, 1)
		}
	}
	weight := uint32(10)
	familiar := internal && e.isFamiliar(s.key, unmapAP(ev.Dst), now)
	if e.svc[port] && dir == DirInbound || familiar {
		weight = 1 // published services and familiar ones see legitimate bursts; count them at a tenth
	}
	for _, x := range []*subject{s, a} {
		if x == nil {
			continue
		}
		x.newConns.add(now, weight)
		if port != 0 {
			x.ports.add(port, now, e.p.H.LongWindow.D())
		}
		x.hosts.add(dst, now, e.p.H.Window.D())
		if ev.Proto == ProtoTCP {
			x.attempts.add(now, 1)
		}
		e.dirty[x.key] = struct{}{}
	}
	if e.p.Rep != nil {
		peer := src
		if internal {
			peer = dst // an internal host talking to a listed address
		}
		if feed, w, ok := e.p.Rep.Lookup(peer); ok {
			s.repHits.add(now, 1)
			s.repFeed, s.repWeight = feed, w
		}
		if !internal && e.p.Rep.Benign(src) {
			s.benign = true
		}
	}
	s.remember(ev)
	if ev.Proto == ProtoTCP {
		if _, ok := e.flows[key]; !ok {
			if len(e.flows) >= e.p.MaxFlows {
				e.Stats.FlowsDropped++
				return
			}
			rec := &flowRec{subj: s.key, start: now, sensitive: e.sens[port], familiar: familiar, internal: internal}
			if a != nil {
				rec.agg = a.key
			}
			e.flows[key] = rec
			e.pending = append(e.pending, pendingItem{key, now})
		}
	}
}

func (e *Engine) onEstablished(ev Event, key flowKey, src netip.Addr, dir Direction, internal bool) {
	rec, ok := e.flows[key]
	if !ok {
		// The NEW packet was not sampled. Track it from here so session length still counts.
		if len(e.flows) >= e.p.MaxFlows {
			e.Stats.FlowsDropped++
			return
		}
		s, a := e.subjectsFor(src, dir, internal, ev.Time)
		rec = &flowRec{subj: s.key, start: ev.Time, sensitive: e.sens[ev.Dst.Port()], internal: internal,
			familiar: internal && e.isFamiliar(s.key, unmapAP(ev.Dst), ev.Time)}
		if a != nil {
			rec.agg = a.key
		}
		e.flows[key] = rec
	}
	if rec.established {
		return
	}
	rec.established = true
	for _, k := range []netip.Prefix{rec.subj, rec.agg} {
		if x, ok := e.subjects[k]; ok {
			x.estConns.add(ev.Time, 1)
			e.dirty[k] = struct{}{}
		}
	}
}

func (e *Engine) onEnd(ev Event, key flowKey, src, dst netip.Addr, dir Direction, internal bool) {
	rec, ok := e.flows[key]
	if !ok {
		if ev.Proto != ProtoTCP || ev.Assured || e.recentlyEnded(key, ev.Time) {
			return
		}
		if internal && e.isFamiliar(netx.HostKey(src), unmapAP(ev.Dst), ev.Time) {
			return
		}
		// A failed attempt the NFLOG sampler missed (rate limit or burst).
		// Conntrack still saw it, so count the attempt, the port and the failure.
		s, a := e.subjectsFor(src, dir, internal, ev.Time)
		if dir == DirInbound {
			e.gNew.add(ev.Time, 1)
			e.gAttempts.add(ev.Time, 1)
			e.gFails.add(ev.Time, 1)
		}
		for _, x := range []*subject{s, a} {
			if x == nil {
				continue
			}
			x.newConns.add(ev.Time, 10)
			x.attempts.add(ev.Time, 1)
			x.fails.add(ev.Time, 1)
			x.ports.add(ev.Dst.Port(), ev.Time, e.p.H.LongWindow.D())
			x.hosts.add(dst, ev.Time, e.p.H.Window.D())
			e.dirty[x.key] = struct{}{}
		}
		s.remember(ev)
		return
	}
	e.markEnded(key, ev.Time)
	delete(e.flows, key)
	length := ev.Time.Sub(rec.start)
	short := length < e.p.H.ShortSession.D()
	// Earned trust and familiarity do not depend on the subject still being
	// in memory: a long session outlives the subject's idle expiry.
	switch {
	case rec.established && !short && rec.internal:
		e.learnFamiliar(rec.subj, key.dst, ev.Time)
	case rec.established && !rec.internal && length >= TrustSession:
		e.recordTrust(rec.subj, ev.Time, ev.Bytes, length)
	}
	for _, k := range []netip.Prefix{rec.subj, rec.agg} {
		x, ok := e.subjects[k]
		if !ok {
			continue
		}
		switch {
		case rec.familiar:
		case !rec.established && !rec.failed:
			x.fails.add(ev.Time, 1)
			if k == rec.agg && k.IsValid() {
				e.gFails.add(ev.Time, 1)
			}
		case rec.established && short:
			n := uint32(1)
			if rec.sensitive {
				n = 2
			}
			x.short.add(ev.Time, n)
			e.prove(x)
		}
		x.remember(ev)
		e.dirty[k] = struct{}{}
	}
}

// The first FIN/RST update ends a flow; the destroy event for the same flow
// can follow minutes later and must not be counted again.
func (e *Engine) markEnded(k flowKey, t time.Time) {
	if len(e.ended) >= e.p.MaxFlows {
		clear(e.ended)
	}
	e.ended[k] = t
}

func (e *Engine) recentlyEnded(k flowKey, now time.Time) bool {
	t, ok := e.ended[k]
	return ok && now.Sub(t) < 5*time.Minute
}

// TrustSession is how long a completed session must last to count as
// legitimate use. Login guessing and scanning never last this long.
const TrustSession = 30 * time.Second

const maxTrust = 8192

// maxTrustPerRange caps the sources still earning trust in one /24 or
// /48. An IPv6 /48 alone holds 65 536 /64 subjects, enough to fill the
// table and push every real regular out of it.
const maxTrustPerRange = 64

const (
	// TrustSpread is how far apart the first and last qualifying sessions
	// must be. Counting calendar days instead let sessions a few minutes
	// either side of midnight count as two days.
	TrustSpread = 20 * time.Hour
	// Real use: this many bytes when the kernel counts them, or this long
	// connected in total when byte counting is off (the default).
	trustBytes     = 64 << 10
	trustConnected = 2 * time.Minute
)

// TrustRecord is a source's history of legitimate sessions. It needs real
// use spread over most of a day, so it cannot be built in one sitting just
// before an attack.
type TrustRecord struct {
	Sessions int       `json:"sessions"`
	Days     int       `json:"days"`
	LastDay  int64     `json:"last_day"`
	LastSeen time.Time `json:"last_seen"`
	First    time.Time `json:"first"`
	Bytes    uint64    `json:"bytes,omitempty"`
	// Connected is the total time in qualifying sessions, in seconds.
	Connected int64 `json:"connected_s,omitempty"`
}

func (r *TrustRecord) realUse() bool {
	if r.Bytes > 0 {
		return r.Bytes >= trustBytes
	}
	return time.Duration(r.Connected)*time.Second >= trustConnected
}

func (e *Engine) recordTrust(k netip.Prefix, t time.Time, bytes uint64, d time.Duration) {
	r, ok := e.trust[k]
	if !ok {
		r = e.addTrust(k, TrustRecord{First: t}, t)
	}
	r.Sessions++
	if day := t.Unix() / 86400; day != r.LastDay {
		r.Days++
		r.LastDay = day
	}
	r.Bytes += bytes
	r.Connected += int64(d / time.Second)
	r.LastSeen = t
}

// addTrust starts tracking a source. Sources still earning trust are evicted
// before those that have earned it, first within the source's range and then
// across the table.
func (e *Engine) addTrust(k netip.Prefix, rec TrustRecord, now time.Time) *TrustRecord {
	rk := netx.AggKey(k.Addr())
	cands := 0
	for m := range e.trustRange[rk] {
		if !e.incumbent(m, now) {
			cands++
		}
	}
	if cands >= maxTrustPerRange {
		e.dropTrust(weakestTrust(e, e.trustRange[rk], now))
	}
	if len(e.trust) >= maxTrust {
		e.dropTrust(weakestTrust(e, e.trust, now))
	}
	if e.trustRange[rk] == nil {
		e.trustRange[rk] = map[netip.Prefix]struct{}{}
	}
	e.trustRange[rk][k] = struct{}{}
	r := &rec
	e.trust[k] = r
	return r
}

// weakestTrust picks the record to evict from ks: the least recently seen
// source that has not earned trust, or the least recently seen of all when
// every one has.
func weakestTrust[V any](e *Engine, ks map[netip.Prefix]V, now time.Time) netip.Prefix {
	var pick netip.Prefix
	var pt time.Time
	pickInc := true
	for k := range ks {
		r := e.trust[k]
		inc := e.incumbent(k, now)
		if !pick.IsValid() || pickInc && !inc || pickInc == inc && r.LastSeen.Before(pt) {
			pick, pt, pickInc = k, r.LastSeen, inc
		}
	}
	return pick
}

func (e *Engine) dropTrust(k netip.Prefix) {
	delete(e.trust, k)
	rk := netx.AggKey(k.Addr())
	if m := e.trustRange[rk]; m != nil {
		delete(m, k)
		if len(m) == 0 {
			delete(e.trustRange, rk)
		}
	}
}

// FamiliarRecord is an inside device's history with one service it uses: a
// database, a peer's health port. Connection pools and health checks open
// many short sessions there and see refusals while the service restarts,
// which otherwise reads as password guessing or a flood.
type FamiliarRecord struct {
	Sessions int       `json:"sessions"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
}

const (
	// A service is familiar to an inside device after this many sessions
	// of normal length, the first and last FamiliarSpread apart.
	familiarSessions = 10
	FamiliarSpread   = 2 * time.Hour
	// FamiliarKeep is how long a familiar service is remembered unused.
	FamiliarKeep        = 7 * 24 * time.Hour
	maxFamiliarDevices  = 256
	maxFamiliarServices = 32
)

func (r *FamiliarRecord) earned() bool {
	return r.Sessions >= familiarSessions && r.Last.Sub(r.First) >= FamiliarSpread
}

// isFamiliar reports whether the inside device subj has earned familiarity
// with the service dst. Only completed sessions of normal length count, so a
// device cannot make a service familiar by failing at it.
func (e *Engine) isFamiliar(subj netip.Prefix, dst netip.AddrPort, now time.Time) bool {
	r, ok := e.familiar[subj][dst]
	return ok && r.earned() && now.Sub(r.Last) < FamiliarKeep
}

func (e *Engine) learnFamiliar(subj netip.Prefix, dst netip.AddrPort, now time.Time) {
	if e.familiar == nil {
		e.familiar = map[netip.Prefix]map[netip.AddrPort]*FamiliarRecord{}
	}
	m, ok := e.familiar[subj]
	if !ok {
		if len(e.familiar) >= maxFamiliarDevices {
			delete(e.familiar, oldestFamiliar(e.familiar))
		}
		m = map[netip.AddrPort]*FamiliarRecord{}
		e.familiar[subj] = m
	}
	r, ok := m[dst]
	if !ok {
		if len(m) >= maxFamiliarServices {
			var pick netip.AddrPort
			for k, x := range m {
				if !pick.IsValid() || x.Last.Before(m[pick].Last) {
					pick = k
				}
			}
			delete(m, pick)
		}
		r = &FamiliarRecord{First: now}
		m[dst] = r
	}
	r.Sessions++
	r.Last = now
}

func oldestFamiliar(f map[netip.Prefix]map[netip.AddrPort]*FamiliarRecord) netip.Prefix {
	var pick netip.Prefix
	var pt time.Time
	for k, m := range f {
		var last time.Time
		for _, r := range m {
			if r.Last.After(last) {
				last = r.Last
			}
		}
		if !pick.IsValid() || last.Before(pt) {
			pick, pt = k, last
		}
	}
	return pick
}

func (e *Engine) forgetFamiliar(now time.Time) {
	for k, m := range e.familiar {
		for p, r := range m {
			if now.Sub(r.Last) >= FamiliarKeep {
				delete(m, p)
			}
		}
		if len(m) == 0 {
			delete(e.familiar, k)
		}
	}
}

// FamiliarSnapshot and LoadFamiliar persist familiar services across restarts.
func (e *Engine) FamiliarSnapshot() map[string]map[string]FamiliarRecord {
	out := make(map[string]map[string]FamiliarRecord, len(e.familiar))
	for k, m := range e.familiar {
		o := make(map[string]FamiliarRecord, len(m))
		for p, r := range m {
			o[p.String()] = *r
		}
		out[k.String()] = o
	}
	return out
}

func (e *Engine) LoadFamiliar(in map[string]map[string]FamiliarRecord) {
	if e.familiar == nil {
		e.familiar = map[netip.Prefix]map[netip.AddrPort]*FamiliarRecord{}
	}
	for ks, m := range in {
		k, err := netip.ParsePrefix(ks)
		if err != nil || !netx.Contains(e.p.Internal, k.Addr()) || len(e.familiar) >= maxFamiliarDevices {
			continue
		}
		k = k.Masked()
		for ps, r := range m {
			p, err := netip.ParseAddrPort(ps)
			if err != nil || r.Sessions < 0 || r.Last.Before(r.First) || len(e.familiar[k]) >= maxFamiliarServices {
				continue
			}
			if e.familiar[k] == nil {
				e.familiar[k] = map[netip.AddrPort]*FamiliarRecord{}
			}
			rr := r
			e.familiar[k][p] = &rr
		}
	}
}

// Incumbent reports whether a subject has earned trust: 3+ long sessions
// with real use, the first and last at least TrustSpread apart, the last
// one within 30 days.
func (e *Engine) Incumbent(k netip.Prefix, now time.Time) bool { return e.incumbent(k, e.at(now)) }

func (e *Engine) incumbent(k netip.Prefix, now time.Time) bool {
	r, ok := e.trust[k]
	return ok && r.Sessions >= 3 && r.LastSeen.Sub(r.First) >= TrustSpread && r.realUse() && now.Sub(r.LastSeen) < 30*24*time.Hour
}

// TrustSnapshot and LoadTrust persist earned trust across restarts.
func (e *Engine) TrustSnapshot() map[string]TrustRecord {
	out := make(map[string]TrustRecord, len(e.trust))
	for k, r := range e.trust {
		out[k.String()] = *r
	}
	return out
}

func (e *Engine) LoadTrust(m map[string]TrustRecord) {
	for k, r := range m {
		p, err := netip.ParsePrefix(k)
		if err != nil || r.Sessions < 0 || r.Days < 0 || r.Connected < 0 || len(e.trust) >= maxTrust {
			continue
		}
		if r.First.IsZero() {
			// Saved before the spread rule. Three calendar days cannot be
			// crossed in under a day, so those records keep their trust; two
			// could be minutes either side of midnight, so they earn it again.
			r.First = r.LastSeen
			if r.Days >= 3 {
				r.First, r.Connected = r.LastSeen.Add(-24*time.Hour), int64(trustConnected/time.Second)
			}
		}
		p = p.Masked()
		if _, ok := e.trust[p]; ok {
			continue
		}
		e.addTrust(p, r, e.clock)
	}
}

// AddCanary records that src completed a TCP handshake with a decoy port.
// Nothing legitimate connects there, and a completed handshake cannot be
// forged by an off-path attacker, so one touch is strong, proven evidence.
func (e *Engine) AddCanary(src, dst netip.AddrPort, now time.Time) {
	now = e.at(now)
	a, d := src.Addr().Unmap(), dst.Addr().Unmap()
	if !a.IsValid() || netx.Contains(e.p.Local, a) {
		return
	}
	dir := e.Direction(a, d)
	internal := dir == DirOutbound || dir == DirInternal || netx.Contains(e.p.Internal, a)
	if internal {
		dir = DirInternal
	} else {
		dir = DirInbound
	}
	s := e.get(netx.HostKey(a), false, internal, now)
	s.dir = dir
	s.canary.add(now, 1)
	s.canaryPort = dst.Port()
	e.prove(s)
	s.remember(Event{Time: now, Kind: KindEstablished, Proto: ProtoTCP, Src: src, Dst: dst})
	e.dirty[s.key] = struct{}{}
}

// Words renders a duration the way a person would say it.
func Words(d time.Duration) string { return words(d) }

func words(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d seconds", int(d.Seconds()))
	case d < time.Hour && d%time.Minute == 0:
		if d == time.Minute {
			return "a minute"
		}
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	case d < time.Hour:
		return fmt.Sprintf("%d min %d s", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%d h %d min", int(d.Hours()), int(d.Minutes())%60)
}

var stageWord = map[string]string{"recon": "scanning", "access": "password guessing", "decoy": "touching a decoy", "c2": "contacting a known-bad address"}

// StageWords names attack stages in plain words, joined by sep.
func StageWords(stages []string, sep string) string {
	out := make([]string, len(stages))
	for i, s := range stages {
		if w, ok := stageWord[s]; ok {
			out[i] = w
		} else {
			out[i] = s
		}
	}
	return strings.Join(out, sep)
}

// stageOf maps a signal to the attack stage it is evidence of.
func stageOf(sig afp.Signal, internal bool) string {
	switch sig.Name {
	case "port_fanout", "slow_scan", "host_fanout":
		return "recon"
	case "short_sessions":
		return "access"
	case "canary":
		return "decoy"
	case "reputation":
		if internal {
			return "c2"
		}
	}
	return ""
}

// chain updates the subject's stage history from its current signals and
// returns the stages seen within ChainWindow, in the order they first
// appeared, with how many are backed by proven evidence.
func (s *subject) chain(sigs []afp.Signal, now time.Time) (stages []string, proven int, span time.Duration, machine bool) {
	for _, sig := range sigs {
		st := stageOf(sig, s.internal)
		if st == "" {
			continue
		}
		if s.stages == nil {
			s.stages = map[string]*stageRec{}
		}
		r, ok := s.stages[st]
		if !ok {
			r = &stageRec{first: now}
			s.stages[st] = r
		}
		r.last = now
		r.proven = r.proven || !sig.Spoofable
	}
	var first, last time.Time
	for st, r := range s.stages {
		if now.Sub(r.last) > ChainWindow {
			delete(s.stages, st)
			continue
		}
		stages = append(stages, st)
		if r.proven {
			proven++
		}
		if first.IsZero() || r.first.Before(first) {
			first = r.first
		}
		if r.first.After(last) {
			last = r.first
		}
	}
	sort.Slice(stages, func(i, j int) bool {
		a, b := s.stages[stages[i]], s.stages[stages[j]]
		if !a.first.Equal(b.first) {
			return a.first.Before(b.first)
		}
		return stages[i] < stages[j]
	})
	machine = len(stages) >= 2
	for i := 1; i < len(stages) && machine; i++ {
		machine = s.stages[stages[i]].first.Sub(s.stages[stages[i-1]].first) <= MachineGap
	}
	return stages, proven, last.Sub(first), machine
}

// LocalFlagTTL is how long a subject stays "flagged by our own evidence"
// after the fast tier last found it suspicious.
const LocalFlagTTL = time.Hour

// Flagged reports whether the fast tier's own evidence (not a peer's or an
// adviser's) has found this subject suspicious recently. Advisers may only
// speak about flagged subjects, so they cannot point afw at a victim.
func (e *Engine) Flagged(subj netip.Prefix, now time.Time) bool {
	return e.at(now).Before(e.localFlag[subj])
}

// DropPeer removes one peer's or adviser's evidence about a subject.
func (e *Engine) DropPeer(subj netip.Prefix, node string) {
	if s, ok := e.subjects[subj]; ok {
		delete(s.peers, node)
		e.dirty[subj] = struct{}{}
	}
}

// AddPeer records evidence about a subject reported by another node.
func (e *Engine) AddPeer(subj netip.Prefix, node string, weight float64, spoofable bool, ttl time.Duration, reason string, now time.Time) {
	now = e.at(now)
	if !subj.IsValid() || netx.Overlaps(subj, e.p.Local) {
		return // this machine is never a subject, whoever names it
	}
	internal := netx.Contains(e.p.Internal, subj.Addr())
	s := e.get(subj, !netx.IsHost(subj), internal, now)
	if s.peers == nil {
		s.peers = map[string]peerEvidence{}
	}
	s.peers[node] = peerEvidence{weight: weight, spoofable: spoofable, until: now.Add(ttl), reason: reason}
	if !spoofable {
		e.prove(s)
	}
	e.dirty[subj] = struct{}{}
}

// Settle records what the guard admitted for the subject's latest decision,
// which may be less than the fast tier proposed. What afw shows and what it
// decides next follow what was done, not what was proposed. With retry (the
// action budget refused it, or it never reached the enforcer) the proposal
// is made again after RetryRefused, so the attacker is not left free.
func (e *Engine) Settle(subj netip.Prefix, admitted afp.Action, retry bool, now time.Time) {
	now = e.at(now)
	a, ok := e.active[subj]
	if !ok || admitted.Severity() >= a.action.Severity() {
		return
	}
	if a.counted && admitted.Severity() < afp.ActionThrottle.Severity() && e.offences[subj] > 0 {
		e.offences[subj]-- // nothing was enforced, so it was not an offence punished
		a.counted = false
	}
	a.action = admitted
	if retry {
		a.retry = now.Add(RetryRefused)
	}
	e.active[subj] = a
}

// Release forgets the active action on a subject. With grace > 0 the subject
// is also left alone for that long, so an operator's unblock sticks instead of
// being re-blocked on the next tick from the same evidence. With peerOnly it
// only lifts actions that peer evidence produced.
func (e *Engine) Release(subj netip.Prefix, peerOnly bool, grace time.Duration, now time.Time) bool {
	now = e.at(now)
	act, ok := e.active[subj]
	if peerOnly && (!ok || !act.peer) {
		return false
	}
	delete(e.active, subj)
	if s, ok := e.subjects[subj]; ok {
		s.peers = nil
	}
	if grace > 0 {
		e.grace[subj] = now.Add(grace)
	}
	return ok
}

func (s *subject) remember(ev Event) {
	if len(s.evidence) >= 8 {
		copy(s.evidence, s.evidence[1:])
		s.evidence = s.evidence[:7]
	}
	s.evidence = append(s.evidence, ev)
}

// Tick sweeps unfinished handshakes and evaluates every subject that changed.
func (e *Engine) Tick(now time.Time) []Decision {
	now = e.at(now)
	e.sweep(now)
	e.expire(now)
	keys := make([]netip.Prefix, 0, len(e.dirty))
	for k := range e.dirty {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	clear(e.dirty)
	var out []Decision
	for _, k := range keys {
		s, ok := e.subjects[k]
		if !ok {
			continue
		}
		if d, ok := e.evaluate(s, now); ok {
			out = append(out, d)
		}
	}
	for k, a := range e.active {
		if now.After(a.until) {
			delete(e.active, k)
		}
	}
	e.Stats.Decisions += uint64(len(out))
	return out
}

func (e *Engine) sweep(now time.Time) {
	wait := e.p.H.HandshakeWait.D()
	i := 0
	for ; i < len(e.pending); i++ {
		it := e.pending[i]
		if now.Sub(it.start) < wait {
			break
		}
		rec, ok := e.flows[it.key]
		if !ok || rec.established || rec.failed || !rec.start.Equal(it.start) {
			continue
		}
		rec.failed = true
		if rec.familiar {
			continue
		}
		if rec.agg.IsValid() { // only external subjects have an aggregate
			e.gFails.add(now, 1)
		}
		for _, k := range []netip.Prefix{rec.subj, rec.agg} {
			if x, ok := e.subjects[k]; ok {
				x.fails.add(now, 1)
				e.dirty[k] = struct{}{}
			}
		}
	}
	e.pending = e.pending[i:]
	if len(e.ended) > 4096 {
		for k, t := range e.ended {
			if now.Sub(t) > 5*time.Minute {
				delete(e.ended, k)
			}
		}
	}
	// Forget flows that never ended (lost DESTROY events) after the long window.
	if len(e.flows) > e.p.MaxFlows/2 {
		cut := now.Add(-e.p.H.LongWindow.D())
		for k, r := range e.flows {
			if r.start.Before(cut) {
				delete(e.flows, k)
			}
		}
	}
}

// ramp maps a measurement onto a signal weight: zero below warn, 0.35 at
// warn rising to 0.95 at high and beyond.
func ramp(x, warn, high float64) float64 {
	if x < warn || warn <= 0 {
		return 0
	}
	if high <= warn {
		return 0.95
	}
	return 0.35 + 0.6*math.Min(1, (x-warn)/(high-warn))
}

func combine(sigs []afp.Signal, nonSpoofOnly bool) float64 {
	p := 1.0
	for _, s := range sigs {
		if nonSpoofOnly && s.Spoofable {
			continue
		}
		p *= 1 - math.Min(math.Max(s.Weight, 0), 0.999)
	}
	return 1 - p
}

func (e *Engine) signals(s *subject, now time.Time) []afp.Signal {
	h := e.p.H
	f := 1.0 / e.sensitivity
	if s.agg {
		f *= h.AggregateFactor
		if s.sources.count(now.Add(-h.LongWindow.D())) < 3 {
			return nil // one busy host is already handled at host level
		}
	}
	win := h.Window.D()
	var sigs []afp.Signal
	add := func(name string, w float64, spoof bool, detail string, args ...any) {
		if w > 0 {
			sigs = append(sigs, afp.Signal{Name: name, Weight: round(w), Spoofable: spoof, Detail: fmt.Sprintf(detail, args...)})
		}
	}
	rate := float64(s.newConns.sum(now)) / 10 / win.Seconds()
	add("conn_rate", ramp(rate, h.RateWarn*f, h.RateHigh*f), true, "%.1f new connections a second over %s", rate, words(win))
	est := float64(s.estConns.sum(now)) / win.Seconds()
	add("established_rate", ramp(est, h.RateWarn*f, h.RateHigh*f), false, "%.1f completed connections a second over %s", est, words(win))

	ports := s.ports.count(now.Add(-win))
	add("port_fanout", ramp(float64(ports), float64(h.PortsWarn)*f, float64(h.PortsHigh)*f), true, "tried %d different ports in %s", ports, words(win))
	longPorts := s.ports.count(now.Add(-h.LongWindow.D()))
	add("slow_scan", ramp(float64(longPorts), float64(h.PortsLongHigh)*f/4, float64(h.PortsLongHigh)*f), true,
		"tried %d different ports over %s", longPorts, words(h.LongWindow.D()))
	hosts := s.hosts.count(now.Add(-win))
	hf := f
	if s.internal {
		hf *= 8 // one web page can touch dozens of hosts; worms show up through failed handshakes instead
	}
	add("host_fanout", ramp(float64(hosts), float64(h.HostsWarn)*hf, float64(h.HostsHigh)*hf), !s.internal, "contacted %d different devices in %s", hosts, words(win))

	attempts, fails := s.attempts.sum(now), s.fails.sum(now)
	if fails >= uint32(h.FailMin) && attempts > 0 {
		ratio := math.Min(1, float64(fails)/float64(attempts))
		if ratio >= 0.5 {
			w := ramp(float64(fails), float64(h.FailMin)*f, float64(h.FailMin)*10*f) * ratio
			if fails > attempts {
				// Failures are counted when they time out, so some belong to attempts made before this window.
				add("handshake_fail", w, true, "%d connection attempts never completed in %s", fails, words(failWindow))
			} else {
				add("handshake_fail", w, true, "%d of %d connection attempts never completed in %s", fails, attempts, words(failWindow))
			}
		}
	}
	short := s.short.sum(now)
	add("short_sessions", ramp(float64(short), float64(h.ShortWarn)*f, float64(h.ShortHigh)*f), false,
		"%d very short sessions in %s (login and admin ports count double)", short, words(failWindow))
	if n := s.canary.sum(now); n > 0 {
		// The handshake completed, so the source address is real: this is proven evidence.
		conns := "a connection"
		if n > 1 {
			conns = fmt.Sprintf("%d connections", n)
		}
		add("canary", 0.95, false, "completed %s to decoy port %d, which nothing legitimate uses", conns, s.canaryPort)
	}
	if s.repHits.sum(now) > 0 && s.repWeight > 0 {
		add("reputation", s.repWeight, false, "on the threat list %s", s.repFeed)
	}
	for node, pe := range s.peers {
		if now.After(pe.until) {
			delete(s.peers, node)
			continue
		}
		add("peer:"+node, pe.weight, pe.spoofable, "%s", pe.reason)
	}
	sort.Slice(sigs, func(i, j int) bool { return sigs[i].Weight > sigs[j].Weight })
	return sigs
}

func round(f float64) float64 { return math.Round(f*1000) / 1000 }

func (e *Engine) actionFor(score, nonSpoof float64) (afp.Action, bool) {
	p := e.p.P
	switch {
	case score >= p.Drop && nonSpoof >= p.Drop:
		return afp.ActionDrop, false
	case score >= p.Drop:
		return afp.ActionThrottle, true // spoofable evidence can slow a source, never cut it off
	case score >= p.Throttle:
		return afp.ActionThrottle, false
	case score >= p.Observe:
		return afp.ActionObserve, false
	}
	return "", false
}

func (e *Engine) evaluate(s *subject, now time.Time) (Decision, bool) {
	if until, ok := e.grace[s.key]; ok {
		if now.Before(until) {
			return Decision{}, false
		}
		delete(e.grace, s.key)
	}
	sigs := e.signals(s, now)
	if len(sigs) == 0 {
		return Decision{}, false
	}
	var stages []string
	provenStages := 0
	machine := false
	if !s.agg {
		var span time.Duration
		stages, provenStages, span, machine = s.chain(sigs, now)
		if len(stages) >= 2 {
			// Several stages from one source in a short time is the mark of an
			// automated intrusion chain. It only counts as proven when at least
			// two stages are proven, so forged traffic cannot be stitched onto
			// a source's real behaviour to turn a throttle into a drop.
			// Machine speed only changes the wording, never the action.
			detail := fmt.Sprintf("went from %s within %s", StageWords(stages, " to "), words(span))
			if machine {
				detail += ", each step starting within a minute of the last (machine speed)"
			}
			sigs = append(sigs, afp.Signal{Name: "kill_chain", Weight: 0.5, Spoofable: provenStages < 2, Detail: detail})
			sort.SliceStable(sigs, func(i, j int) bool { return sigs[i].Weight > sigs[j].Weight })
		} else {
			stages, machine = nil, false
		}
	}
	score, nonSpoof := combine(sigs, false), combine(sigs, true)
	act, spoofLimited := e.actionFor(score, nonSpoof)
	incumbent := !s.agg && !s.internal && e.incumbent(s.key, now)
	if incumbent {
		// A source with a proven history of real sessions is judged on proven
		// evidence only. Spoofed packets carrying its address can at most get
		// it watched, so an attacker cannot use its identity against us.
		act, spoofLimited = e.actionFor(nonSpoof, nonSpoof)
		if act == "" && score >= e.p.P.Observe {
			act = afp.ActionObserve
		}
	}
	if act == "" {
		return Decision{}, false
	}
	local := slices.DeleteFunc(slices.Clone(sigs), func(x afp.Signal) bool { return strings.HasPrefix(x.Name, "peer:") })
	localAct, _ := e.actionFor(combine(local, false), combine(local, true))
	peerDerived := localAct.Severity() < act.Severity()
	if localAct != "" {
		if len(e.localFlag) > e.p.MaxSubjects {
			clear(e.localFlag)
		}
		e.localFlag[s.key] = now.Add(LocalFlagTTL)
	}

	cur, has := e.active[s.key]
	if has && now.Before(cur.until) {
		ref := cur.proposed
		if !cur.retry.IsZero() && !now.Before(cur.retry) {
			ref = cur.action // refused for lack of budget: propose again
		}
		// Re-issue only on escalation, or to renew a block that is about to lapse while still deserved.
		same := act.Severity() == ref.Severity()
		renew := same && cur.until.Sub(now) < e.p.P.BaseTTL.D()/4
		// A throttle that now has drop-level but spoofable evidence is re-issued once so it gets escalated.
		newlySpoofLimited := same && spoofLimited && !cur.spoof
		// A chain that gained a stage is re-issued so the progression is recorded and escalated.
		newStage := same && len(stages) > cur.stages
		if act.Severity() < ref.Severity() || (same && !renew && !newlySpoofLimited && !newStage) {
			return Decision{}, false
		}
	}
	offences := e.offences[s.key]
	alreadyEnforced := has && now.Before(cur.until) && cur.action.Severity() >= afp.ActionThrottle.Severity()
	// Only proven evidence lengthens punishment. Otherwise an attacker spoofing
	// a victim's address could ratchet the victim's throttle up to 24 hours.
	proven := !spoofLimited && nonSpoof >= e.p.P.Throttle
	counted := proven && act.Severity() >= afp.ActionThrottle.Severity() && (!alreadyEnforced || cur.until.Sub(now) < e.p.P.BaseTTL.D()/4)
	if counted {
		offences++
		e.offences[s.key] = offences
		if len(e.offences) > e.p.MaxSubjects {
			clear(e.offences) // bounded memory; repeat-offender history is best effort
		}
	}
	ttl := e.ttl(offences)
	if provenStages >= 2 && act == afp.ActionDrop {
		// A proven multi-stage intrusion is not a first offence.
		ttl = max(ttl, e.ttl(2))
	}
	if alreadyEnforced && cur.until.After(now.Add(ttl)) {
		ttl = cur.until.Sub(now)
	}
	e.active[s.key] = activeAction{action: act, proposed: act, until: now.Add(ttl), counted: counted, peer: peerDerived, spoof: spoofLimited, stages: len(stages)}
	d := Decision{Subject: s.key, Action: act, Score: round(score), NonSpoofScore: round(nonSpoof), TTL: ttl,
		Signals: sigs, Internal: s.internal, Aggregate: s.agg, SpoofLimited: spoofLimited, PeerDerived: peerDerived,
		Offences: offences, Evidence: slices.Clone(s.evidence), Direction: s.dir, Incumbent: incumbent,
		Stages: stages, ProvenStages: provenStages, MachineSpeed: machine}
	d.Escalate = !s.benign && (spoofLimited || s.internal || s.agg || incumbent || len(stages) >= 2 || (act != afp.ActionObserve && score < 0.9))
	d.Class = Classify(d)
	d.Reason = reason(d)
	return d, true
}

// Classify names the attack from its strongest evidence, so that even what
// afw cannot stop is identified (see docs/attack-universe.md).
func Classify(d Decision) string {
	has := map[string]float64{}
	top := ""
	for _, s := range d.Signals {
		name := s.Name
		if strings.HasPrefix(name, "peer:") {
			name = "peer"
		}
		if _, ok := has[name]; !ok {
			has[name] = s.Weight
		}
		if top == "" && name != "kill_chain" {
			top = name
		}
	}
	var c string
	switch top {
	case "canary":
		c = "recon.decoy"
	case "short_sessions":
		c = "access.bruteforce"
	case "established_rate":
		c = "dos.connection-flood"
	case "conn_rate", "handshake_fail":
		switch {
		case has["port_fanout"] > 0 || has["slow_scan"] > 0:
			c = "recon.scan.vertical"
		case has["host_fanout"] > 0:
			c = "recon.scan.horizontal"
		default:
			c = "dos.syn-flood"
		}
	case "port_fanout":
		c = "recon.scan.vertical"
	case "slow_scan":
		c = "recon.scan.slow"
	case "host_fanout":
		c = "recon.scan.horizontal"
	case "reputation":
		c = "infra.known-bad"
	case "peer":
		c = "peer.reported"
	default:
		c = "unknown"
	}
	if len(d.Stages) >= 2 {
		c = "chain." + strings.Join(d.Stages, "-")
	}
	switch {
	case d.Internal && c == "infra.known-bad":
		c = "c2.known-bad" // an inside device talking to listed infrastructure
	case d.Internal:
		// An inside device doing any of this is a compromise symptom.
		c = "lateral." + strings.TrimPrefix(strings.TrimPrefix(c, "recon."), "access.")
	}
	if d.Aggregate {
		c += ".distributed"
	}
	return c
}

func (e *Engine) ttl(offences int) time.Duration {
	p := e.p.P
	if offences < 1 {
		offences = 1
	}
	t := float64(p.BaseTTL.D()) * math.Pow(p.TTLMultiplier, float64(offences-1))
	return time.Duration(math.Min(t, float64(p.MaxTTL.D())))
}

func reason(d Decision) string {
	var parts []string
	for i, s := range d.Signals {
		if i == 3 {
			break
		}
		parts = append(parts, s.Detail)
	}
	r := strings.Join(parts, "; ")
	if d.MachineSpeed && !strings.Contains(r, "machine speed") {
		r += " (an intrusion chain at machine speed)"
	}
	if d.SpoofLimited {
		r += " (this evidence could be faked, so it was slowed rather than blocked)"
	}
	if d.Incumbent {
		r += " (a regular user: judged on proven evidence only; this may be a shared address)"
	}
	return r
}

// Pressure is the network-wide inbound load the posture controller watches.
type Pressure struct {
	NewPerSec  float64 // new inbound flows per second, short window
	Attempts   uint32  // inbound TCP attempts, last minute
	FailRatio  float64 // share of those that never completed
	Incumbents int
	// Filled by the daemon from the kernel.
	ConntrackFill float64 // share of the connection table in use
	ShedPerSec    float64 // connection attempts the break-glass lane turned away
}

func (e *Engine) Pressure(now time.Time) Pressure {
	now = e.at(now)
	p := Pressure{NewPerSec: float64(e.gNew.sum(now)) / e.p.H.Window.D().Seconds(), Attempts: e.gAttempts.sum(now)}
	if p.Attempts > 0 {
		p.FailRatio = math.Min(1, float64(e.gFails.sum(now))/float64(p.Attempts))
	}
	for k := range e.trust {
		if e.incumbent(k, now) {
			p.Incumbents++
		}
	}
	return p
}

// SetSensitivity scales every threshold down by f (f > 1 is more sensitive).
// Break-glass raises it; earned trust still shields incumbents from forged evidence.
func (e *Engine) SetSensitivity(f float64) {
	if f < 1 {
		f = 1
	}
	e.sensitivity = f
}

// Trusted lists incumbents, for the kernel's priority lane.
func (e *Engine) Trusted(now time.Time) []netip.Prefix {
	now = e.at(now)
	var out []netip.Prefix
	for k := range e.trust {
		if e.incumbent(k, now) {
			out = append(out, k)
		}
	}
	return out
}

// ActiveInfo is one subject the fast tier currently restricts.
type ActiveInfo struct {
	Subject  netip.Prefix
	Action   afp.Action
	Until    time.Time
	Advised  bool // exists only because of a peer's or adviser's evidence
	Unproven bool // capped at slowing because the evidence could be forged
}

// ActiveList returns every live throttle or drop, soonest to lapse last.
func (e *Engine) ActiveList(now time.Time) []ActiveInfo {
	now = e.at(now)
	var out []ActiveInfo
	for k, a := range e.active {
		if now.Before(a.until) && a.action.Severity() >= afp.ActionThrottle.Severity() {
			out = append(out, ActiveInfo{Subject: k, Action: a.action, Until: a.until.Add(-e.off), Advised: a.peer, Unproven: a.spoof})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Action != out[j].Action {
			return out[i].Action.Severity() > out[j].Action.Severity()
		}
		if !out[i].Until.Equal(out[j].Until) {
			return out[i].Until.After(out[j].Until)
		}
		return out[i].Subject.String() < out[j].Subject.String()
	})
	return out
}

// WatchingCount is how many subjects are flagged for watching and nothing more.
func (e *Engine) WatchingCount(now time.Time) int {
	now = e.at(now)
	n := 0
	for _, a := range e.active {
		if now.Before(a.until) && a.action == afp.ActionObserve {
			n++
		}
	}
	return n
}

// Active reports the number of subjects with a live action.
func (e *Engine) Active() int { return len(e.active) }
