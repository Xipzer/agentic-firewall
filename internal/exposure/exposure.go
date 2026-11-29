// Package exposure records which of our services the outside world has
// actually reached, and which ports the owner has locked to known addresses.
//
// A door is listed only on proof: an outside address completed a connection
// to it. afw does not scan itself or guess from open sockets, so the list
// cannot cry wolf about a port a router upstream already closes, and it
// cannot promise that an unlisted port is shut either.
package exposure

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"time"
)

const (
	MaxDoors   = 256
	maxSources = 256
	maxRecent  = 12
	MaxLocks   = 64
	// Stale is how long a door stays listed after the last outside visit.
	Stale = 14 * 24 * time.Hour
)

type Visit struct {
	Addr netip.Addr `json:"addr"`
	Last time.Time  `json:"last"`
}

type Door struct {
	Port  uint16    `json:"port"`
	Proto string    `json:"proto"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	// Hosts are our addresses that answered on this port.
	Hosts []netip.Addr `json:"hosts"`
	// Sources counts distinct outside source ranges; Many means "at least".
	Sources int  `json:"sources"`
	Many    bool `json:"many,omitempty"`
	// Recent are the latest distinct outside addresses, newest first.
	Recent []Visit `json:"recent,omitempty"`
	// Intended is the owner saying this door is meant to be open.
	Intended bool `json:"intended,omitempty"`
	seen     map[netip.Prefix]struct{}
}

// Lock restricts new connections to a port to the owner's own network, the
// never-blocked list and the addresses named here.
type Lock struct {
	Port  uint16    `json:"port"`
	Since time.Time `json:"since"`
	// Trial is when an unconfirmed lock removes itself. Zero once confirmed.
	Trial time.Time      `json:"trial"`
	Allow []netip.Prefix `json:"allow,omitempty"`
}

type key struct {
	port  uint16
	proto string
}

// Ledger is not safe for concurrent use; the daemon calls it from its event loop.
type Ledger struct {
	doors map[key]*Door
	locks map[uint16]*Lock
}

func New() *Ledger { return &Ledger{doors: map[key]*Door{}, locks: map[uint16]*Lock{}} }

// Observe records that an outside address completed a connection to one of
// our ports. agg is the source's range, used to count distinct visitors.
func (l *Ledger) Observe(port uint16, proto string, host, src netip.Addr, agg netip.Prefix, now time.Time) {
	k := key{port, proto}
	d, ok := l.doors[k]
	if !ok {
		if len(l.doors) >= MaxDoors {
			var oldest key
			var ot time.Time
			for dk, x := range l.doors {
				if ot.IsZero() || x.Last.Before(ot) {
					oldest, ot = dk, x.Last
				}
			}
			delete(l.doors, oldest)
		}
		d = &Door{Port: port, Proto: proto, First: now}
		l.doors[k] = d
	}
	d.Last = now
	found := false
	for _, h := range d.Hosts {
		found = found || h == host
	}
	if !found && len(d.Hosts) < 8 {
		d.Hosts = append(d.Hosts, host)
	}
	if d.seen == nil {
		d.seen = map[netip.Prefix]struct{}{}
	}
	if _, ok := d.seen[agg]; !ok {
		if len(d.seen) < maxSources {
			d.seen[agg] = struct{}{}
			d.Sources = max(d.Sources, len(d.seen))
		} else {
			d.Many = true
		}
	}
	for i, v := range d.Recent {
		if v.Addr == src {
			d.Recent = append(d.Recent[:i], d.Recent[i+1:]...)
			break
		}
	}
	d.Recent = append([]Visit{{src, now}}, d.Recent...)
	if len(d.Recent) > maxRecent {
		d.Recent = d.Recent[:maxRecent]
	}
}

// Doors lists what has been reached from outside in the last two weeks,
// busiest first.
func (l *Ledger) Doors(now time.Time) []Door {
	var out []Door
	for _, d := range l.doors {
		if now.Sub(d.Last) < Stale {
			out = append(out, *d)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Sources != out[j].Sources {
			return out[i].Sources > out[j].Sources
		}
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Proto < out[j].Proto
	})
	return out
}

// SetIntended records the owner's answer for a port, on every protocol.
func (l *Ledger) SetIntended(port uint16, yes bool) bool {
	hit := false
	for k, d := range l.doors {
		if k.port == port {
			d.Intended, hit = yes, true
		}
	}
	return hit
}

func (l *Ledger) Locked(port uint16) *Lock { return l.locks[port] }

// SetLock adds or replaces a lock. A zero trial means it is confirmed.
func (l *Ledger) SetLock(port uint16, allow []netip.Prefix, now, trial time.Time) error {
	if port == 0 {
		return fmt.Errorf("port 0 cannot be locked")
	}
	if _, ok := l.locks[port]; !ok && len(l.locks) >= MaxLocks {
		return fmt.Errorf("at most %d ports can be locked", MaxLocks)
	}
	l.locks[port] = &Lock{Port: port, Since: now, Trial: trial, Allow: allow}
	return nil
}

func (l *Ledger) Unlock(port uint16) bool {
	_, ok := l.locks[port]
	delete(l.locks, port)
	return ok
}

func (l *Ledger) Locks() []Lock {
	out := make([]Lock, 0, len(l.locks))
	for _, k := range l.locks {
		out = append(out, *k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

type snapshot struct {
	Doors []*Door `json:"doors"`
	Locks []Lock  `json:"locks"`
}

func (l *Ledger) Snapshot() ([]byte, error) {
	s := snapshot{Locks: l.Locks()}
	for _, d := range l.doors {
		s.Doors = append(s.Doors, d)
	}
	sort.Slice(s.Doors, func(i, j int) bool {
		return s.Doors[i].Port < s.Doors[j].Port || s.Doors[i].Port == s.Doors[j].Port && s.Doors[i].Proto < s.Doors[j].Proto
	})
	return json.Marshal(s)
}

// Load restores a snapshot. Locks still on trial are not restored: a trial
// that nobody confirmed before a restart has not earned permanence.
func (l *Ledger) Load(b []byte) {
	var s snapshot
	if json.Unmarshal(b, &s) != nil {
		return
	}
	for _, d := range s.Doors {
		if d != nil && d.Port != 0 && (d.Proto == "tcp" || d.Proto == "udp") && len(l.doors) < MaxDoors {
			if len(d.Recent) > maxRecent {
				d.Recent = d.Recent[:maxRecent]
			}
			l.doors[key{d.Port, d.Proto}] = d
		}
	}
	for _, k := range s.Locks {
		if k.Port != 0 && k.Trial.IsZero() && len(l.locks) < MaxLocks {
			lk := k
			l.locks[k.Port] = &lk
		}
	}
}
