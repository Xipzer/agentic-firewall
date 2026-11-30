// Package crosstalk lets independent afw nodes (a gateway and the hosts behind
// it, or two sites) share verdicts. It is advisory: a peer's verdict becomes
// evidence for the receiving node's own fast tier, never a direct command, so
// a broken or compromised peer cannot take another node down.
//
// Loop and cascade control: only verdicts a node reached from its own
// evidence are published (hops 0); received verdicts are stamped hops 1 and
// are never relayed. Messages are HMAC-signed, time-bounded and de-duplicated.
//
// Each pair of nodes shares its own key (peers[].key_file), so a node's
// identity is bound to its key: holding one peer's key does not let a node
// sign as another. The mesh-wide crosstalk.key_file is still accepted for
// peers that have no key of their own, so a mesh can move one link at a
// time; while any peer uses it, that peer can be impersonated by every
// other node holding it.
package crosstalk

import (
	"bytes"
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/afp"
	"github.com/Xipzer/agentic-firewall/internal/config"
)

const Path = "/afp/0.1/verdict"

// Bounds on one peer message. A verdict this node writes is about 1-2 KB;
// these keep a compromised peer from filling the replay cache, the journal
// and the evidence graph with a few huge messages.
const (
	maxBody = 16 << 10
	maxID   = 128
	maxRefs = 32
)

// ReadTimeout bounds how long one peer request may take to arrive, so slow
// senders cannot hold connections open.
var ReadTimeout = 10 * time.Second

type Received struct {
	Verdict *afp.Verdict
	Peer    config.Peer
}

type Bus struct {
	node    string
	keys    *Keys
	peers   map[string]config.Peer
	maxSkew time.Duration
	limit   int
	client  *http.Client
	now     func() time.Time

	mu     sync.Mutex
	seen   map[string]*list.Element
	order  *list.List
	counts map[string]int
	minute int64
	Inbox  chan Received
	outbox chan []byte
	Stats  struct{ Accepted, Rejected, Sent, SendErrors, Dropped uint64 }
}

func LoadKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k := bytes.TrimSpace(b)
	if len(k) < 32 {
		return nil, errors.New("crosstalk key must be at least 32 bytes (try: openssl rand -hex 32)")
	}
	return k, nil
}

// Keys are the HMAC keys for each peer: its own, or the shared one.
type Keys struct {
	shared []byte
	peer   map[string][]byte
}

func (k *Keys) of(node string) []byte {
	if p, ok := k.peer[node]; ok {
		return p
	}
	return k.shared
}

// Shared lists the peers that still use the mesh-wide key.
func (k *Keys) Shared() []string {
	var out []string
	for n, key := range k.peer {
		if bytes.Equal(key, k.shared) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// LoadKeys reads every peer's key. A peer without key_file uses the shared
// crosstalk.key_file. Two peers may not share a key of their own, and no
// peer's own key may equal the shared one, or one could sign as the other.
func LoadKeys(c config.Crosstalk) (*Keys, error) {
	k := &Keys{peer: map[string][]byte{}}
	if c.KeyFile != "" {
		key, err := LoadKey(c.KeyFile)
		if err != nil {
			return nil, err
		}
		k.shared = key
	}
	owner := map[string]string{}
	for _, p := range c.Peers {
		if p.KeyFile == "" {
			if k.shared == nil {
				return nil, fmt.Errorf("peer %s has no key_file and there is no shared key_file", p.Node)
			}
			k.peer[p.Node] = k.shared
			continue
		}
		key, err := LoadKey(p.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("peer %s: %w", p.Node, err)
		}
		if bytes.Equal(key, k.shared) {
			return nil, fmt.Errorf("peer %s: its own key is the shared key; give it a key of its own", p.Node)
		}
		if o, dup := owner[string(key)]; dup {
			return nil, fmt.Errorf("peers %s and %s have the same key, so each could sign as the other", o, p.Node)
		}
		owner[string(key)] = p.Node
		k.peer[p.Node] = key
	}
	return k, nil
}

// New builds a bus on which every peer uses one shared key.
func New(node string, key []byte, c config.Crosstalk) *Bus {
	return NewKeyed(node, &Keys{shared: key}, c)
}

func NewKeyed(node string, keys *Keys, c config.Crosstalk) *Bus {
	b := &Bus{node: node, keys: keys, peers: map[string]config.Peer{}, maxSkew: c.MaxSkew.D(), limit: c.PerMinute,
		client: &http.Client{Timeout: 3 * time.Second}, now: time.Now,
		seen: map[string]*list.Element{}, order: list.New(), counts: map[string]int{},
		Inbox: make(chan Received, 256), outbox: make(chan []byte, 256)}
	for _, p := range c.Peers {
		b.peers[p.Node] = p
	}
	return b
}

func Sign(key []byte, node string, body []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(node))
	m.Write([]byte{'\n'})
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

func (b *Bus) reject(w http.ResponseWriter, code int, why string) {
	b.mu.Lock()
	b.Stats.Rejected++
	b.mu.Unlock()
	http.Error(w, why, code)
}

// ServeHTTP receives a signed verdict from a peer.
func (b *Bus) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != Path {
		http.NotFound(w, r)
		return
	}
	node := r.Header.Get("X-AFP-Node")
	peer, ok := b.peers[node]
	if !ok {
		b.reject(w, http.StatusForbidden, "unknown peer")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		b.reject(w, http.StatusBadRequest, "read")
		return
	}
	if len(body) > maxBody {
		b.reject(w, http.StatusRequestEntityTooLarge, "too large")
		return
	}
	if k := b.keys.of(node); len(k) == 0 || !hmac.Equal([]byte(r.Header.Get("X-AFP-Signature")), []byte(Sign(k, node, body))) {
		b.reject(w, http.StatusUnauthorized, "bad signature")
		return
	}
	v := &afp.Verdict{}
	if err := json.Unmarshal(body, v); err != nil || v.Validate() != nil || len(v.ID) > maxID || len(v.Refs) > maxRefs {
		b.reject(w, http.StatusBadRequest, "invalid verdict")
		return
	}
	if v.Source.Node != node {
		b.reject(w, http.StatusBadRequest, "source node mismatch")
		return
	}
	if v.Hops != 0 {
		b.reject(w, http.StatusBadRequest, "relayed verdicts are not accepted")
		return
	}
	now := b.now()
	// A Pi has no battery clock: until NTP syncs it can think it is 1970.
	// Skip the freshness check while our own clock is clearly unset; the
	// id cache still stops replays within this run.
	if clockSane(now) && b.maxSkew > 0 {
		if d := now.Sub(v.TS); d > b.maxSkew || d < -b.maxSkew {
			b.reject(w, http.StatusBadRequest, "stale or future timestamp")
			return
		}
	}
	id := node + "\n" + v.ID // one peer cannot use up another's ids
	b.mu.Lock()
	if _, dup := b.seen[id]; dup {
		b.mu.Unlock()
		b.reject(w, http.StatusConflict, "replay")
		return
	}
	if m := now.Unix() / 60; m != b.minute {
		b.minute = m
		clear(b.counts)
	}
	if b.counts[node]++; b.limit > 0 && b.counts[node] > b.limit {
		b.mu.Unlock()
		b.reject(w, http.StatusTooManyRequests, "peer rate limit")
		return
	}
	b.seen[id] = b.order.PushBack(id)
	for b.order.Len() > 8192 {
		old := b.order.Front()
		delete(b.seen, old.Value.(string))
		b.order.Remove(old)
	}
	b.Stats.Accepted++
	b.mu.Unlock()
	v.Hops = 1
	select {
	case b.Inbox <- Received{Verdict: v, Peer: peer}:
		w.WriteHeader(http.StatusAccepted)
	default:
		b.mu.Lock()
		b.Stats.Dropped++
		b.mu.Unlock()
		http.Error(w, "busy", http.StatusServiceUnavailable)
	}
}

// Server is the HTTP server for the crosstalk listener, with every timeout set.
func (b *Bus) Server(addr string) *http.Server {
	return &http.Server{Addr: addr, Handler: b, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: ReadTimeout,
		WriteTimeout: ReadTimeout, IdleTimeout: time.Minute, MaxHeaderBytes: 8 << 10}
}

func clockSane(t time.Time) bool { return t.Year() >= 2025 }

// Publish queues a locally reached verdict for every peer. It never blocks.
func (b *Bus) Publish(v *afp.Verdict) {
	if v.Hops != 0 || len(b.peers) == 0 {
		return
	}
	body, err := json.Marshal(v)
	if err != nil {
		return
	}
	select {
	case b.outbox <- body:
	default:
		b.mu.Lock()
		b.Stats.Dropped++
		b.mu.Unlock()
	}
}

// Run sends queued verdicts until ctx ends. Each peer has its own queue
// and sender, so a slow or dead peer only delays itself. Peer failures are
// counted and ignored: every node stays fully functional on its own.
func (b *Bus) Run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	queues := make([]chan []byte, 0, len(b.peers))
	for _, p := range b.peers {
		q := make(chan []byte, 256)
		queues = append(queues, q)
		wg.Add(1)
		go func() {
			defer wg.Done()
			key := b.keys.of(p.Node)
			for {
				select {
				case <-ctx.Done():
					return
				case body := <-q:
					err := b.send(ctx, p, body, Sign(key, b.node, body))
					b.mu.Lock()
					if err != nil {
						b.Stats.SendErrors++
					} else {
						b.Stats.Sent++
					}
					b.mu.Unlock()
				}
			}
		}()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case body := <-b.outbox:
			for _, q := range queues {
				select {
				case q <- body:
				default:
					b.mu.Lock()
					b.Stats.Dropped++
					b.mu.Unlock()
				}
			}
		}
	}
}

func (b *Bus) send(ctx context.Context, p config.Peer, body []byte, sig string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(p.URL, "/")+Path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-AFP-Node", b.node)
	req.Header.Set("X-AFP-Signature", sig)
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("peer %s: http %d", p.Node, resp.StatusCode)
	}
	return nil
}

func (b *Bus) Snapshot() map[string]uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return map[string]uint64{"accepted": b.Stats.Accepted, "rejected": b.Stats.Rejected, "sent": b.Stats.Sent,
		"send_errors": b.Stats.SendErrors, "dropped": b.Stats.Dropped}
}
