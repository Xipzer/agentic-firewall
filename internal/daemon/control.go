package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/afp"
	"github.com/Xipzer/agentic-firewall/internal/netx"
	"github.com/Xipzer/agentic-firewall/internal/posture"
)

// Status is what `afw status` prints.
type Status struct {
	Node         string                       `json:"node"`
	Role         string                       `json:"role"`
	Mode         string                       `json:"mode"`
	Posture      map[string]any               `json:"posture"`
	Uptime       string                       `json:"uptime"`
	Probation    string                       `json:"probation,omitempty"`
	Protected    []string                     `json:"protected"`
	ActiveGuard  int                          `json:"active_actions"`
	BudgetDenied uint64                       `json:"budget_denied"`
	Engine       any                          `json:"engine"`
	Enforcer     map[string]uint64            `json:"enforcer,omitempty"`
	EnforcerErr  string                       `json:"enforcer_error,omitempty"`
	Feeds        any                          `json:"feeds"`
	Crosstalk    map[string]uint64            `json:"crosstalk,omitempty"`
	Sensors      map[string]uint64            `json:"sensors,omitempty"`
	JournalDrop  uint64                       `json:"journal_dropped"`
	Incidents    map[string]uint64            `json:"incidents"`
	Decoys       map[string]any               `json:"decoys,omitempty"`
	Adviser      map[string]any               `json:"adviser"`
	Memory       map[string]uint64            `json:"memory"`
	Extra        map[string]map[string]uint64 `json:"-"`
}

// SensorStats is filled in by the caller that owns the sensors.
var SensorStats func() map[string]uint64

func (d *Daemon) Status(ctx context.Context) Status {
	s := Status{Node: d.Cfg.Node, Role: d.Cfg.Role, Mode: d.Guard.Mode(), Uptime: d.Now().Sub(d.started).Round(time.Second).String(),
		ActiveGuard: d.Guard.ActiveCount(), BudgetDenied: d.Guard.ExhaustedCount(), Feeds: d.Feeds.States(), JournalDrop: d.Journal.DroppedCount()}
	for _, p := range d.Guard.Protected() {
		s.Protected = append(s.Protected, p.String())
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	s.Memory = map[string]uint64{"heap_inuse_kb": m.HeapInuse >> 10, "heap_live_kb": m.HeapAlloc >> 10, "sys_kb": m.Sys >> 10,
		"gc_runs": uint64(m.NumGC), "limit_kb": uint64(max(debug.SetMemoryLimit(-1), 0)) >> 10}
	d.mu.Lock()
	if !d.probation.IsZero() && !d.confirmed {
		s.Probation = "disarms at " + d.probation.Format(time.RFC3339) + " unless `afw confirm` is run"
	}
	d.mu.Unlock()
	d.do(func() {
		s.Engine = map[string]any{"stats": d.Engine.Stats, "active": d.Engine.Active(), "pressure": d.Engine.Pressure(d.Now()), "sizes": d.Engine.Sizes(), "graph_nodes": d.Graph.Len()}
		s.Posture = map[string]any{"level": d.Posture.Level().String(), "since": d.Posture.Since(), "reasons": d.Posture.Reasons,
			"baseline_per_sec": d.Posture.Baseline()}
		if d.Posture.Level() == posture.BreakGlass {
			s.Posture["holds_until"] = d.Posture.Until()
		}
	})
	if st, err := d.Enforcer.Stats(ctx); err != nil {
		s.EnforcerErr = err.Error()
	} else {
		s.Enforcer = st
	}
	if d.Bus != nil {
		s.Crosstalk = d.Bus.Snapshot()
	}
	s.Incidents = d.Incidents.Stats()
	s.Adviser = d.adviserStatus()
	if d.Tarpit != nil {
		s.Decoys = d.Tarpit.Snapshot()
	}
	if SensorStats != nil {
		s.Sensors = SensorStats()
	}
	return s
}

func (d *Daemon) Confirm() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	was := !d.probation.IsZero() && !d.confirmed
	d.confirmed = true
	return was
}

// Unblock is a human allow verdict: it lifts the action everywhere it lives
// and holds the subject in grace so the same evidence does not re-block it.
func (d *Daemon) Unblock(ctx context.Context, subject string, grace time.Duration) (*afp.Verdict, error) {
	p, err := netx.ParsePrefixOrAddr(subject)
	if err != nil {
		return nil, err
	}
	key := p
	if netx.IsHost(p) {
		key = netx.HostKey(p.Addr())
	}
	sub := afp.Subject{Kind: afp.SubjectPrefix, Value: key.String()}
	if key.Addr().Is4() && key.Bits() == 32 {
		sub = afp.Subject{Kind: afp.SubjectHost, Value: key.Addr().String()}
	}
	v := &afp.Verdict{Envelope: afp.NewEnvelope(afp.TypeVerdict, afp.Source{Tier: afp.TierHuman, Agent: "afw-cli", Node: d.Cfg.Node}),
		Subject: sub, Action: afp.ActionAllow, Confidence: 1, Reason: "operator unblock"}
	out := d.Guard.Check(v, d.Now())
	d.do(func() { d.Engine.Release(key, false, grace, d.Now()) })
	if err := d.Enforcer.Remove(ctx, []netip.Prefix{key}); err != nil {
		return v, err
	}
	d.record(v)
	d.record(explain(v, nil, out))
	if d.Bus != nil {
		d.Bus.Publish(v)
	}
	return v, nil
}

func (d *Daemon) SetMode(ctx context.Context, mode string) error {
	if mode != "enforce" && mode != "shadow" {
		return errors.New("mode must be enforce or shadow")
	}
	var err error
	d.do(func() {
		if err = d.setMode(ctx, mode); err == nil && mode == "enforce" && d.Cfg.Probation > 0 {
			d.mu.Lock()
			d.probation, d.confirmed = d.Now().Add(d.Cfg.Probation.D()), false
			d.mu.Unlock()
		}
	})
	return err
}

// SetBreakGlass is the operator's manual switch. "on" lasts manual_hold and
// can be renewed; "off" steps down at once (auto mode can re-trigger it if
// the harm is still there).
func (d *Daemon) SetBreakGlass(ctx context.Context, on bool) string {
	var lvl string
	d.do(func() {
		now := d.Now()
		d.Posture.Manual(on, now)
		d.updatePosture(ctx, now)
		lvl = d.Posture.Level().String()
	})
	return lvl
}

// Panic removes the whole table. Nothing afw installed stays in the kernel.
func (d *Daemon) Panic(ctx context.Context) error {
	d.mu.Lock()
	d.panicked = true
	d.mu.Unlock()
	d.Guard.SetMode("shadow")
	return d.Enforcer.Teardown(ctx)
}

// ServeControl exposes the local admin API on a unix socket (root only).
func (d *Daemon) ServeControl(ctx context.Context, path string, onPanic func()) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	_ = os.Chmod(path, 0o600)
	srv := &http.Server{Handler: d.controlHandler(onPanic), ReadHeaderTimeout: 5 * time.Second}
	go func() { <-ctx.Done(); _ = srv.Close(); _ = os.Remove(path) }()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// controlHandler is the admin API behind the control socket.
func (d *Daemon) controlHandler(onPanic func()) http.Handler {
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, v any, err error) {
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			v = map[string]string{"error": err.Error()}
		}
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) { reply(w, d.Status(r.Context()), nil) })
	mux.HandleFunc("GET /coverage", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"coverage": d.Ledger.Report(d.Now()), "incidents": d.Incidents.Open()}, nil)
	})
	mux.HandleFunc("GET /graph", func(w http.ResponseWriter, r *http.Request) {
		id, ok := d.Graph.Resolve(r.URL.Query().Get("q"))
		if !ok {
			reply(w, nil, errors.New("nothing in the evidence graph matches that"))
			return
		}
		if r.URL.Query().Get("pack") != "" {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(d.Graph.Pack(id, 60)))
			return
		}
		n, _ := d.Graph.Node(id)
		reply(w, map[string]any{"node": n, "neighbours": d.Graph.Neighbours(id, 100)}, nil)
	})
	mux.HandleFunc("POST /confirm", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]bool{"was_on_probation": d.Confirm()}, nil)
	})
	mux.HandleFunc("POST /mode", func(w http.ResponseWriter, r *http.Request) {
		err := d.SetMode(r.Context(), r.URL.Query().Get("m"))
		reply(w, map[string]string{"mode": d.Guard.Mode()}, err)
	})
	mux.HandleFunc("POST /analyst/resume", func(w http.ResponseWriter, r *http.Request) {
		d.ResumeAdviser()
		reply(w, d.adviserStatus(), nil)
	})
	mux.HandleFunc("POST /breakglass", func(w http.ResponseWriter, r *http.Request) {
		st := r.URL.Query().Get("state")
		if st != "on" && st != "off" {
			reply(w, nil, errors.New("state must be on or off"))
			return
		}
		reply(w, map[string]string{"posture": d.SetBreakGlass(r.Context(), st == "on")}, nil)
	})
	mux.HandleFunc("POST /unblock", func(w http.ResponseWriter, r *http.Request) {
		grace := time.Hour
		if g := r.URL.Query().Get("grace"); g != "" {
			if gd, err := afp.ParseTTL(g); err == nil {
				grace = gd
			}
		}
		v, err := d.Unblock(r.Context(), r.URL.Query().Get("subject"), grace)
		reply(w, v, err)
	})
	mux.HandleFunc("GET /devices", func(w http.ResponseWriter, r *http.Request) { reply(w, d.NetworkView().Devices, nil) })
	mux.HandleFunc("GET /doors", func(w http.ResponseWriter, r *http.Request) {
		v := d.NetworkView()
		reply(w, map[string]any{"doors": v.Doors, "locked_ports_answer": map[string]any{"own_network": v.OwnNetwork, "listed": v.Listed, "plus": "the never-blocked list"}}, nil)
	})
	mux.HandleFunc("POST /device", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		v, err := d.DeviceAction(r.Context(), q.Get("q"), q.Get("do"), q.Get("force") != "")
		reply(w, v, err)
	})
	mux.HandleFunc("POST /lock", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		port, err := strconv.ParseUint(q.Get("port"), 10, 16)
		if err != nil {
			reply(w, nil, errors.New("that is not a port"))
			return
		}
		switch q.Get("do") {
		case "lock":
			err = d.LockPort(r.Context(), uint16(port), q["allow"], q.Get("from"))
		case "keep":
			err = d.ConfirmLock(r.Context(), uint16(port), q.Get("force") != "")
		case "unlock":
			err = d.UnlockPort(r.Context(), uint16(port))
		case "intended":
			err = d.DoorIntended(uint16(port), true)
		default:
			err = errors.New("want lock, keep, unlock or intended")
		}
		reply(w, d.NetworkView().Doors, err)
	})
	mux.HandleFunc("POST /panic", func(w http.ResponseWriter, r *http.Request) {
		err := d.Panic(r.Context())
		reply(w, map[string]string{"result": "table removed; afw is stopping"}, err)
		if err == nil && onPanic != nil {
			go onPanic()
		}
	})
	return mux
}
