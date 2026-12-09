// Package config loads and validates the afw configuration.
package config

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Xipzer/agentic-firewall/internal/netx"
)

// Duration is a time.Duration that reads "10m"-style YAML values.
type Duration time.Duration

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

func (d Duration) D() time.Duration { return time.Duration(d) }

type Config struct {
	Node string `yaml:"node"`
	// Role selects defaults. "host" protects this machine, "gateway" protects
	// everything routed through it. The engine, ruleset and protocol are the same.
	Role string `yaml:"role"`
	// Mode "shadow" logs what would happen and enforces nothing. "enforce" acts.
	Mode string `yaml:"mode"`
	// Probation disarms enforcement automatically unless `afw confirm` is run
	// within this window after start. 0 disables it.
	Probation Duration `yaml:"probation"`

	Protected      []string `yaml:"protected"`
	AutoProtect    *bool    `yaml:"auto_protect"`
	Internal       []string `yaml:"internal"`
	InternalMax    string   `yaml:"internal_max_action"`
	SensitivePorts []uint16 `yaml:"sensitive_ports"`
	ServicePorts   []uint16 `yaml:"service_ports"`
	MaxSubjects    int      `yaml:"max_subjects"`
	// MaxGraphNodes bounds the evidence graph, about 1.2 KB a node.
	MaxGraphNodes int `yaml:"max_graph_nodes"`
	Heuristics    Heuristics
	Policy        Policy
	Budget        Budget
	BreakGlass    BreakGlass `yaml:"breakglass"`
	Analyst       Analyst
	Canary        Canary
	// Devices names machines inside the network. Marking one critical means
	// afw will not cut it off without an explicit second confirmation.
	Devices       []DeviceLabel `yaml:"devices"`
	Lock          Lock          `yaml:"lock"`
	UI            UI            `yaml:"ui"`
	Feeds         []Feed
	Crosstalk     Crosstalk
	Log           Log
	NFT           NFT
	ControlSocket string `yaml:"control_socket"`
	StateDir      string `yaml:"state_dir"`
	protected     []netip.Prefix
	internal      []netip.Prefix
	lockAllow     []netip.Prefix
}

// DeviceLabel identifies a device by hardware address (preferred: it
// survives a change of IP) or by address.
type DeviceLabel struct {
	Name     string `yaml:"name"`
	MAC      string `yaml:"mac"`
	Addr     string `yaml:"addr"`
	Critical bool   `yaml:"critical"`
}

// Lock configures port locks. Which ports are locked is decided at run time
// (`afw lock`), because each lock has to prove itself on trial first.
type Lock struct {
	// Allow lists outside addresses that may still reach locked ports. The
	// internal ranges and the protected list are always allowed.
	Allow []string `yaml:"allow"`
	// Trial is how long a new lock lasts unless it is confirmed.
	Trial Duration `yaml:"trial"`
}

type Heuristics struct {
	Window          Duration `yaml:"window"`
	LongWindow      Duration `yaml:"long_window"`
	HandshakeWait   Duration `yaml:"handshake_wait"`
	ShortSession    Duration `yaml:"short_session"`
	RateWarn        float64  `yaml:"rate_warn"`
	RateHigh        float64  `yaml:"rate_high"`
	PortsWarn       int      `yaml:"ports_warn"`
	PortsHigh       int      `yaml:"ports_high"`
	PortsLongHigh   int      `yaml:"ports_long_high"`
	HostsWarn       int      `yaml:"hosts_warn"`
	HostsHigh       int      `yaml:"hosts_high"`
	FailMin         int      `yaml:"handshake_fail_min"`
	ShortWarn       int      `yaml:"short_sessions_warn"`
	ShortHigh       int      `yaml:"short_sessions_high"`
	AggregateFactor float64  `yaml:"aggregate_factor"`
}

type Policy struct {
	Observe       float64  `yaml:"observe"`
	Throttle      float64  `yaml:"throttle"`
	Drop          float64  `yaml:"drop"`
	ThrottleRate  string   `yaml:"throttle_rate"`
	BaseTTL       Duration `yaml:"base_ttl"`
	MaxTTL        Duration `yaml:"max_ttl"`
	TTLMultiplier float64  `yaml:"ttl_multiplier"`
	MinPrefix4    int      `yaml:"min_prefix_v4"`
	MinPrefix6    int      `yaml:"min_prefix_v6"`
}

type Budget struct {
	PerMinute int `yaml:"per_minute"`
	MaxActive int `yaml:"max_active"`
}

// BreakGlass controls the emergency posture: under a flood that hurts the
// service, known-good sources keep full access and newcomers share a capped lane.
type BreakGlass struct {
	Auto          bool     `yaml:"auto"`
	MinRate       float64  `yaml:"min_rate"`
	Surge         float64  `yaml:"surge"`
	AbsRate       float64  `yaml:"abs_rate"`
	FailRatio     float64  `yaml:"fail_ratio"`
	Hold          Duration `yaml:"hold"`
	ManualHold    Duration `yaml:"manual_hold"`
	NewcomerRate  int      `yaml:"newcomer_rate"`
	PerSourceRate string   `yaml:"per_source_rate"`
	Sensitivity   float64  `yaml:"sensitivity"`
	BudgetFactor  float64  `yaml:"budget_factor"`
}

// Canary configures decoy ports: ports nothing on this machine serves. Any
// completed connection to one is proven evidence of probing, and the
// connection is tarpitted. Off unless ports are listed.
type Canary struct {
	Ports    []uint16 `yaml:"ports"`
	Listen   string   `yaml:"listen"`
	Hold     Duration `yaml:"hold"`
	MaxConns int      `yaml:"max_connections"`
}

// UI is the built-in web interface. Off unless listen is set. Actions
// (unblock, mode, panic) are only offered over loopback; a LAN address must
// be read-only, because the page is served without encryption.
type UI struct {
	Listen   string `yaml:"listen"`
	ReadOnly bool   `yaml:"read_only"`
}

// Analyst rations model attention (the slow tier) so that escalation floods
// cannot run up token costs. Humans are never rationed.
type Analyst struct {
	PerHour        int      `yaml:"per_hour"`
	PerDay         int      `yaml:"per_day"`
	IncidentWindow Duration `yaml:"incident_window"`
	// Socket is the adviser's only door into afw: it can read redacted
	// briefings and submit proposals, nothing else. Empty turns it off.
	Socket string `yaml:"socket"`
	// Provider labels whoever answers on that socket (a model, local or remote).
	Provider string `yaml:"provider"`
	// Trust scales the adviser's confidence. Its evidence always counts as
	// unproven, so whatever the value it can slow a source but never block one.
	Trust            float64 `yaml:"trust"`
	ProposalsPerHour int     `yaml:"proposals_per_hour"`
}

type Feed struct {
	Name   string `yaml:"name"`
	URL    string `yaml:"url"`
	Format string `yaml:"format"`
	// Action is drop, throttle, observe (adds to the fast-tier score) or
	// benign (known research scanners: never escalated).
	Action string `yaml:"action"`
	// Direction is in (source of inbound traffic), out (destination of
	// outbound traffic) or both. Lists built from attack reports contain CDN
	// and cloud addresses, so they must stay inbound-only.
	Direction string   `yaml:"direction"`
	MinScore  int      `yaml:"min_score"`
	Refresh   Duration `yaml:"refresh"`
	Weight    float64  `yaml:"weight"`
	// MaxChange rejects a refresh that changes more than this fraction of
	// entries at once, a guard against a poisoned or broken upstream.
	MaxChange float64 `yaml:"max_change"`
	// StaleAfter flags the feed in `afw status` once its contents have not
	// changed for this long (default 168h): the upstream may have stopped.
	StaleAfter Duration `yaml:"stale_after"`
}

var urlDate = regexp.MustCompile(`\{date(?:-([0-9]{1,4})d)?\}`)

// URLAt fills in the date placeholders of a feed URL: {date} is today and
// {date-30d} thirty days ago, both UTC and YYYY-MM-DD. Some feeds return
// only a short window unless asked for a longer one.
func (f Feed) URLAt(now time.Time) string {
	return urlDate.ReplaceAllStringFunc(f.URL, func(m string) string {
		days := 0
		if sub := urlDate.FindStringSubmatch(m); sub[1] != "" {
			days, _ = strconv.Atoi(sub[1])
		}
		return now.UTC().AddDate(0, 0, -days).Format("2006-01-02")
	})
}

type Crosstalk struct {
	Listen    string   `yaml:"listen"`
	Peers     []Peer   `yaml:"peers"`
	KeyFile   string   `yaml:"key_file"`
	MaxSkew   Duration `yaml:"max_skew"`
	MaxTTL    Duration `yaml:"max_ttl"`
	PerMinute int      `yaml:"per_minute"`
}

type Peer struct {
	Node  string  `yaml:"node"`
	URL   string  `yaml:"url"`
	Trust float64 `yaml:"trust"`
	// KeyFile is the key this node and that peer share, and no one else.
	// Without it the peer uses crosstalk.key_file, which every node holds.
	KeyFile string `yaml:"key_file"`
}

type Log struct {
	Path         string `yaml:"path"`
	MaxMB        int    `yaml:"max_mb"`
	Keep         int    `yaml:"keep"`
	Observations string `yaml:"observations"`
}

type NFT struct {
	Binary   string `yaml:"binary"`
	Table    string `yaml:"table"`
	LogGroup uint16 `yaml:"log_group"`
	LogRate  int    `yaml:"log_rate"`
	OnExit   string `yaml:"on_exit"`
}

func Default() Config {
	return Config{
		Node:           hostname(),
		Role:           "host",
		Mode:           "shadow",
		Probation:      Duration(15 * time.Minute),
		InternalMax:    "observe",
		SensitivePorts: []uint16{21, 22, 23, 445, 1433, 2323, 3306, 3389, 5432, 5900, 6379, 8291, 9200, 27017},
		MaxSubjects:    32768,
		MaxGraphNodes:  40000,
		Heuristics: Heuristics{
			Window: Duration(10 * time.Second), LongWindow: Duration(10 * time.Minute),
			HandshakeWait: Duration(3 * time.Second), ShortSession: Duration(5 * time.Second),
			RateWarn: 5, RateHigh: 50,
			PortsWarn: 8, PortsHigh: 64, PortsLongHigh: 128,
			HostsWarn: 8, HostsHigh: 64,
			FailMin: 10, ShortWarn: 6, ShortHigh: 40,
			AggregateFactor: 4,
		},
		Policy: Policy{
			Observe: 0.35, Throttle: 0.6, Drop: 0.85, ThrottleRate: "5/second",
			BaseTTL: Duration(10 * time.Minute), MaxTTL: Duration(24 * time.Hour), TTLMultiplier: 4,
			MinPrefix4: 16, MinPrefix6: 32,
		},
		Budget: Budget{PerMinute: 60, MaxActive: 4096},
		BreakGlass: BreakGlass{Auto: true, MinRate: 100, Surge: 5, AbsRate: 2000, FailRatio: 0.6,
			Hold: Duration(10 * time.Minute), ManualHold: Duration(time.Hour), NewcomerRate: 200,
			PerSourceRate: "2/second", Sensitivity: 2, BudgetFactor: 4},
		Analyst: Analyst{PerHour: 10, PerDay: 50, IncidentWindow: Duration(30 * time.Minute),
			Provider: "analyst", Trust: 0.6, ProposalsPerHour: 30},
		Lock:          Lock{Trial: Duration(10 * time.Minute)},
		Crosstalk:     Crosstalk{MaxSkew: Duration(2 * time.Minute), MaxTTL: Duration(time.Hour), PerMinute: 120},
		Log:           Log{Path: "/var/log/afw/afw.jsonl", MaxMB: 50, Keep: 5, Observations: "evidence"},
		NFT:           NFT{Binary: "nft", Table: "afw", LogGroup: 7, LogRate: 1000, OnExit: "keep"},
		ControlSocket: "/run/afw/afw.sock",
		StateDir:      "/var/lib/afw",
	}
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "afw"
	}
	return h
}

// Load reads a YAML file over the defaults. An empty path gives defaults.
func Load(path string) (Config, error) {
	c := Default()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return c, err
		}
		dec := yaml.NewDecoder(bytesReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&c); err != nil && err.Error() != "EOF" {
			return c, fmt.Errorf("%s: %w", path, err)
		}
	}
	return c, c.Validate()
}

var (
	feedName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	nftRate  = regexp.MustCompile(`^[1-9][0-9]{0,8}/(second|minute|hour)$`)
	nftName  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,31}$`)
)

// nonFinite lists every float field holding NaN or an infinity. A NaN makes
// every comparison false, so it would slip past the range checks below and
// quietly switch rails off (a NaN max_change accepts any feed refresh).
func nonFinite(v reflect.Value, path string) []error {
	switch v.Kind() {
	case reflect.Float32, reflect.Float64:
		if f := v.Float(); math.IsNaN(f) || math.IsInf(f, 0) {
			return []error{fmt.Errorf("%s: %v is not a number afw can use", path, f)}
		}
	case reflect.Struct:
		var errs []error
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				errs = append(errs, nonFinite(v.Field(i), path+"."+v.Type().Field(i).Name)...)
			}
		}
		return errs
	case reflect.Slice:
		var errs []error
		for i := 0; i < v.Len(); i++ {
			errs = append(errs, nonFinite(v.Index(i), fmt.Sprintf("%s[%d]", path, i))...)
		}
		return errs
	}
	return nil
}

func (c *Config) Validate() error {
	errs := nonFinite(reflect.ValueOf(*c), "config")
	if c.Role != "host" && c.Role != "gateway" {
		errs = append(errs, fmt.Errorf("role %q: want host or gateway", c.Role))
	}
	if c.Mode != "shadow" && c.Mode != "enforce" {
		errs = append(errs, fmt.Errorf("mode %q: want shadow or enforce", c.Mode))
	}
	switch c.InternalMax {
	case "observe", "throttle", "drop":
	default:
		errs = append(errs, fmt.Errorf("internal_max_action %q", c.InternalMax))
	}
	p := c.Policy
	if !(0 < p.Observe && p.Observe < p.Throttle && p.Throttle < p.Drop && p.Drop <= 1) {
		errs = append(errs, errors.New("policy thresholds must satisfy 0 < observe < throttle < drop <= 1"))
	}
	if !(p.TTLMultiplier >= 1) {
		errs = append(errs, errors.New("policy ttl_multiplier must be at least 1: repeat offences never get shorter blocks"))
	}
	if !nftRate.MatchString(p.ThrottleRate) || !nftRate.MatchString(c.BreakGlass.PerSourceRate) {
		errs = append(errs, errors.New("throttle_rate and breakglass per_source_rate look like 5/second (per second, minute or hour)"))
	}
	if h := c.Heuristics; h.Window <= 0 || h.LongWindow < h.Window || h.HandshakeWait <= 0 || h.ShortSession <= 0 {
		errs = append(errs, errors.New("heuristics: need window > 0, long_window >= window, handshake_wait > 0 and short_session > 0"))
	}
	if h := c.Heuristics; h.RateWarn <= 0 || h.RateHigh < h.RateWarn || h.AggregateFactor < 1 {
		errs = append(errs, errors.New("heuristics: need 0 < rate_warn <= rate_high and aggregate_factor >= 1"))
	}
	if p.BaseTTL <= 0 || p.MaxTTL < p.BaseTTL {
		errs = append(errs, errors.New("policy ttl: need 0 < base_ttl <= max_ttl"))
	}
	if p.MaxTTL.D() > 7*24*time.Hour {
		errs = append(errs, errors.New("policy max_ttl over 7d: long blocks belong to a reviewed policy, not an agent"))
	}
	if p.MinPrefix4 < 8 || p.MinPrefix6 < 16 {
		errs = append(errs, errors.New("min_prefix too wide"))
	}
	if c.Budget.PerMinute <= 0 || c.Budget.MaxActive <= 0 || c.Budget.PerMinute > 100000 || c.Budget.MaxActive > 1<<20 {
		errs = append(errs, errors.New("budget must be positive, per_minute at most 100000 and max_active at most 1048576"))
	}
	if b := c.BreakGlass; b.MinRate <= 0 || b.Surge < 1.5 || b.AbsRate <= b.MinRate || b.FailRatio <= 0 || b.FailRatio > 1 ||
		b.Hold <= 0 || b.NewcomerRate <= 0 || b.Sensitivity < 1 || b.BudgetFactor < 1 || b.BudgetFactor > 20 {
		errs = append(errs, errors.New("breakglass: need min_rate > 0, surge >= 1.5, abs_rate > min_rate, 0 < fail_ratio <= 1, hold > 0, newcomer_rate > 0, sensitivity >= 1, 1 <= budget_factor <= 20"))
	}
	if c.Analyst.PerHour < 0 || c.Analyst.PerDay < c.Analyst.PerHour || c.Analyst.IncidentWindow <= 0 {
		errs = append(errs, errors.New("analyst: need 0 <= per_hour <= per_day and incident_window > 0"))
	}
	if a := c.Analyst; a.Trust < 0 || a.Trust > 1 || a.ProposalsPerHour < 0 || a.Provider == "" {
		errs = append(errs, errors.New("analyst: need 0 <= trust <= 1, proposals_per_hour >= 0 and a provider label"))
	}
	if c.Analyst.Socket != "" && c.Analyst.Socket == c.ControlSocket {
		errs = append(errs, errors.New("analyst: the adviser socket must not be the admin control socket"))
	}
	if c.UI.Listen != "" {
		host, _, err := net.SplitHostPort(c.UI.Listen)
		ip, perr := netip.ParseAddr(host)
		switch {
		case err != nil || (perr != nil && host != "localhost"):
			errs = append(errs, fmt.Errorf("ui: listen %q must be address:port", c.UI.Listen))
		case host != "localhost" && !ip.IsLoopback() && !c.UI.ReadOnly:
			errs = append(errs, errors.New("ui: actions are only offered on 127.0.0.1. To view from another device use an SSH tunnel, or set read_only: true"))
		}
	}
	if c.Canary.Hold < 0 || c.Canary.Hold.D() > 5*time.Minute || c.Canary.MaxConns < 0 || c.Canary.MaxConns > 4096 {
		errs = append(errs, errors.New("canary: need 0 <= hold <= 5m and 0 <= max_connections <= 4096"))
	}
	for _, cp := range c.Canary.Ports {
		for _, sp := range c.ServicePorts {
			if cp == sp {
				errs = append(errs, fmt.Errorf("canary: port %d is listed as a service port; a decoy must be a port nothing uses", cp))
			}
		}
		if cp == 0 {
			errs = append(errs, errors.New("canary: port 0 is not valid"))
		}
	}
	if c.Lock.Trial.D() < time.Minute || c.Lock.Trial.D() > time.Hour {
		errs = append(errs, errors.New("lock: trial must be between 1m and 1h"))
	}
	for _, dv := range c.Devices {
		_, merr := net.ParseMAC(dv.MAC)
		_, aerr := netip.ParseAddr(dv.Addr)
		if dv.Name == "" || (dv.MAC == "") == (dv.Addr == "") || dv.MAC != "" && merr != nil || dv.Addr != "" && aerr != nil {
			errs = append(errs, fmt.Errorf("device %q: needs a name and either mac or addr", dv.Name))
		}
	}
	if c.MaxGraphNodes < 1000 || c.MaxGraphNodes > 2000000 {
		errs = append(errs, errors.New("max_graph_nodes must be between 1000 and 2000000"))
	}
	if c.MaxSubjects < 128 || c.MaxSubjects > 1<<22 {
		errs = append(errs, errors.New("max_subjects must be between 128 and 4194304"))
	}
	if c.Log.Path != "" && c.Log.Path != "-" && (c.Log.MaxMB < 1 || c.Log.MaxMB > 1<<20) {
		errs = append(errs, errors.New("log: max_mb must be between 1 and 1048576, or the journal could fill the disk"))
	}
	if !nftName.MatchString(c.NFT.Table) || c.NFT.LogRate < 1 || c.NFT.OnExit != "keep" && c.NFT.OnExit != "teardown" {
		errs = append(errs, errors.New("nft: need a table name of letters, digits and _, log_rate >= 1 and on_exit keep or teardown"))
	}
	names := map[string]bool{}
	for _, f := range c.Feeds {
		// The name keys the feed's state and its cache file, so it must be
		// unique (two feeds sharing a name would swap lists, a benign list
		// becoming a drop list) and safe as a file name.
		if !feedName.MatchString(f.Name) || names[f.Name] {
			errs = append(errs, fmt.Errorf("feed %q: names must be unique and use only letters, digits, '.', '_' and '-'", f.Name))
		}
		names[f.Name] = true
		if f.Weight < 0 || f.Weight > 1 || f.MaxChange < 0 || f.MaxChange > 1 || f.MinScore < 0 {
			errs = append(errs, fmt.Errorf("feed %s: need 0 <= weight <= 1, 0 <= max_change <= 1 and min_score >= 0", f.Name))
		}
		if f.Name == "" || f.URL == "" {
			errs = append(errs, errors.New("feed needs name and url"))
		}
		if u := f.URLAt(time.Time{}); strings.ContainsAny(u, "{}") {
			errs = append(errs, fmt.Errorf("feed %s: unknown placeholder in url; only {date} and {date-Nd} are filled in", f.Name))
		}
		if f.StaleAfter < 0 {
			errs = append(errs, fmt.Errorf("feed %s: stale_after must not be negative", f.Name))
		}
		switch f.Action {
		case "drop", "throttle", "observe", "benign":
		default:
			errs = append(errs, fmt.Errorf("feed %s: action %q, want drop, throttle, observe or benign", f.Name, f.Action))
		}
		switch f.Direction {
		case "", "in", "out", "both":
		default:
			errs = append(errs, fmt.Errorf("feed %s: direction %q, want in, out or both", f.Name, f.Direction))
		}
		if f.Action == "throttle" && f.Direction != "" && f.Direction != "in" {
			errs = append(errs, fmt.Errorf("feed %s: throttle only applies inbound", f.Name))
		}
	}
	for _, peer := range c.Crosstalk.Peers {
		if peer.Trust < 0 || peer.Trust > 1 {
			errs = append(errs, fmt.Errorf("peer %s trust out of [0,1]", peer.Node))
		}
	}
	for _, peer := range c.Crosstalk.Peers {
		if peer.KeyFile == "" && c.Crosstalk.KeyFile == "" {
			errs = append(errs, fmt.Errorf("crosstalk peer %s needs a key_file (its own, or crosstalk.key_file)", peer.Node))
		}
	}
	if x := c.Crosstalk; len(x.Peers) > 0 && (x.PerMinute < 1 || x.MaxSkew <= 0 || x.MaxTTL <= 0 || x.MaxTTL.D() > 24*time.Hour) {
		errs = append(errs, errors.New("crosstalk: need per_minute >= 1, max_skew > 0 and 0 < max_ttl <= 24h; zero would switch the limit off"))
	}
	var err error
	if c.protected, err = parseList(c.Protected); err != nil {
		errs = append(errs, fmt.Errorf("protected: %w", err))
	}
	internal := c.Internal
	if len(internal) == 0 {
		for _, p := range netx.Private {
			internal = append(internal, p.String())
		}
	}
	if c.internal, err = parseList(internal); err != nil {
		errs = append(errs, fmt.Errorf("internal: %w", err))
	}
	if c.lockAllow, err = parseList(c.Lock.Allow); err != nil {
		errs = append(errs, fmt.Errorf("lock.allow: %w", err))
	}
	return errors.Join(errs...)
}

// LockAllow is the configured list of outside addresses locked ports still answer.
func (c *Config) LockAllow() []netip.Prefix { return c.lockAllow }

func parseList(ss []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range ss {
		p, err := netx.ParsePrefixOrAddr(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func (c *Config) ProtectedPrefixes() []netip.Prefix { return c.protected }
func (c *Config) InternalPrefixes() []netip.Prefix  { return c.internal }

// AddProtected appends auto-detected protected subjects.
func (c *Config) AddProtected(ps ...netip.Prefix) { c.protected = append(c.protected, ps...) }

func (c *Config) AutoProtectEnabled() bool { return c.AutoProtect == nil || *c.AutoProtect }
