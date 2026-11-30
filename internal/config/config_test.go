package config

import (
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func load(t *testing.T, yaml string) (Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "afw.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

func TestExampleConfigLoads(t *testing.T) {
	if _, err := Load("../../configs/afw.example.yaml"); err != nil {
		t.Fatal(err)
	}
}

// Values that are out of range, duplicated or not numbers at all must be
// refused at load, not discovered later as a rail that quietly stopped working.
func TestOutOfRangeConfigIsRefused(t *testing.T) {
	for name, yaml := range map[string]string{
		"nan threshold":             "policy: {drop: .nan}",
		"nan budget factor":         "breakglass: {budget_factor: .nan}",
		"nan peer trust":            "crosstalk: {key_file: k, peers: [{node: a, url: 'http://a', trust: .nan}]}",
		"nan max change":            "feeds: [{name: a, url: 'file:///x', action: drop, max_change: .nan}]",
		"inf adviser trust":         "analyst: {trust: .inf}",
		"negative ttl multiplier":   "policy: {ttl_multiplier: -4}",
		"shrinking ttl multiplier":  "policy: {ttl_multiplier: 0.5}",
		"zero window":               "heuristics: {window: 0s}",
		"negative handshake wait":   "heuristics: {handshake_wait: -1s}",
		"journal never rotates":     "log: {max_mb: 0}",
		"negative journal size":     "log: {max_mb: -5}",
		"journal size overflows":    "log: {max_mb: 9007199254740993}",
		"duplicate feed names":      "feeds: [{name: a, url: 'file:///x', action: drop}, {name: a, url: 'file:///y', action: benign}]",
		"feed name escapes":         "feeds: [{name: ../../etc/cron.d/x, url: 'file:///x', action: drop}]",
		"feed weight":               "feeds: [{name: a, url: 'file:///x', action: observe, weight: 7}]",
		"peer rate limit off":       "crosstalk: {key_file: k, per_minute: 0, peers: [{node: a, url: 'http://a', trust: 1}]}",
		"peer skew off":             "crosstalk: {key_file: k, max_skew: -1s, peers: [{node: a, url: 'http://a', trust: 1}]}",
		"peer ttl uncapped":         "crosstalk: {key_file: k, max_ttl: 0s, peers: [{node: a, url: 'http://a', trust: 1}]}",
		"rate injection":            "policy: {throttle_rate: '5/second } ; flush ruleset ; #'}",
		"table injection":           "nft: {table: 'afw; flush ruleset'}",
		"zero log rate":             "nft: {log_rate: 0}",
		"huge subjects":             "max_subjects: 4611686018427387904",
		"duplicate key":             "mode: shadow\nmode: enforce",
		"negative port":             "sensitive_ports: [-22]",
		"mapped protected too wide": "protected: ['::ffff:1.1.1.1/8']",
	} {
		if _, err := load(t, yaml); err == nil {
			t.Errorf("%s: accepted %q", name, yaml)
		}
	}
}

// Whatever YAML afw is given, Load never panics, and a config it accepts
// keeps every rail meaningful.
func FuzzLoad(f *testing.F) {
	if b, err := os.ReadFile("../../configs/afw.example.yaml"); err == nil {
		f.Add(string(b))
	}
	for _, s := range []string{"policy: {drop: .nan}", "log: {max_mb: 0}", "feeds: [{name: a, url: u, action: drop}, {name: a, url: v, action: drop}]",
		"protected: ['::ffff:1.1.1.1/8', 1.1.1.1]", "heuristics: {window: -1s}", "budget: {per_minute: 9223372036854775807}", "crosstalk: {peers: [{node: a}], key_file: k}"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, yaml string) {
		c, err := load(t, yaml)
		if err != nil {
			return
		}
		if errs := nonFinite(reflect.ValueOf(c), "c"); len(errs) > 0 {
			t.Fatalf("accepted %v", errs)
		}
		p := c.Policy
		if !(0 < p.Observe && p.Observe < p.Throttle && p.Throttle < p.Drop && p.Drop <= 1) || p.TTLMultiplier < 1 || p.BaseTTL <= 0 || p.MaxTTL < p.BaseTTL {
			t.Fatalf("policy accepted: %+v", p)
		}
		if h := c.Heuristics; h.Window <= 0 || h.HandshakeWait <= 0 {
			t.Fatalf("heuristics accepted: %+v", h)
		}
		if c.Log.Path != "" && c.Log.Path != "-" && c.Log.MaxMB < 1 {
			t.Fatalf("journal without rotation accepted: %+v", c.Log)
		}
		seen := map[string]bool{}
		for _, fd := range c.Feeds {
			if seen[fd.Name] || strings.ContainsAny(fd.Name, "/\\") || fd.Name == "" || fd.Name[0] == '.' {
				t.Fatalf("feed name %q accepted", fd.Name)
			}
			seen[fd.Name] = true
		}
		for _, pr := range append(c.ProtectedPrefixes(), c.InternalPrefixes()...) {
			if !pr.IsValid() || pr.Addr().Is4In6() || pr != pr.Masked() {
				t.Fatalf("prefix %v accepted", pr)
			}
		}
		for _, peer := range c.Crosstalk.Peers {
			if !(peer.Trust >= 0 && peer.Trust <= 1) || c.Crosstalk.PerMinute < 1 {
				t.Fatalf("crosstalk accepted: %+v", c.Crosstalk)
			}
		}
		if c.Budget.PerMinute < 1 || c.Budget.MaxActive < 1 || float64(c.Budget.MaxActive)*c.BreakGlass.BudgetFactor > math.MaxInt32 {
			t.Fatalf("budget accepted: %+v x%v", c.Budget, c.BreakGlass.BudgetFactor)
		}
	})
}
