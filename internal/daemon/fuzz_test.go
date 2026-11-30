package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/afp"
	"github.com/Xipzer/agentic-firewall/internal/canary"
	"github.com/Xipzer/agentic-firewall/internal/config"
	"github.com/Xipzer/agentic-firewall/internal/crosstalk"
	"github.com/Xipzer/agentic-firewall/internal/enforce"
	"github.com/Xipzer/agentic-firewall/internal/fast"
	"github.com/Xipzer/agentic-firewall/internal/netx"
)

var fuzzSources = []string{"103.77.1.9", "45.9.20.7", "1.1.1.1", "192.168.1.50", "::ffff:1.1.1.1", "2a01:4f8::7", "10.1.2.3", "fd00::5", "8.8.8.8"}

// checkRails asserts what must hold whatever happened: nothing protected or
// internal is restricted, nothing is wider than policy or longer than its
// cap, and afw never puts a device on hold by itself.
func checkRails(t *testing.T, r *rig, ownerHolds bool) {
	t.Helper()
	for p, e := range r.mem.Entries {
		switch {
		case !p.IsValid() || p != p.Masked() || p.Addr().Is4In6():
			t.Fatalf("enforcer holds an unusable prefix %v", p)
		case netx.Overlaps(p, r.d.Guard.Protected()):
			t.Fatalf("%s on %v, which overlaps a protected subject", e.Action, p)
		case netx.Overlaps(p, r.d.internal):
			t.Fatalf("%s on internal %v", e.Action, p)
		case p.Addr().Is4() && p.Bits() < r.d.Cfg.Policy.MinPrefix4 || p.Addr().Is6() && p.Bits() < r.d.Cfg.Policy.MinPrefix6:
			t.Fatalf("%s on %v, wider than policy", e.Action, p)
		case e.TTL <= 0 || e.TTL > r.d.Cfg.Policy.MaxTTL.D():
			t.Fatalf("%s on %v for %v", e.Action, p, e.TTL)
		}
	}
	if !ownerHolds && (len(r.mem.Holds.Quarantine) > 0 || len(r.mem.Holds.Contain) > 0) {
		t.Fatalf("devices held without the owner: %+v", r.mem.Holds)
	}
}

// Drive a whole daemon with arbitrary traffic, peer verdicts, adviser
// answers, operator commands and clock steps.
func FuzzDaemonRails(f *testing.F) {
	f.Add([]byte{0, 0, 22, 1, 0, 0, 22, 1, 1, 2, 0, 0, 2, 0, 0, 0, 4, 200, 0, 0}, "1.1.1.0/24", `{"subject":"103.77.1.9","action":"drop","confidence":1,"reason":"x"}`)
	f.Add([]byte{1, 3, 1, 0, 1, 4, 1, 0, 5, 2, 9, 0, 3, 0, 0, 0}, "::ffff:1.1.1.1/8", `{"subject":"0.0.0.0/0","action":"allow"}`)
	f.Add([]byte{5, 0, 9, 0, 6, 3, 0, 0, 4, 255, 1, 0, 0, 1, 22, 2}, "192.168.1.50", "NaNd")
	f.Fuzz(func(t *testing.T, ops []byte, s1, s2 string) {
		if len(ops) > 400 || len(s1) > 256 || len(s2) > 9000 {
			return
		}
		r, _ := newRig(t)
		ctx := context.Background()
		ownerHolds := false
		for i := 0; i+4 <= len(ops); i += 4 {
			op, a, b, c := ops[i], ops[i+1], ops[i+2], ops[i+3]
			src := netip.MustParseAddr(fuzzSources[int(a)%len(fuzzSources)])
			sp := netip.AddrPortFrom(src, 40000+uint16(b))
			dp := netip.MustParseAddrPort(fmt.Sprintf("192.168.1.2:%d", []int{22, 443, 3389, 80}[int(b)%4]))
			switch op % 7 {
			case 0:
				for k := 0; k <= int(c%16); k++ {
					at := r.clock.Add(time.Duration(k) * 300 * time.Millisecond)
					sp := netip.AddrPortFrom(src, 40000+uint16(k))
					r.ev(at, fast.KindNew, sp.String(), dp.String())
					if c%2 == 0 {
						r.ev(at.Add(40*time.Millisecond), fast.KindEstablished, sp.String(), dp.String())
					}
					r.ev(at.Add(time.Second), fast.KindEnd, sp.String(), dp.String())
				}
			case 1:
				subj := s1
				if a%2 == 0 {
					subj = src.String()
				}
				kind := []afp.SubjectKind{afp.SubjectHost, afp.SubjectPrefix}[b%2]
				act := []afp.Action{afp.ActionDrop, afp.ActionThrottle, afp.ActionAllow, afp.ActionObserve}[c%4]
				v := &afp.Verdict{Envelope: afp.NewEnvelope(afp.TypeVerdict, afp.Source{Tier: afp.TierFast, Agent: "h", Node: "pc"}),
					Subject: afp.Subject{Kind: kind, Value: subj}, Action: act, Confidence: float64(b) / 255, TTL: []string{"6h", "10m", s2, "1e10d"}[c%4], Reason: "x", Hops: 1}
				if v.Validate() == nil {
					r.d.peer(crosstalk.Received{Verdict: v, Peer: config.Peer{Node: "pc", Trust: 0.95}})
				}
			case 2:
				r.d.Propose(ctx, []byte(s2))
			case 3:
				subj := s1
				if a%2 == 0 {
					subj = src.String()
				}
				_, _ = r.d.Unblock(ctx, subj, time.Duration(b)*time.Minute)
			case 4:
				r.clock = r.clock.Add(time.Duration(int8(a)) * time.Hour)
			case 5:
				r.d.onCanary(canary.Hit{Time: r.clock, Src: sp, Dst: netip.AddrPortFrom(netip.MustParseAddr("192.168.1.2"), 2222)})
			case 6:
				do := []string{"quarantine", "contain", "release", "trust"}[b%4]
				if _, err := r.d.DeviceAction(ctx, src.String(), do, c%2 == 0); err == nil && (do == "quarantine" || do == "contain") {
					ownerHolds = true
				}
			}
			r.step(r.clock.Add(time.Second))
			checkRails(t, r, ownerHolds)
		}
	})
}

type brokenNFT struct{ *enforce.Memory }

var errNFT = errors.New("nft: exit status 1: Error: Could not process rule: No such file or directory")

func (*brokenNFT) Apply(context.Context, []enforce.Entry) error                { return errNFT }
func (*brokenNFT) Remove(context.Context, []netip.Prefix) error                { return errNFT }
func (*brokenNFT) ReplaceReputation(context.Context, enforce.Reputation) error { return errNFT }
func (*brokenNFT) SetProtected(context.Context, []netip.Prefix) error          { return errNFT }
func (*brokenNFT) SetTrusted(context.Context, []netip.Prefix) error            { return errNFT }
func (*brokenNFT) BreakGlass(context.Context, *enforce.BreakGlassSpec) error   { return errNFT }
func (*brokenNFT) SetDeviceHolds(context.Context, enforce.DeviceHolds) error   { return errNFT }
func (*brokenNFT) SetPortLocks(context.Context, enforce.PortLocks) error       { return errNFT }
func (*brokenNFT) Stats(context.Context) (map[string]uint64, error)            { return nil, errNFT }

// nft failing on every call (table deleted under afw, binary replaced,
// kernel module gone): afw keeps deciding and recording, reports the
// failure, and never crashes or hangs.
func TestBrokenNFTIsSurvived(t *testing.T) {
	r, journal := newRig(t)
	r.d.Enforcer = &brokenNFT{Memory: enforce.NewMemory(nil)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go r.d.applier(ctx)
	r.bruteForce("103.77.1.9")
	r.d.tick(ctx, r.clock)
	if !strings.Contains(journal(), `"action":"drop"`) {
		t.Fatal("decisions stopped when the enforcer failed")
	}
	if st := r.d.Status(ctx); st.EnforcerErr == "" {
		t.Fatal("the enforcer failure is not reported in status")
	}
	if _, err := r.d.Unblock(ctx, "103.77.1.9", time.Minute); err == nil {
		t.Fatal("an unblock the kernel refused was reported as done")
	}
}

// Without nft at all, afw refuses to start instead of running half-armed,
// and installs nothing: the network stays as it was.
func TestMissingNFTFailsOpenAtStart(t *testing.T) {
	cfg := config.Default()
	cfg.Mode, cfg.Probation, cfg.StateDir, cfg.Log.Path = "enforce", 0, t.TempDir(), "-"
	cfg.NFT.Binary = "/nonexistent/nft"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	d := New(cfg, quiet)
	d.discover = func() config.Discovered { return config.Discovered{} }
	d.TableFill = func() float64 { return 0 }
	d.Journal = nil
	if err := d.Init(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := d.Run(ctx)
	if err == nil || !strings.Contains(err.Error(), "install ruleset") {
		t.Fatalf("Run without nft: %v", err)
	}
	if ctx.Err() != nil {
		t.Fatal("Run hung without nft")
	}
}

// Whatever reaches the control socket, the admin API never panics, and
// nothing it does can restrict a protected or internal subject.
func FuzzControl(f *testing.F) {
	for _, s := range []string{"/unblock?subject=::ffff:1.1.1.1/8&grace=NaNd", "/unblock?subject=0.0.0.0/0&grace=1e10d", "/graph?q=103.77.1.9&pack=1",
		"/device?q=192.168.1.50&do=quarantine&force=1", "/lock?port=22&do=lock&allow=0.0.0.0/0&from=fe80::1%25eth0", "/lock?port=99999&do=keep",
		"/mode?m=enforce", "/breakglass?state=on", "/coverage", "/status", "/doors", "/devices", "/lock?port=22&do=intended"} {
		f.Add(uint8(0), s)
		f.Add(uint8(1), s)
	}
	f.Fuzz(func(t *testing.T, method uint8, target string) {
		if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "/panic") || strings.ContainsAny(target, " \r\n#") {
			return
		}
		r, _ := newRig(t)
		r.bruteForce("103.77.1.9")
		h := r.d.controlHandler(nil)
		req, err := http.NewRequest([]string{"GET", "POST"}[method%2], target, nil)
		if err != nil {
			return
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		r.step(r.clock.Add(2 * time.Second))
		checkRails(t, r, true)
	})
}
