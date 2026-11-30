//go:build lab && linux

// Lab tests run against a real kernel inside a throwaway network namespace:
//
//	lab/run.sh
//
// They need CAP_NET_ADMIN in the namespace (unshare -rn gives it without
// sudo) and AFW_NFT pointing at an nft binary.
package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/afp"
	"github.com/Xipzer/agentic-firewall/internal/config"
	"github.com/Xipzer/agentic-firewall/internal/device"
	"github.com/Xipzer/agentic-firewall/internal/enforce"
	"github.com/Xipzer/agentic-firewall/internal/fast"
	"github.com/Xipzer/agentic-firewall/internal/sensor"
)

const (
	target    = "10.99.0.1"
	scanner   = "45.9.20.7"
	bruteSrc  = "103.77.1.9"
	protected = "1.1.1.1"
	bystander = "81.2.69.160"
)

// The device tests need a second machine with its own hardware address, so
// the test binary re-runs itself inside a second network namespace as that
// machine. AFW_LAB_PEER says what it should do there.
func TestMain(m *testing.M) {
	f := strings.Fields(os.Getenv("AFW_LAB_PEER"))
	if len(f) == 0 {
		os.Exit(m.Run())
	}
	switch f[0] {
	case "dial":
		if err := dial(f[1], f[2], 700*time.Millisecond); err != nil {
			os.Exit(1)
		}
	case "listen":
		ln, err := net.Listen("tcp", f[1])
		if err != nil {
			os.Exit(1)
		}
		fmt.Println("ready")
		for {
			if c, err := ln.Accept(); err == nil {
				c.Close()
			}
		}
	}
	os.Exit(0)
}

const (
	peerIP, peerMAC = "10.98.0.77", "02:00:00:00:00:77"
	gwIP, gwIP2     = "10.98.0.1", "10.98.0.2"
)

type labPeer struct {
	t   *testing.T
	pid string
}

// newPeer builds a second machine on a virtual cable: its own namespace,
// its own hardware address, one address on our network.
func newPeer(t *testing.T) *labPeer {
	t.Helper()
	hold := exec.Command("unshare", "-n", "sleep", "600")
	if err := hold.Start(); err != nil {
		t.Fatalf("second namespace: %v", err)
	}
	t.Cleanup(func() {
		_ = hold.Process.Kill()
		_, _ = hold.Process.Wait()
		_ = exec.Command("ip", "link", "del", "afwv0").Run()
	})
	p := &labPeer{t: t, pid: fmt.Sprint(hold.Process.Pid)}
	mine, _ := os.Readlink("/proc/self/ns/net")
	eventually(t, "second namespace to exist", 3*time.Second, func() bool {
		theirs, err := os.Readlink("/proc/" + p.pid + "/ns/net")
		return err == nil && theirs != mine
	})
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
	}
	_ = exec.Command("ip", "link", "del", "afwv0").Run()
	run("ip", "link", "add", "afwv0", "type", "veth", "peer", "name", "afwv1")
	run("ip", "link", "set", "afwv1", "netns", p.pid)
	run("ip", "addr", "add", gwIP+"/24", "dev", "afwv0")
	run("ip", "addr", "add", gwIP2+"/24", "dev", "afwv0")
	run("ip", "link", "set", "afwv0", "up")
	for _, a := range [][]string{{"link", "set", "lo", "up"}, {"link", "set", "afwv1", "address", peerMAC},
		{"addr", "add", peerIP + "/24", "dev", "afwv1"}, {"link", "set", "afwv1", "up"}} {
		run(append([]string{"nsenter", "-t", p.pid, "-n", "ip"}, a...)...)
	}
	return p
}

func (p *labPeer) cmd(what string) *exec.Cmd {
	c := exec.Command("nsenter", "-t", p.pid, "-n", os.Args[0])
	c.Env = append(os.Environ(), "AFW_LAB_PEER="+what)
	return c
}

// reaches reports whether the peer can open a connection to dst.
func (p *labPeer) reaches(dst string) bool { return p.cmd("dial "+peerIP+" "+dst).Run() == nil }

func (p *labPeer) listen(addr string) {
	c := p.cmd("listen " + addr)
	out, _ := c.StdoutPipe()
	if err := c.Start(); err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { _ = c.Process.Kill(); _, _ = c.Process.Wait() })
	if line, _ := bufio.NewReader(out).ReadString('\n'); !strings.Contains(line, "ready") {
		p.t.Fatalf("peer listener did not start: %q", line)
	}
}

func labSetup(t *testing.T) string {
	t.Helper()
	nft := os.Getenv("AFW_NFT")
	if nft == "" || os.Geteuid() != 0 {
		t.Skip("lab test: run lab/run.sh")
	}
	for _, args := range [][]string{{"link", "set", "lo", "up"}, {"addr", "add", target + "/32", "dev", "lo"},
		{"addr", "add", scanner + "/32", "dev", "lo"}, {"addr", "add", bruteSrc + "/32", "dev", "lo"},
		{"addr", "add", protected + "/32", "dev", "lo"}, {"addr", "add", bystander + "/32", "dev", "lo"}} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil && !strings.Contains(string(out), "File exists") && !strings.Contains(string(out), "already assigned") {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	return nft
}

// nftList lists a set. For a verdict set it lists the single-source set
// beside it too, so a test can ask "is this source dropped" in one place.
func nftList(t *testing.T, nft, set string) string {
	out, _ := exec.Command(nft, "list", "set", "inet", "afw", set).CombinedOutput()
	switch set {
	case "drop4", "drop6", "thr4", "thr6":
		hosts, _ := exec.Command(nft, "list", "set", "inet", "afw", set+"h").CombinedOutput()
		out = append(out, hosts...)
	}
	return string(out)
}

func dial(src, dst string, timeout time.Duration) error {
	d := net.Dialer{Timeout: timeout, LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
	c, err := d.Dial("tcp", dst)
	if err == nil {
		c.Close()
	}
	return err
}

// listen accepts connections and closes them quickly, like a login prompt rejecting a guess.
func listen(t *testing.T, addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { time.Sleep(100 * time.Millisecond); c.Close() }()
		}
	}()
}

func eventually(t *testing.T, what string, within time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func TestLabEnforcerPrimitives(t *testing.T) {
	nft := labSetup(t)
	n := enforce.NewNFT(nft, "afw", 7, 1000, "5/second")
	ctx := context.Background()
	prot := []netip.Prefix{netip.MustParsePrefix(protected + "/32")}
	if err := n.Setup(ctx, prot, false); err != nil {
		t.Fatal(err)
	}
	defer n.Teardown(ctx)
	host := netip.MustParsePrefix(scanner + "/32")
	if err := n.Apply(ctx, []enforce.Entry{{Prefix: host, Action: afp.ActionDrop, TTL: time.Hour}}); err != nil {
		t.Fatal(err)
	}
	if err := n.Apply(ctx, []enforce.Entry{{Prefix: netip.MustParsePrefix("45.9.20.0/24"), Action: afp.ActionDrop, TTL: time.Hour}}); err != nil {
		t.Fatalf("wider entry over narrower: %v", err)
	}
	if err := n.Apply(ctx, []enforce.Entry{{Prefix: netip.MustParsePrefix("45.9.20.0/24"), Action: afp.ActionDrop, TTL: 2 * time.Hour}}); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	// The host keeps its own entry beside the range around it.
	if s := nftList(t, nft, "drop4"); !strings.Contains(s, "45.9.20.0/24") || !strings.Contains(s, scanner) {
		t.Fatalf("drop4:\n%s", s)
	}
	// Restart keeps live entries.
	if err := n.Setup(ctx, prot, false); err != nil {
		t.Fatal(err)
	}
	if s := nftList(t, nft, "drop4"); !strings.Contains(s, "45.9.20.0/24") {
		t.Fatalf("entries lost across restart:\n%s", s)
	}
	// Short entries expire in the kernel on their own.
	if err := n.Apply(ctx, []enforce.Entry{{Prefix: netip.MustParsePrefix("5.6.7.8/32"), Action: afp.ActionThrottle, TTL: time.Second}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2500 * time.Millisecond)
	if s := nftList(t, nft, "thr4"); strings.Contains(s, "5.6.7.8") {
		t.Fatalf("entry did not expire:\n%s", s)
	}
	// Apply after a kernel-side expiry must resync, not fail.
	if err := n.Apply(ctx, []enforce.Entry{{Prefix: netip.MustParsePrefix("5.6.7.8/32"), Action: afp.ActionThrottle, TTL: time.Minute}}); err != nil {
		t.Fatalf("apply after expiry: %v", err)
	}
	if err := n.ReplaceReputation(ctx, enforce.Reputation{DropIn: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/24"), netip.MustParsePrefix("2a06:1280::/29")}}); err != nil {
		t.Fatal(err)
	}
	if err := n.Remove(ctx, []netip.Prefix{netip.MustParsePrefix("45.9.20.0/24"), host}); err != nil {
		t.Fatal(err)
	}
	if s := nftList(t, nft, "drop4"); strings.Contains(s, "45.9.20") {
		t.Fatalf("remove failed:\n%s", s)
	}
	st, err := n.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st["drop_verdict_packets"]; !ok {
		t.Fatalf("stats: %v", st)
	}
}

type labDaemon struct {
	d       *Daemon
	cancel  func()
	journal string
	done    chan error
}

func startLab(t *testing.T, nft, mode string, mutate ...func(*config.Config)) *labDaemon {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Node, cfg.Mode, cfg.Probation = "lab", mode, 0
	f := false
	cfg.AutoProtect = &f
	cfg.Protected = []string{protected}
	cfg.StateDir = dir
	cfg.ControlSocket = filepath.Join(dir, "afw.sock")
	cfg.Log.Path = filepath.Join(dir, "afw.jsonl")
	cfg.NFT.Binary = nft
	cfg.NFT.OnExit = "teardown"
	for _, m := range mutate {
		m(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	d := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	d.discover = func() config.Discovered {
		return config.Discovered{Self: []netip.Prefix{netip.MustParsePrefix(target + "/32")}}
	}
	if err := d.Init(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var c sensor.Counters
	go func() { _ = sensor.RunNFLOG(ctx, cfg.NFT.LogGroup, d.Events, &c) }()
	go func() { _ = sensor.RunConntrack(ctx, d.Events, &c) }()
	go func() { _ = d.ServeControl(ctx, cfg.ControlSocket, cancel) }()
	ld := &labDaemon{d: d, cancel: cancel, journal: cfg.Log.Path, done: make(chan error, 1)}
	go func() { ld.done <- d.Run(ctx) }()
	time.Sleep(300 * time.Millisecond)
	t.Cleanup(func() {
		cancel()
		<-ld.done
		if t.Failed() {
			b, _ := os.ReadFile(ld.journal)
			t.Logf("journal:\n%s\nsensors: nflog=%d conntrack=%d overflow=%d", b, c.Packets.Load(), c.Conntrack.Load(), c.Overflow.Load())
		}
	})
	return ld
}

func (l *labDaemon) verdicts(t *testing.T) []afp.Verdict {
	l.d.Journal.Flush()
	f, err := os.Open(l.journal)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []afp.Verdict
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 1<<20), 1<<20)
	for s.Scan() {
		var v afp.Verdict
		if json.Unmarshal(s.Bytes(), &v) == nil && v.Type == afp.TypeVerdict {
			out = append(out, v)
		}
	}
	return out
}

func (l *labDaemon) has(t *testing.T, subject string, a afp.Action) bool {
	for _, v := range l.verdicts(t) {
		if v.Subject.Value == subject && v.Action == a {
			return true
		}
	}
	return false
}

func scan(src string, ports int) {
	for p := 0; p < ports; p++ {
		_ = dial(src, fmt.Sprintf("%s:%d", target, 20000+p), 200*time.Millisecond)
	}
}

func brute(src string, n int) {
	for i := 0; i < n; i++ {
		_ = dial(src, target+":22", 300*time.Millisecond)
		time.Sleep(20 * time.Millisecond)
	}
}

func TestLabEndToEnd(t *testing.T) {
	nft := labSetup(t)
	listen(t, target+":22")
	l := startLab(t, nft, "enforce")

	if err := dial(bruteSrc, target+":22", time.Second); err != nil {
		t.Fatalf("baseline connection failed: %v", err)
	}

	// 1. A SYN scan is spoofable evidence: throttled, never dropped.
	scan(scanner, 120)
	eventually(t, "scanner throttled in the kernel", 5*time.Second, func() bool { return strings.Contains(nftList(t, nft, "thr4"), scanner) })
	if strings.Contains(nftList(t, nft, "drop4"), scanner) {
		t.Fatal("scanner was dropped on spoofable evidence")
	}

	// 2. Brute force completes handshakes: dropped, and the kernel enforces it.
	brute(bruteSrc, 30)
	eventually(t, "brute-forcer dropped", 8*time.Second, func() bool { return strings.Contains(nftList(t, nft, "drop4"), bruteSrc) })
	if err := dial(bruteSrc, target+":22", 700*time.Millisecond); err == nil {
		t.Fatal("dropped source still connects")
	}
	if err := dial(bystander, target+":22", time.Second); err != nil {
		t.Fatalf("bystander collateral: %v", err)
	}
	// A blocked subject can no longer start connections to us, but anything
	// we start towards it still works: a block can never cut us off.
	listen(t, bruteSrc+":8443")
	if err := dial(target, bruteSrc+":8443", time.Second); err != nil {
		t.Fatalf("our outbound connection to a dropped subject failed: %v", err)
	}

	// 3. A protected subject behaving badly is only observed.
	brute(protected, 30)
	time.Sleep(2 * time.Second)
	if s := nftList(t, nft, "drop4") + nftList(t, nft, "thr4"); strings.Contains(s, protected) {
		t.Fatal("protected subject was blocked")
	}
	if !l.has(t, protected, afp.ActionObserve) {
		t.Fatal("protected subject's verdict was not journalled as observe")
	}

	// 4. Operator unblock lifts the drop and it stays lifted under the same evidence.
	if _, err := l.d.Unblock(context.Background(), bruteSrc, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := dial(bruteSrc, target+":22", time.Second); err != nil {
		t.Fatalf("unblocked source cannot connect: %v", err)
	}
	brute(bruteSrc, 30)
	time.Sleep(2 * time.Second)
	if strings.Contains(nftList(t, nft, "drop4"), bruteSrc) {
		t.Fatal("re-blocked during grace")
	}

	// 5. Every journal line is a valid AFP message.
	l.d.Journal.Flush()
	b, _ := os.ReadFile(l.journal)
	for i, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var env afp.Envelope
		if json.Unmarshal([]byte(line), &env) == nil && env.Type == "event" {
			continue
		}
		if _, err := afp.Decode([]byte(line)); err != nil {
			t.Errorf("journal line %d invalid: %v\n%s", i+1, err, line)
		}
	}

	// 6. Panic removes everything.
	if err := l.d.Panic(context.Background()); err != nil {
		t.Fatal(err)
	}
	if out, _ := exec.Command(nft, "list", "tables").CombinedOutput(); strings.Contains(string(out), "afw") {
		t.Fatalf("table still present after panic: %s", out)
	}
}

func TestLabShadowNeverBlocks(t *testing.T) {
	nft := labSetup(t)
	listen(t, target+":22")
	l := startLab(t, nft, "shadow")
	brute(bruteSrc, 30)
	eventually(t, "shadow verdict journalled", 8*time.Second, func() bool { return l.has(t, bruteSrc, afp.ActionDrop) })
	if err := dial(bruteSrc, target+":22", time.Second); err != nil {
		t.Fatalf("shadow mode blocked traffic: %v", err)
	}
	out, _ := exec.Command(nft, "list", "table", "inet", "afw").CombinedOutput()
	if regexp.MustCompile(`(?m) drop$`).Match(out) {
		t.Fatalf("shadow ruleset contains drop rules:\n%s", out)
	}
}

func TestLabProbationDisarms(t *testing.T) {
	nft := labSetup(t)
	listen(t, target+":22")
	l := startLab(t, nft, "enforce")
	l.d.mu.Lock()
	l.d.probation = time.Now().Add(6 * time.Second)
	l.d.mu.Unlock()
	brute(bruteSrc, 30)
	eventually(t, "dropped while armed", 8*time.Second, func() bool { return strings.Contains(nftList(t, nft, "drop4"), bruteSrc) })
	eventually(t, "probation disarmed enforcement", 12*time.Second, func() bool { return l.d.Guard.Mode() == "shadow" })
	if err := dial(bruteSrc, target+":22", time.Second); err != nil {
		t.Fatalf("still blocked after disarm: %v", err)
	}
}

// A Pi must load the full default feed set (about 28k entries) in one go.
func TestLabLargeReputationLoad(t *testing.T) {
	nft := labSetup(t)
	n := enforce.NewNFT(nft, "afw", 7, 1000, "5/second")
	ctx := context.Background()
	if err := n.Setup(ctx, nil, false); err != nil {
		t.Fatal(err)
	}
	defer n.Teardown(ctx)
	var thr, drop []netip.Prefix
	for i := 0; i < 28000; i++ {
		thr = append(thr, netip.PrefixFrom(netip.AddrFrom4([4]byte{45, byte(i >> 16), byte(i >> 8), byte(i)}), 32))
	}
	for i := 0; i < 1700; i++ {
		drop = append(drop, netip.PrefixFrom(netip.AddrFrom4([4]byte{91, byte(i >> 8), byte(i), 0}), 24))
	}
	start := time.Now()
	if err := n.ReplaceReputation(ctx, enforce.Reputation{DropIn: drop, DropOut: drop, ThrottleIn: thr}); err != nil {
		t.Fatal(err)
	}
	t.Logf("loaded %d entries in %v", len(thr)+2*len(drop), time.Since(start))
	if err := n.ReplaceReputation(ctx, enforce.Reputation{DropIn: drop, DropOut: drop, ThrottleIn: thr}); err != nil {
		t.Fatalf("reload: %v", err)
	}
}

// Under a flood from rotating sources there is nobody to block. Break-glass
// must keep trusted users and protected hosts fully served while the flood
// shares a small capped lane.
func TestLabBreakGlassKeepsTrustedUsersServed(t *testing.T) {
	nft := labSetup(t)
	if out, err := exec.Command("ip", "addr", "add", "45.10.0.0/16", "dev", "lo").CombinedOutput(); err != nil && !strings.Contains(string(out), "already") && !strings.Contains(string(out), "File exists") {
		t.Fatalf("%v %s", err, out)
	}
	listen(t, target+":22")
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Node, cfg.Mode, cfg.Probation = "lab", "enforce", 0
	f := false
	cfg.AutoProtect = &f
	cfg.Protected = []string{protected}
	cfg.StateDir, cfg.ControlSocket, cfg.Log.Path = dir, filepath.Join(dir, "s"), filepath.Join(dir, "afw.jsonl")
	cfg.NFT.Binary, cfg.NFT.OnExit = nft, "teardown"
	cfg.BreakGlass.MinRate, cfg.BreakGlass.AbsRate, cfg.BreakGlass.Surge = 20, 3000, 3
	cfg.BreakGlass.NewcomerRate, cfg.BreakGlass.PerSourceRate = 20, "1/second"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	// A wrong trust file must not stop the daemon.
	_ = os.WriteFile(filepath.Join(dir, "trust.json"), []byte("{not json"), 0o600)
	d := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	d.discover = func() config.Discovered {
		return config.Discovered{Self: []netip.Prefix{netip.MustParsePrefix(target + "/32")}}
	}
	if err := d.Init(); err != nil {
		t.Fatal(err)
	}
	day := time.Now().Unix()/86400 - 1
	d.Engine.LoadTrust(map[string]fast.TrustRecord{bystander + "/32": {Sessions: 9, Days: 4, LastDay: day, LastSeen: time.Now()}})
	ctx, cancel := context.WithCancel(context.Background())
	var c sensor.Counters
	go func() { _ = sensor.RunNFLOG(ctx, cfg.NFT.LogGroup, d.Events, &c) }()
	go func() { _ = sensor.RunConntrack(ctx, d.Events, &c) }()
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	defer func() { cancel(); <-done }()
	time.Sleep(300 * time.Millisecond)

	stop := make(chan struct{})
	var floodTried, floodOK atomic.Int64
	for w := 0; w < 16; w++ {
		go func(w int) {
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				src := fmt.Sprintf("45.10.%d.%d", (w*37+i/250)%250+1, i%250+1)
				floodTried.Add(1)
				if dial(src, target+":9", 150*time.Millisecond) == nil {
					floodOK.Add(1)
				}
				_ = dial(src, target+":22", 150*time.Millisecond)
			}
		}(w)
	}
	defer close(stop)
	eventually(t, "break-glass", 15*time.Second, func() bool {
		var lvl string
		d.do(func() { lvl = d.Posture.Level().String() })
		return lvl == "breakglass"
	})
	eventually(t, "break-glass lane in the kernel", 5*time.Second, func() bool {
		out, _ := exec.Command(nft, "list", "chain", "inet", "afw", "breakglass").CombinedOutput()
		return strings.Contains(string(out), "@trusted4") && strings.Contains(string(out), "limit rate over 20/second")
	})
	if s := nftList(t, nft, "trusted4"); !strings.Contains(s, bystander) {
		t.Fatalf("trusted user not in the priority lane:\n%s", s)
	}
	ok := 0
	for i := 0; i < 10; i++ {
		if err := dial(bystander, target+":22", time.Second); err == nil {
			ok++
		} else {
			t.Logf("trusted dial: %v", err)
		}
	}
	if ok != 10 {
		cnt, _ := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count")
		t.Logf("conntrack entries %s flood tried %d ok %d", cnt, floodTried.Load(), floodOK.Load())
		t.Fatalf("trusted user served %d/10 during the flood", ok)
	}
	if err := dial(protected, target+":22", time.Second); err != nil {
		t.Fatalf("protected host refused during break-glass: %v", err)
	}
	// Our own outbound is never in the lane.
	listen(t, "45.10.200.200:8443")
	if err := dial(target, "45.10.200.200:8443", time.Second); err != nil {
		t.Fatalf("outbound broken during break-glass: %v", err)
	}
	d.Journal.Flush()
	if !l2has(t, cfg.Log.Path, `"class":"dos.flood"`) {
		t.Fatal("break-glass escalation not journalled")
	}
	t.Logf("flood connections that got through: %d of %d", floodOK.Load(), floodTried.Load())

	if lvl := d.SetBreakGlass(context.Background(), false); lvl == "breakglass" {
		t.Logf("auto mode re-armed break-glass while the flood continues (expected): %s", lvl)
	}
}

func l2has(t *testing.T, path, needle string) bool {
	b, _ := os.ReadFile(path)
	return strings.Contains(string(b), needle)
}

// One touch of a decoy port must block the source in well under a second,
// and the decoy must hold the attacker's connection open.
func TestLabDecoyBlocksAtMachineSpeed(t *testing.T) {
	nft := labSetup(t)
	listen(t, target+":22")
	l := startLab(t, nft, "enforce", func(c *config.Config) {
		c.Canary.Ports = []uint16{2323, 22} // 22 is in use by a real service here
		c.Canary.Hold = config.Duration(3 * time.Second)
	})
	eventually(t, "decoy listening", 3*time.Second, func() bool {
		c, err := net.DialTimeout("tcp", target+":2323", 200*time.Millisecond)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	// The probe above came from this machine's own address: never a subject.
	time.Sleep(300 * time.Millisecond)
	if s := nftList(t, nft, "drop4"); strings.Contains(s, target) {
		t.Fatal("the machine blocked itself")
	}
	// The real service on port 22 was not displaced by the decoy.
	if err := dial(bystander, target+":22", time.Second); err != nil {
		t.Fatalf("real service unreachable: %v", err)
	}
	if strings.Contains(nftList(t, nft, "drop4"), bystander) {
		t.Fatal("a visit to a real service was treated as a decoy touch")
	}

	d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(scanner)}}
	began := time.Now()
	conn, err := d.Dial("tcp", target+":2323")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var blocked time.Duration
	eventually(t, "attacker dropped in the kernel", 3*time.Second, func() bool {
		if strings.Contains(nftList(t, nft, "drop4"), scanner) {
			blocked = time.Since(began)
			return true
		}
		return false
	})
	t.Logf("time from decoy touch to kernel block: %v", blocked.Round(time.Millisecond))
	if blocked > time.Second {
		t.Fatalf("too slow: %v", blocked)
	}
	_, _ = conn.Write([]byte("GET /admin HTTP/1.1\r\n\r\n")) // on the held connection, after the block
	if err := dial(scanner, target+":22", 600*time.Millisecond); err == nil {
		t.Fatal("blocked source can still reach the real service")
	}
	if err := dial(bystander, target+":22", time.Second); err != nil {
		t.Fatalf("bystander collateral: %v", err)
	}
	l.d.Journal.Flush()
	if !l2has(t, l.journal, `"class":"recon.decoy"`) {
		t.Fatal("decoy verdict missing from the journal")
	}
	var st Status
	st = l.d.Status(context.Background())
	if st.Decoys == nil || st.Decoys["skipped"].(int) != 1 {
		t.Fatalf("status should show one skipped decoy port: %+v", st.Decoys)
	}
}

// Device holds against a real kernel and a real second machine: a hold
// follows the hardware address, cuts only what the device starts, never
// overrides the never-blocked list, and lapses if afw stops renewing it.
func TestLabDeviceHoldsFollowHardware(t *testing.T) {
	nft := labSetup(t)
	p := newPeer(t)
	listen(t, gwIP+":8080")
	listen(t, gwIP2+":8080")
	p.listen(peerIP + ":9000")
	n := enforce.NewNFT(nft, "afw", 7, 1000, "5/second")
	ctx := context.Background()
	if err := n.Setup(ctx, nil, false); err != nil {
		t.Fatal(err)
	}
	defer n.Teardown(ctx)
	eventually(t, "the peer to reach us before any hold", 3*time.Second, func() bool { return p.reaches(gwIP + ":8080") })

	// afw reads the hardware address from the kernel; it is not told it.
	var mac string
	for _, nb := range device.ReadNeighbours() {
		if nb.Addr.String() == peerIP {
			mac = device.NormMAC(nb.MAC)
		}
	}
	if mac != peerMAC {
		t.Fatalf("neighbour table gave %q for %s, want %s", mac, peerIP, peerMAC)
	}

	hold := func(h enforce.DeviceHolds) {
		t.Helper()
		if h.TTL == 0 {
			h.TTL = time.Minute
		}
		if err := n.SetDeviceHolds(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	hold(enforce.DeviceHolds{Quarantine: []string{mac}})
	if p.reaches(gwIP+":8080") || p.reaches(gwIP2+":8080") {
		t.Fatal("a quarantined device opened a connection")
	}
	if err := dial(gwIP, peerIP+":9000", time.Second); err != nil {
		t.Fatalf("a quarantined device must still be reachable, to be cleaned: %v", err)
	}
	// The hold is on the hardware, so a new address does not shed it.
	if out, err := exec.Command("nsenter", "-t", p.pid, "-n", "ip", "addr", "add", "10.98.0.78/24", "dev", "afwv1").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if p.cmd("dial 10.98.0.78 "+gwIP+":8080").Run() == nil {
		t.Fatal("the device escaped quarantine by taking a new address")
	}

	// Contained: only the destination it is allowed.
	hold(enforce.DeviceHolds{Contain: map[string][]netip.Addr{mac: {netip.MustParseAddr(gwIP2)}}})
	if !p.reaches(gwIP2 + ":8080") {
		t.Fatal("a contained device lost a destination it is allowed")
	}
	if p.reaches(gwIP + ":8080") {
		t.Fatal("a contained device reached a destination it is not allowed")
	}
	if err := dial(gwIP, peerIP+":9000", time.Second); err != nil {
		t.Fatalf("a contained device must still answer: %v", err)
	}

	// The never-blocked list wins over a hold.
	if err := n.SetProtected(ctx, []netip.Prefix{netip.MustParsePrefix(peerIP + "/32")}); err != nil {
		t.Fatal(err)
	}
	hold(enforce.DeviceHolds{Quarantine: []string{mac}})
	if !p.reaches(gwIP + ":8080") {
		t.Fatal("a hold cut off a never-blocked address")
	}
	_ = n.SetProtected(ctx, nil)

	// afw stops renewing (it crashed): the hold lapses by itself.
	hold(enforce.DeviceHolds{Quarantine: []string{mac}, TTL: time.Second})
	if p.reaches(gwIP + ":8080") {
		t.Fatal("hold not applied")
	}
	time.Sleep(2500 * time.Millisecond)
	if !p.reaches(gwIP + ":8080") {
		t.Fatal("a hold outlived its timeout: it would survive afw crashing")
	}
	// Watch-only mode installs no holds at all.
	if err := n.Setup(ctx, nil, true); err != nil {
		t.Fatal(err)
	}
	hold(enforce.DeviceHolds{Quarantine: []string{mac}})
	if !p.reaches(gwIP + ":8080") {
		t.Fatal("a device was held in watch-only mode")
	}
}

// The whole path on a real kernel: an inside device touches a decoy, afw
// stops trusting it but leaves it running, the owner quarantines it, and
// only then is it cut off.
func TestLabCompromisedDeviceIsFlaggedThenHeldByTheOwner(t *testing.T) {
	nft := labSetup(t)
	p := newPeer(t)
	listen(t, gwIP+":8080")
	l := startLab(t, nft, "enforce", func(c *config.Config) {
		c.Internal = []string{"10.98.0.0/24"}
		c.Canary.Ports = []uint16{2323}
		c.Canary.Listen = gwIP
		c.Canary.Hold = config.Duration(time.Second)
	})
	l.d.do(func() { l.d.Neigh = device.ReadNeighbours })
	eventually(t, "decoy listening", 3*time.Second, func() bool { return dial(gwIP2, gwIP+":2323", 200*time.Millisecond) == nil })
	if !p.reaches(gwIP + ":8080") {
		t.Fatal("the peer cannot reach us at all")
	}
	_ = p.reaches(gwIP + ":2323")
	state := func() (st device.State) {
		l.d.do(func() {
			if d := l.d.Devices.Get(peerIP); d != nil {
				st = d.State
			}
		})
		return
	}
	eventually(t, "the device to lose trust", 3*time.Second, func() bool { return state() == device.Untrusted })
	if !p.reaches(gwIP + ":8080") {
		t.Fatal("afw cut off an inside device by itself")
	}
	l.d.do(func() { l.d.neighbours(context.Background(), device.ReadNeighbours(), time.Now()) })
	v, err := l.d.DeviceAction(context.Background(), peerIP, "quarantine", false)
	if err != nil || v.MAC != peerMAC {
		t.Fatalf("quarantine: %v %+v", err, v)
	}
	if p.reaches(gwIP + ":8080") {
		t.Fatal("the owner's quarantine did not take effect")
	}
	if _, err := l.d.DeviceAction(context.Background(), peerIP, "trust", false); err != nil {
		t.Fatal(err)
	}
	if !p.reaches(gwIP + ":8080") {
		t.Fatal("the device was not let back in")
	}
}

// A port lock on a real kernel: strangers are refused, the owner's listed
// address and the never-blocked list get in, a connection that was already
// open keeps working, and a lock on trial removes itself.
func TestLabPortLockKeepsOwnerInAndRemovesItself(t *testing.T) {
	nft := labSetup(t)
	listen(t, target+":2222")
	n := enforce.NewNFT(nft, "afw", 7, 1000, "5/second")
	ctx := context.Background()
	if err := n.Setup(ctx, []netip.Prefix{netip.MustParsePrefix(protected + "/32")}, false); err != nil {
		t.Fatal(err)
	}
	defer n.Teardown(ctx)
	ln, err := net.Listen("tcp", target+":2223")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	open, err := (&net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(scanner)}}).Dial("tcp", target+":2223")
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()

	allow := []netip.Prefix{netip.MustParsePrefix(bystander + "/32")}
	if err := n.SetPortLocks(ctx, enforce.PortLocks{Ports: map[uint16]time.Duration{2222: 0, 2223: 0}, Allow: allow}); err != nil {
		t.Fatal(err)
	}
	if dial(scanner, target+":2222", 600*time.Millisecond) == nil {
		t.Fatal("a stranger got through a locked port")
	}
	for _, src := range []string{bystander, protected} {
		if err := dial(src, target+":2222", time.Second); err != nil {
			t.Fatalf("%s was locked out: %v", src, err)
		}
	}
	_ = open.SetDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 4)
	if _, err := open.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(open, buf); err != nil {
		t.Fatalf("the lock cut a connection that was already open: %v", err)
	}
	if err := dial(scanner, target+":22000", 300*time.Millisecond); err != nil && !strings.Contains(err.Error(), "refused") {
		t.Fatalf("the lock touched a port it was not asked to: %v", err)
	}
	// On trial: the kernel removes it without afw.
	if err := n.SetPortLocks(ctx, enforce.PortLocks{Ports: map[uint16]time.Duration{2222: time.Second}, Allow: allow}); err != nil {
		t.Fatal(err)
	}
	if dial(scanner, target+":2222", 600*time.Millisecond) == nil {
		t.Fatal("trial lock not applied")
	}
	time.Sleep(2500 * time.Millisecond)
	if err := dial(scanner, target+":2222", time.Second); err != nil {
		t.Fatalf("a lock on trial outlived its trial: %v", err)
	}
}

// Mixed address families, mapped, unmasked and invalid entries in one batch
// load into the real kernel; and if the table vanishes under afw, it reports
// the failure and recovers on the next setup instead of crashing.
func TestLabMixedFamiliesAndVanishingTable(t *testing.T) {
	nft := labSetup(t)
	n := enforce.NewNFT(nft, "afw", 7, 1000, "5/second")
	ctx := context.Background()
	prot := []netip.Prefix{netip.MustParsePrefix("::ffff:" + protected + "/128"), netip.MustParsePrefix("2606:4700:4700::1111/128")}
	if err := n.Setup(ctx, prot, false); err != nil {
		t.Fatal(err)
	}
	defer n.Teardown(ctx)
	if s := nftList(t, nft, "protect4"); !strings.Contains(s, protected) {
		t.Fatalf("a mapped protected address did not land in the IPv4 set:\n%s", s)
	}
	batch := []enforce.Entry{
		{Prefix: netip.MustParsePrefix(scanner + "/32"), Action: afp.ActionDrop, TTL: time.Hour},
		{Prefix: netip.MustParsePrefix("2a01:4f8::/64"), Action: afp.ActionDrop, TTL: time.Hour},
		{Prefix: netip.MustParsePrefix("::ffff:" + bruteSrc + "/128"), Action: afp.ActionDrop, TTL: time.Hour},
		{Prefix: netip.MustParsePrefix("5.6.7.8/16"), Action: afp.ActionThrottle, TTL: time.Hour},
		{Prefix: netip.Prefix{}, Action: afp.ActionDrop, TTL: time.Hour},
	}
	if err := n.Apply(ctx, batch); err != nil {
		t.Fatalf("one odd entry failed the whole batch: %v", err)
	}
	if s := nftList(t, nft, "drop4"); !strings.Contains(s, scanner) || !strings.Contains(s, bruteSrc) {
		t.Fatalf("drop4:\n%s", s)
	}
	if s := nftList(t, nft, "drop6"); !strings.Contains(s, "2a01:4f8::/64") {
		t.Fatalf("drop6:\n%s", s)
	}
	if s := nftList(t, nft, "thr4"); !strings.Contains(s, "5.6.0.0/16") {
		t.Fatalf("thr4:\n%s", s)
	}
	if err := n.ReplaceReputation(ctx, enforce.Reputation{DropIn: []netip.Prefix{netip.MustParsePrefix("::ffff:198.18.0.0/120"), netip.MustParsePrefix("2a06:1280::/29"), netip.MustParsePrefix("198.18.1.0/24")}}); err != nil {
		t.Fatalf("mixed reputation load: %v", err)
	}
	if s := nftList(t, nft, "repin4"); !strings.Contains(s, "198.18.0.0/24") {
		t.Fatalf("repin4:\n%s", s)
	}
	if out, err := exec.Command(nft, "delete", "table", "inet", "afw").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if err := n.Apply(ctx, []enforce.Entry{{Prefix: netip.MustParsePrefix("45.9.21.1/32"), Action: afp.ActionDrop, TTL: time.Hour}}); err == nil {
		t.Fatal("applying into a deleted table reported success")
	}
	if _, err := n.Stats(ctx); err == nil {
		t.Fatal("stats of a deleted table reported success")
	}
	if err := n.Setup(ctx, prot, false); err != nil {
		t.Fatalf("setup after the table vanished: %v", err)
	}
}

// A host block and a shorter block on the range around it are separate
// decisions in the real kernel: the host keeps its own lifetime, a host
// under a range is still written, and lifting one leaves the other.
func TestLabOverlappingBlocksKeepTheirLifetimes(t *testing.T) {
	nft := labSetup(t)
	n := enforce.NewNFT(nft, "afw", 7, 1000, "5/second")
	ctx := context.Background()
	if err := n.Setup(ctx, nil, false); err != nil {
		t.Fatal(err)
	}
	defer n.Teardown(ctx)
	apply := func(p string, a afp.Action, ttl time.Duration) {
		t.Helper()
		if err := n.Apply(ctx, []enforce.Entry{{Prefix: netip.MustParsePrefix(p), Action: a, TTL: ttl}}); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
	}
	apply(scanner+"/32", afp.ActionDrop, 24*time.Hour)
	apply("45.9.20.0/24", afp.ActionDrop, 2*time.Second)
	apply("45.9.20.9/32", afp.ActionDrop, time.Hour)
	apply("5.6.7.0/24", afp.ActionDrop, 24*time.Hour) // a local range inside a peer's wider one
	apply("5.6.0.0/16", afp.ActionDrop, time.Hour)
	apply("2a0e:1:0:7::/64", afp.ActionDrop, 24*time.Hour)
	apply("2a0e:1::/48", afp.ActionDrop, 2*time.Second)
	if s := nftList(t, nft, "drop4"); !strings.Contains(s, scanner) || !strings.Contains(s, "45.9.20.9") || !strings.Contains(s, "45.9.20.0/24") || !strings.Contains(s, "5.6.7.0/24") {
		t.Fatalf("drop4:\n%s", s)
	}
	time.Sleep(3 * time.Second)
	s := nftList(t, nft, "drop4") + nftList(t, nft, "drop6")
	if strings.Contains(s, "45.9.20.0/24") || !strings.Contains(s, scanner) || !strings.Contains(s, "2a0e:1:0:7::/64") || strings.Contains(s, "2a0e:1::/48") {
		t.Fatalf("the short range blocks should have lapsed and the host blocks stayed:\n%s", s)
	}
	if err := n.Remove(ctx, []netip.Prefix{netip.MustParsePrefix("5.6.0.0/16"), netip.MustParsePrefix(scanner + "/32")}); err != nil {
		t.Fatal(err)
	}
	if s := nftList(t, nft, "drop4"); strings.Contains(s, scanner) || !strings.Contains(s, "5.6.7.0/24") || strings.Contains(s, "5.6.0.0") || !strings.Contains(s, "45.9.20.9") {
		t.Fatalf("lifting a host and a wide range removed the wrong things:\n%s", s)
	}
}

// With on_exit: keep, stopping afw leaves only entries that lapse by
// themselves: the break-glass lane goes at once, and reputation entries
// carry a timeout.
func TestLabNothingAfwLeavesOutlivesIt(t *testing.T) {
	nft := labSetup(t)
	l := startLab(t, nft, "enforce", func(c *config.Config) { c.NFT.OnExit = "keep" })
	defer exec.Command(nft, "delete", "table", "inet", "afw").Run()
	ctx := context.Background()
	if err := l.d.Enforcer.ReplaceReputation(ctx, enforce.Reputation{DropIn: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/24")}}); err != nil {
		t.Fatal(err)
	}
	if s := nftList(t, nft, "repin4"); !strings.Contains(s, "198.18.0.0/24") || !strings.Contains(s, "expires") {
		t.Fatalf("reputation entry without a timeout:\n%s", s)
	}
	if lvl := l.d.SetBreakGlass(ctx, true); lvl != "breakglass" {
		t.Fatalf("break-glass: %s", lvl)
	}
	if s := nftList(t, nft, "bgon"); !strings.Contains(s, "tcp") || !strings.Contains(s, "expires") {
		t.Fatalf("break-glass switch without a timeout:\n%s", s)
	}
	l.cancel()
	<-l.done
	l.done <- nil // for the cleanup
	out, _ := exec.Command(nft, "list", "chain", "inet", "afw", "breakglass").CombinedOutput()
	if s := nftList(t, nft, "bgon"); strings.Contains(s, "tcp") || strings.Contains(string(out), "limit rate") {
		t.Fatalf("the break-glass lane outlived afw:\n%s\n%s", s, out)
	}
}

// If an nftables reload or `flush ruleset` removes afw's table, afw puts it
// back with the blocks it had in place.
func TestLabTableIsPutBackAfterFlushRuleset(t *testing.T) {
	nft := labSetup(t)
	listen(t, target+":22")
	old := tableCheckEvery
	tableCheckEvery = 200 * time.Millisecond
	t.Cleanup(func() { tableCheckEvery = old })
	l := startLab(t, nft, "enforce")
	if err := l.d.Enforcer.Apply(context.Background(), []enforce.Entry{{Prefix: netip.MustParsePrefix(bruteSrc + "/32"), Action: afp.ActionDrop, TTL: time.Hour}}); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(nft, "flush", "ruleset").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	eventually(t, "the table to come back with its block", 5*time.Second, func() bool {
		return strings.Contains(nftList(t, nft, "drop4"), bruteSrc)
	})
	if err := dial(bruteSrc, target+":22", 600*time.Millisecond); err == nil {
		t.Fatal("the restored block does not drop")
	}
}
