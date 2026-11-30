package daemon

import (
	"context"
	"time"

	"github.com/Xipzer/agentic-firewall/internal/afp"
	"github.com/Xipzer/agentic-firewall/internal/enforce"
	"github.com/Xipzer/agentic-firewall/internal/posture"
)

// tableCheckEvery is how often afw checks that its table is still in the
// kernel; replaceable in tests.
var tableCheckEvery = 30 * time.Second

// tableWatch puts afw's table back when something else removes it. On
// Debian, reloading nftables.service runs `flush ruleset`, which takes every
// block, hold and lock with it and would leave afw silently disarmed.
func (d *Daemon) tableWatch(ctx context.Context) {
	p, ok := d.Enforcer.(interface {
		Present(context.Context) (bool, error)
	})
	if !ok {
		return
	}
	t := time.NewTicker(tableCheckEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if present, err := p.Present(ctx); err == nil && !present {
			d.do(func() { d.reinstall(ctx) })
		}
	}
}

// reinstall rebuilds the table and everything afw keeps in it. The enforcer
// puts back the verdicts it had installed.
func (d *Daemon) reinstall(ctx context.Context) {
	d.Log.Warn("afw's nftables table was removed by something else (an nftables reload or `flush ruleset`); putting it back")
	if err := d.Enforcer.Setup(ctx, d.Guard.Protected(), !d.enforcing()); err != nil {
		d.Log.Error("reinstall ruleset", "err", err)
		return
	}
	now := d.Now()
	d.record(map[string]any{"afp": afp.Version, "type": "event", "ts": now.UTC(), "event": "table", "state": "reinstalled", "node": d.Cfg.Node})
	if !d.enforcing() {
		return
	}
	d.pushReputation(ctx)
	_ = d.Enforcer.SetTrusted(ctx, d.Engine.Trusted(now))
	d.applyKernelPosture(ctx, now)
	d.pushNetwork(ctx)
}

// renewBreakGlass keeps the emergency lane on while break-glass lasts. The
// kernel switches it off by itself BreakGlassTTL after the last renewal, so
// a stopped afw never leaves newcomers capped.
func (d *Daemon) renewBreakGlass(ctx context.Context, now time.Time) {
	if d.enforcing() && d.Posture.Level() == posture.BreakGlass {
		d.applyKernelPosture(ctx, now)
	}
}

// reputationRenew is how often the reputation sets are loaded again even
// when no feed changed, so their kernel timeouts never run out while afw runs.
const reputationRenew = enforce.ReputationTTL / 4
