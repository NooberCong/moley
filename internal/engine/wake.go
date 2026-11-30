package engine

import (
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// A tunnel doesn't survive the machine sleeping: the server gives up on the
// client, or the network comes back with another address. The core only
// notices once the tunnel's own keepalive times out, minutes later, and
// until then everything through it hangs. So the engine watches for the
// wall clock jumping past its ticks, which is what waking looks like, and
// starts the tunnels' sessions over right away.
const (
	wakeTick = 2 * time.Second
	wakeGap  = 10 * time.Second // a pause longer than this was sleep
)

func (e *Engine) watchWake() {
	tick := time.NewTicker(wakeTick)
	defer tick.Stop()
	last := time.Now()
	for {
		select {
		case <-e.done:
			return
		case <-tick.C:
		}
		now := time.Now()
		if slept(last, now) {
			e.logs.Info("woke from sleep: reconnecting tunnels")
			e.Woke()
		}
		last = now
	}
}

// slept reports whether the machine was asleep between two ticks. It goes
// by the wall clock: the monotonic one may not count time asleep.
func slept(last, now time.Time) bool {
	return now.Round(0).Sub(last.Round(0)) > wakeTick+wakeGap
}

// Woke starts every tunnel's session over, as after the network changed.
// A session that was still fine is back within a second or two.
func (e *Engine) Woke() {
	inst, _, _ := e.current()
	if inst == nil {
		return
	}
	for _, ep := range inst.box.Endpoint().Endpoints() {
		if l, ok := ep.(adapter.InterfaceUpdateListener); ok {
			l.InterfaceUpdated(inst.ctx)
		}
	}
}
