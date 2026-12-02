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
// for the network coming back, and starts the tunnels over right away.
//
// Starting a session over is not enough on its own. While the network is
// gone (Windows' modern standby keeps waking the machine without it), each
// OpenVPN attempt fails and the client waits longer before the next, up to
// a minute; with no session to end, nothing cuts that wait short. So an
// OpenVPN tunnel that isn't connected gets the whole engine rebuilt, which
// is what turning it off and on did by hand.
const (
	wakeTick = 2 * time.Second
	wakeGap  = 10 * time.Second // a pause longer than this was sleep
)

func (e *Engine) watchWake() {
	tick := time.NewTicker(wakeTick)
	defer tick.Stop()
	last := time.Now()
	var seen *instance // the instance online was read from
	online := true
	for {
		select {
		case <-e.done:
			return
		case <-tick.C:
		}
		now := time.Now()
		woke := slept(last, now)
		last = now
		inst, _, _ := e.current()
		was := online
		online = inst.online()
		if inst != seen {
			// A new instance starts its own watch of the network: it may
			// not have read it yet, which is not the network coming back.
			seen, was = inst, true
		}
		switch {
		case woke:
			e.logs.Info("woke from sleep: reconnecting tunnels")
			e.Woke()
		case online && !was:
			e.logs.Info("network is back: reconnecting tunnels")
			e.Woke()
		}
	}
}

// slept reports whether the machine was asleep between two ticks. It goes
// by the wall clock: the monotonic one may not count time asleep.
func slept(last, now time.Time) bool {
	return now.Round(0).Sub(last.Round(0)) > wakeTick+wakeGap
}

// Woke starts every tunnel over, as after the network changed. A session
// that was still fine is back within a second or two. If an OpenVPN tunnel
// is between sessions and the network is up, the engine is rebuilt instead.
func (e *Engine) Woke() {
	inst, _, _ := e.current()
	if inst == nil {
		return
	}
	if inst.online() && inst.openVPNDown() {
		e.logs.Info("an OpenVPN tunnel is down: restarting the engine")
		if err := e.restart(inst); err != nil {
			e.logs.Error("restarting the engine: " + err.Error())
		}
		return
	}
	for _, ep := range inst.box.Endpoint().Endpoints() {
		if l, ok := ep.(adapter.InterfaceUpdateListener); ok {
			l.InterfaceUpdated(inst.ctx)
		}
	}
}

// online reports whether the machine has a default network interface. With
// no instance, or none watching the network, it says yes.
func (i *instance) online() bool {
	if i == nil {
		return true
	}
	m := i.box.Network().InterfaceMonitor()
	return m == nil || m.DefaultInterface() != nil
}

// openVPNDown reports whether an OpenVPN tunnel is trying to connect or
// gave up. One waiting for the user to answer a challenge is left alone.
func (i *instance) openVPNDown() bool {
	for _, ep := range i.box.Endpoint().Endpoints() {
		ov, ok := ep.(adapter.OpenVPNEndpoint)
		if !ok {
			continue
		}
		switch ov.OpenVPNStatus().State {
		case adapter.OpenVPNStateConnecting, adapter.OpenVPNStateError:
			return true
		}
	}
	return false
}
