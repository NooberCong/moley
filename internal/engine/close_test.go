package engine_test

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"moley/internal/engine"
	"moley/internal/importer"
	"moley/internal/model"
	"moley/internal/teststack"
)

// TestDisconnectFromDeadTunnel: the OpenVPN server goes silent with
// connections still dialing sites that have several addresses; disconnecting
// must not wait for them. (It used to take two minutes: each dial went on to
// its next address on the closing tunnel, and the close waited for that
// connect to time out.)
func TestDisconnectFromDeadTunnel(t *testing.T) {
	stack, err := teststack.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer stack.Close()
	var dead atomic.Bool
	remote := func(port int) string { return fmt.Sprintf("remote 127.0.0.1 %d", port) }
	ovpn := strings.Replace(stack.OVPN, remote(stack.OpenVPNPort), remote(udpRelay(t, stack.OpenVPNPort, &dead)), 1)

	e, err := engine.New(t.TempDir(), "s3cret-s3cret-s3cret-s3cret-0000", engine.NewLogs(testWriter{t}, false))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.TrustCAs(stack.DoHCA)
	res, err := importer.Parse("work.ovpn", []byte(ovpn))
	if err != nil {
		t.Fatal(err)
	}
	p := res.Profiles[0]
	p.ID = "sq1"
	cfg := model.Config{
		DefaultExit: "sq1", Profiles: []model.Profile{p},
		Settings: model.Settings{ProxyPort: freePort(t), HealthURL: stack.HealthURL(), IPURL: stack.PublicTraceURL(), DirectDNS: stack.DoHURL},
	}
	if _, err := e.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if st, err := e.WaitConnected(ctx, "sq1"); err != nil {
		t.Fatalf("openvpn: %v (%+v)", err, st)
	}
	if info, err := e.Test(ctx, "sq1"); err != nil || !info.OK {
		t.Fatalf("tunnel before it dies: %+v %v", info, err)
	}

	dead.Store(true)
	for range 10 {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.Settings.ProxyPort))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "CONNECT %s:443 HTTP/1.1\r\nHost: %s\r\n\r\n", teststack.ManyHost, teststack.ManyHost)
	}
	time.Sleep(time.Second) // resolved, and waiting on the first address

	next := cfg.Clone()
	next.DefaultExit = model.ExitDirect
	next.Settings.ProxyPort = freePort(t) // a rebuild, as leaving system mode is
	start := time.Now()
	if res, err := e.Apply(next); err != nil || !res.Rebuilt {
		t.Fatalf("apply: %+v %v", res, err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("disconnecting took %v", took.Round(time.Millisecond))
	}
}

// TestWokeReconnects: after the machine wakes, the OpenVPN session starts
// over without waiting for its keepalive to time out, and works again.
func TestWokeReconnects(t *testing.T) {
	stack, err := teststack.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer stack.Close()
	e, err := engine.New(t.TempDir(), "s3cret-s3cret-s3cret-s3cret-0000", engine.NewLogs(testWriter{t}, false))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	res, err := importer.Parse("work.ovpn", []byte(stack.OVPN))
	if err != nil {
		t.Fatal(err)
	}
	p := res.Profiles[0]
	p.ID = "sq1"
	cfg := model.Config{
		DefaultExit: "sq1", Profiles: []model.Profile{p},
		Settings: model.Settings{ProxyPort: freePort(t), HealthURL: stack.HealthURL(), IPURL: stack.PublicTraceURL(), DirectDNS: model.DirectDNSSystem},
	}
	if _, err := e.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	before, err := e.WaitConnected(ctx, "sq1")
	if err != nil || before.Since == nil {
		t.Fatalf("openvpn: %v (%+v)", err, before)
	}

	e.Woke()
	for {
		st := e.State("sq1")
		if st.State == "connected" && st.Since != nil && st.Since.After(*before.Since) {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("no new session after waking: %+v (first connected %v)", st, before.Since)
		case <-time.After(50 * time.Millisecond):
		}
	}
	if info, err := e.Test(ctx, "sq1"); err != nil || !info.OK || info.IP != teststack.IPOpenVPN {
		t.Fatalf("tunnel after waking: %+v %v", info, err)
	}
}

// TestWokeWhileRetrying: the network was gone long enough for the OpenVPN
// client to wait long between attempts. Once it is back, waking reconnects
// right away instead of after that wait.
func TestWokeWhileRetrying(t *testing.T) {
	stack, err := teststack.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer stack.Close()
	relay := newGateRelay(t, stack.OpenVPNPort)
	remote := func(port int) string { return fmt.Sprintf("remote 127.0.0.1 %d", port) }
	ovpn := strings.Replace(stack.OVPN, remote(stack.OpenVPNPort), remote(relay.port), 1)

	e, err := engine.New(t.TempDir(), "s3cret-s3cret-s3cret-s3cret-0000", engine.NewLogs(testWriter{t}, false))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	res, err := importer.Parse("work.ovpn", []byte(ovpn))
	if err != nil {
		t.Fatal(err)
	}
	p := res.Profiles[0]
	p.ID = "sq1"
	cfg := model.Config{
		DefaultExit: "sq1", Profiles: []model.Profile{p},
		Settings: model.Settings{ProxyPort: freePort(t), HealthURL: stack.HealthURL(), IPURL: stack.PublicTraceURL(), DirectDNS: model.DirectDNSSystem},
	}
	if _, err := e.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if st, err := e.WaitConnected(ctx, "sq1"); err != nil {
		t.Fatalf("openvpn: %v (%+v)", err, st)
	}

	relay.close()
	e.Woke() // the session starts over and keeps failing
	time.Sleep(16 * time.Second)
	if st := e.State("sq1"); st.State == "connected" {
		t.Fatalf("connected with the server gone: %+v", st)
	}

	relay.open()
	start := time.Now()
	e.Woke()
	if st, err := e.WaitConnected(ctx, "sq1"); err != nil {
		t.Fatalf("after waking: %v (%+v)", err, st)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("reconnecting after waking took %v", took.Round(time.Millisecond))
	}
	if info, err := e.Test(ctx, "sq1"); err != nil || !info.OK || info.IP != teststack.IPOpenVPN {
		t.Fatalf("tunnel after waking: %+v %v", info, err)
	}
}

// gateRelay forwards UDP from a fixed port to a local one. Closed, the port
// refuses packets, like a network that is gone: each attempt fails at once.
type gateRelay struct {
	t    *testing.T
	to   int
	port int
	mu   sync.Mutex
	ln   *net.UDPConn
	ups  []*net.UDPConn
}

func newGateRelay(t *testing.T, to int) *gateRelay {
	r := &gateRelay{t: t, to: to}
	r.open()
	t.Cleanup(r.close)
	return r
}

func (r *gateRelay) open() {
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: r.port})
	if err != nil {
		r.t.Fatal(err)
	}
	r.mu.Lock()
	r.ln, r.port = ln, ln.LocalAddr().(*net.UDPAddr).Port
	r.mu.Unlock()
	go func() {
		ups := map[string]*net.UDPConn{}
		buf := make([]byte, 65535)
		for {
			n, from, err := ln.ReadFromUDP(buf)
			if err != nil {
				return
			}
			up := ups[from.String()]
			if up == nil {
				if up, err = net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: r.to}); err != nil {
					continue
				}
				ups[from.String()] = up
				r.mu.Lock()
				r.ups = append(r.ups, up)
				r.mu.Unlock()
				go func() {
					back := make([]byte, 65535)
					for {
						n, err := up.Read(back)
						if err != nil {
							return
						}
						ln.WriteToUDP(back[:n], from)
					}
				}()
			}
			up.Write(buf[:n])
		}
	}()
}

func (r *gateRelay) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ln != nil {
		r.ln.Close()
		r.ln = nil
	}
	for _, up := range r.ups {
		up.Close()
	}
	r.ups = nil
}

// udpRelay forwards UDP between its port (returned) and the local port to,
// until dead is set; then it drops everything, like a server that vanished.
func udpRelay(t *testing.T, to int, dead *atomic.Bool) int {
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	ups := map[string]*net.UDPConn{}
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, up := range ups {
			up.Close()
		}
	})
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := ln.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if dead.Load() {
				continue
			}
			mu.Lock()
			up := ups[from.String()]
			if up == nil {
				if up, err = net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: to}); err != nil {
					mu.Unlock()
					continue
				}
				ups[from.String()] = up
				go func() {
					back := make([]byte, 65535)
					for {
						n, err := up.Read(back)
						if err != nil {
							return
						}
						if !dead.Load() {
							ln.WriteToUDP(back[:n], from)
						}
					}
				}()
			}
			mu.Unlock()
			up.Write(buf[:n])
		}
	}()
	return ln.LocalAddr().(*net.UDPAddr).Port
}
