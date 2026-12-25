package platform

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// CanRouteSystem says whether this process may create the TUN interface
// and firewall rules: root, or CAP_NET_ADMIN (the systemd unit grants it).
func CanRouteSystem() error {
	if os.Geteuid() == 0 || hasCapNetAdmin() {
		return nil
	}
	return errors.New("system mode needs the Moley service: sudo systemctl enable --now moley")
}

func hasCapNetAdmin() bool {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "CapEff:"); ok {
			caps, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return err == nil && caps&(1<<12) != 0 // CAP_NET_ADMIN
		}
	}
	return false
}

var killSwitch struct {
	sync.Mutex
	mode string
}

// SetKillSwitch loads an nftables table that drops what doesn't leave through
// Moley, from this machine and from the containers and VMs it forwards for:
// everything but this daemon's own sockets, loopback, the local network, DHCP,
// NDP and iface. "on" holds while the daemon runs; "persistent" is restored at
// boot by moley-killswitch.service until turned off.
func SetKillSwitch(mode, iface string) error {
	killSwitch.Lock()
	defer killSwitch.Unlock()
	marker := persistentMarker()
	switch mode {
	case "off":
		if err := nft(liftKillSwitch); err != nil {
			return err
		}
		killSwitch.mode = mode
		return removeIfExists(marker)
	case "on", "persistent":
		if err := nft(killSwitchRules(iface, os.Geteuid())); err != nil {
			return err
		}
		killSwitch.mode = mode
		if mode == "on" {
			return removeIfExists(marker)
		}
		if err := os.MkdirAll(filepath.Dir(marker), 0o755); err != nil {
			return err
		}
		return os.WriteFile(marker, nil, 0o644)
	}
	return fmt.Errorf("kill switch: unknown mode %q", mode)
}

// ReleaseKillSwitch is for a daemon that is stopping: the "on" block
// lifts, a persistent one stays (without the daemon's permits).
func ReleaseKillSwitch() {
	killSwitch.Lock()
	defer killSwitch.Unlock()
	switch killSwitch.mode {
	case "on":
		_ = nft(liftKillSwitch)
	case "persistent":
		_ = nft(killSwitchRules("", -1))
	}
}

// RestoreKillSwitch sets the block to what it is while Moley isn't running: a
// persistent one holds, an "on" one lifts. It runs at boot, before the network
// comes up (moley-killswitch.service), and after the daemon ended, however it
// did (moley.service): one that was killed couldn't lift its own.
func RestoreKillSwitch() (bool, error) {
	if _, err := os.Stat(persistentMarker()); err != nil {
		return false, nft(liftKillSwitch)
	}
	return true, nft(killSwitchRules("", -1))
}

// liftKillSwitch removes the table, whether or not there is one.
const liftKillSwitch = "table inet moley\ndelete table inet moley\n"

// killSwitchRules renders the table. Without an interface and uid it is
// the block that holds while the daemon is stopped.
func killSwitchRules(iface string, uid int) string {
	var b strings.Builder
	b.WriteString(liftKillSwitch + "table inet moley {\n")
	// What may leave for anyone. The local network stays reachable (the
	// router, printers); Moley routes private addresses direct too.
	b.WriteString("  chain permitted {\n")
	if iface != "" {
		fmt.Fprintf(&b, "    oifname %q accept\n", iface)
	}
	b.WriteString("    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept\n")
	b.WriteString("    ip6 daddr { fc00::/7, fe80::/10 } accept\n")
	b.WriteString("  }\n")
	b.WriteString("  chain forward {\n    type filter hook forward priority filter; policy drop;\n")
	b.WriteString("    jump permitted\n  }\n")
	b.WriteString("  chain output {\n    type filter hook output priority filter; policy drop;\n")
	b.WriteString("    oifname \"lo\" accept\n    jump permitted\n")
	if uid >= 0 {
		fmt.Fprintf(&b, "    meta skuid %d accept\n", uid) // the daemon's sockets carry the tunnels
	}
	b.WriteString("    udp sport 68 udp dport 67 accept\n")
	b.WriteString("    udp sport 546 udp dport 547 accept\n")
	b.WriteString("    icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept\n")
	b.WriteString("  }\n}\n")
	return b.String()
}

func nft(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("kill switch: nft: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func persistentMarker() string { return filepath.Join(SystemDataDir(), "killswitch-persistent") }
