#!/bin/bash
# Runs inside the test box (see run.sh): installs the Moley service the way
# a user would, then checks system mode and the kill switch with real
# traffic. The echo host reports who connected, so each check proves the
# path a request took.
set -euo pipefail

pass=0
ok() { echo "  ok   $*"; pass=$((pass + 1)); }
fail() { echo "  FAIL $*"; exit 1; }
check() { local what=$1; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else fail "$what"; fi; }
refuse() { local what=$1; shift; if "$@" >/dev/null 2>&1; then fail "$what"; else ok "$what"; fi; }
as_alice() { su alice -c "$*"; }
# As a user whose session started before they joined any group.
signed_in() { local user=$1; shift; setpriv --reuid "$user" --regid "$user" --clear-groups env HOME="/home/$user" "$@"; }
service_up() { for _ in $(seq 50); do moley status >/dev/null 2>&1 && return; sleep 0.2; done; return 1; }

# The echo host is on the local network (ECHO) and also stands in for an
# Internet server (NET, routed through it like a gateway).
ECHO=$(getent ahostsv4 moley-echo | awk 'NR==1 {print $1}')
NET=203.0.113.10
ip route replace default via "$ECHO" # the echo host is the gateway to "the Internet"
BOX=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1)
install -m 0755 /t/moley /usr/bin/moley
# A firewall that drops what comes in uninvited, as ufw and firewalld do.
nft 'table inet firewall { chain input { type filter hook input priority filter; policy drop; iifname "lo" accept; ct state established,related accept; }; }'

echo "== local VPN servers"
mkdir -p /tmp/stack
/t/teststack /tmp/stack >/tmp/stack.log 2>&1 &
for _ in $(seq 50); do [ -s /tmp/stack/urls.txt ] && break; sleep 0.2; done
PORT=$(awk '/^public/ {print $2}' /tmp/stack/urls.txt | sed -E 's#.*:([0-9]+)/.*#\1#')
install -o alice -m 0600 /tmp/stack/ss.txt /home/alice/ss.txt
install -o alice -m 0600 /tmp/stack/work.ovpn /home/alice/work.ovpn
check "teststack up (echo port $PORT)" test -n "$PORT"

echo "== per-user daemon first, then the service takes its config"
as_alice "moley start" >/dev/null
as_alice "moley import ~/ss.txt --id ss" >/dev/null
as_alice "moley rules add echo --exit ss --domain echo.test" >/dev/null
refuse "a per-user daemon refuses system mode" as_alice "moley mode --tun on"
as_alice "moley stop" >/dev/null
SUDO_USER=alice SUDO_UID=$(id -u alice) moley service install
check "service is active" systemctl is-active --quiet moley
check "alice joined the moley group" bash -c "id -nG alice | grep -qw moley"
check "the service runs as moley, not root" bash -c '[ "$(ps -o user= -C moley | head -1)" = moley ]'
check "alice's profile and rule moved over" bash -c 'as() { su alice -c "$*"; }; as moley rules --json | grep -q "\"id\":\"echo\""'
check "alice controls the service" as_alice "moley status --json"
check "  also from a session older than her membership" signed_in alice moley status --json
refuse "bob, who isn't a member, doesn't" signed_in bob moley status --json
check "  and is told how to" bash -c 'setpriv --reuid bob --regid bob --clear-groups moley status 2>&1 | grep -q "join the moley group"'
as_alice "moley stop" >/dev/null
check "alice stops it and starts it again without sudo" signed_in alice moley start
sealed() { python3 -c 'import base64, json, sys; ps = json.load(open(sys.argv[1]))["profiles"]; sys.exit(not ps or any(b"password" in base64.b64decode(p["sealed"]) for p in ps))' "$1"; }
check "secrets are sealed in alice's old config" sealed /home/alice/.config/moley/moley.json
check "  and in the service's" sealed /var/lib/moley/moley.json
refuse "  with a key alice can't read" as_alice "cat /etc/moley/seal.key"
before=$(systemctl show -p MainPID --value moley)
moley service install >/dev/null
check "installing again (an upgrade) runs the new version" test "$before" != "$(systemctl show -p MainPID --value moley)"
check "  with the config it had" bash -c 'moley rules --json | grep -q "\"id\":\"echo\""'

echo "== system mode"
as_alice "moley mode --tun on" >/dev/null
refuse "disconnected, the adapter stays down" ip link show moley
as_alice "moley holds put e2e --for 30m" >/dev/null # up without connecting
for _ in $(seq 50); do ip link show moley >/dev/null 2>&1 && break; sleep 0.1; done
check "a hold brings the tun interface up" ip link show moley
echo "nameserver 9.9.9.9" >/etc/resolv.conf # a resolver the TUN answers for
out=$(curl -s --max-time 5 "http://$NET:8080/")
[ "$out" = "$(printf 'ip=%s\nloc=XX' "$BOX")" ] && ok "unmatched traffic goes direct ($out)" || fail "direct: $out"
tun_conn() { moley conns --closed --json | python3 -c 'import json, sys; sys.exit(not any(c["inbound"] == "tun" and c["host"] == sys.argv[1] for c in json.load(sys.stdin)["conns"]))' "$1"; }
check "and Moley carried it (inbound tun)" tun_conn $NET
out=$(curl -s --max-time 5 "http://echo.test:$PORT/trace")
case $out in *ip=127.0.0.4*) ok "a rule sends echo.test via Shadowsocks, named through FakeIP";; *) fail "via ss: $out";; esac
check "apps got a FakeIP address" bash -c "getent ahostsv4 echo.test | grep -q '^198\.1[89]\.'"
check "events stream for alice" bash -c "su alice -c 'timeout 3 moley events --json' | grep -q '\"event\":\"status\"'"

echo "== names through systemd-resolved, as on Ubuntu and Fedora"
as_alice "moley import ~/work.ovpn --id office" >/dev/null
as_alice "moley wait --connected office" >/dev/null
as_alice "moley holds release e2e" >/dev/null
systemctl start systemd-resolved
resolvectl dns eth0 "$ECHO" # has no DNS server: only Moley can answer
echo "nameserver 127.0.0.53" >/etc/resolv.conf
refuse "without the adapter, echo.test has no address" getent ahostsv4 echo.test
as_alice "moley holds put e2e --for 30m" >/dev/null
for _ in $(seq 50); do resolvectl dns moley 2>/dev/null | grep -q 172.23 && break; sleep 0.1; done
check "with it, a rule's name gets a FakeIP address" bash -c "getent ahostsv4 echo.test | grep -q '^198\.1[89]\.'"
out=$(curl -s --max-time 5 "http://echo.test:$PORT/trace")
case $out in *ip=127.0.0.4*) ok "  and goes through the rule's exit";; *) fail "via ss: $out";; esac
check "a name only the work VPN knows resolves" bash -c "getent ahostsv4 wiki.corp.test | grep -q '^10\.99\.0\.'"
check "  and any program reaches it" curl -sf --max-time 5 "http://wiki.corp.test:$PORT/"

echo "== containers and VMs (traffic this machine forwards)"
ip netns add guest
ip link add guest0 type veth peer name eth0 netns guest
ip addr add 192.168.200.1/24 dev guest0
ip link set guest0 up
ip -n guest addr add 192.168.200.2/24 dev eth0
ip -n guest link set eth0 up
ip -n guest route add default via 192.168.200.1
echo 1 >/proc/sys/net/ipv4/ip_forward
nft 'table ip guest { chain post { type nat hook postrouting priority srcnat; ip saddr 192.168.200.0/24 oifname != "guest0" masquerade; }; }'
guest() { ip netns exec guest curl -s --max-time 3 "$@"; }
check "reach the Internet" guest "http://$NET:8080/"
fake=$(getent ahostsv4 echo.test | awk 'NR==1 {print $1}')
check "  and follow the rules" bash -c "ip netns exec guest curl -s --max-time 5 --resolve echo.test:$PORT:$fake http://echo.test:$PORT/trace | grep -q ip=127.0.0.4"

echo "== kill switch"
check "without it, a socket bound to eth0 leaks past the tunnel" curl -s --max-time 3 --interface eth0 "http://$NET:8080/"
as_alice "moley mode --kill-switch on" >/dev/null
check "nftables table loaded" nft list table inet moley
refuse "with it, the bound socket is blocked" curl -s --max-time 3 --interface eth0 "http://$NET:8080/"
check "the local network stays reachable" curl -s --max-time 3 --interface eth0 "http://$ECHO:8080/"
check "traffic through Moley still flows" curl -s --max-time 5 "http://$NET:8080/"
check "a structural change (rebuild) keeps it" as_alice "moley rules add other --exit direct --domain other.test"
refuse "still blocked after the rebuild" curl -s --max-time 3 --interface eth0 "http://$NET:8080/"
check "containers still go through Moley" guest "http://$NET:8080/"
systemctl stop moley
refuse "on: lifted when the service stops" nft list table inet moley
check "  so traffic flows again" curl -s --max-time 3 "http://$NET:8080/"
systemctl start moley
service_up
check "on: back with the service" nft list table inet moley
kill -9 "$(systemctl show -p MainPID --value moley)"
sleep 0.5
refuse "on: lifted when the service is killed" nft list table inet moley
for _ in $(seq 50); do nft list table inet moley >/dev/null 2>&1 && break; sleep 0.2; done
check "  and back once systemd restarted it" nft list table inet moley

echo "== persistent kill switch"
refuse "persistent needs --yes" as_alice "moley mode --kill-switch persistent"
as_alice "moley mode --kill-switch persistent --yes" >/dev/null
check "boot marker written" test -e /var/lib/moley/killswitch-persistent
systemctl stop moley
check "persistent: still blocking with the service stopped" nft list table inet moley
refuse "  nothing gets out" curl -s --max-time 3 "http://$NET:8080/"
refuse "  nor out of a container" guest "http://$NET:8080/"
check "  the local network stays reachable from one" guest "http://$ECHO:8080/"
nft delete table inet moley # a reboot: the boot unit restores it
systemctl restart moley-killswitch
check "persistent: restored at boot" nft list table inet moley
refuse "  nothing gets out at boot" curl -s --max-time 3 "http://$NET:8080/"
systemctl start moley
service_up
check "traffic flows once Moley is up" curl -s --max-time 5 "http://$NET:8080/"

echo "== back to normal"
as_alice "moley mode --kill-switch off" >/dev/null
refuse "kill switch off: table gone" nft list table inet moley
refuse "  and no boot marker" test -e /var/lib/moley/killswitch-persistent
as_alice "moley mode --tun off" >/dev/null
refuse "tun off: interface gone" ip link show moley
as_alice "moley mode --kill-switch persistent --yes" >/dev/null
moley service uninstall --yes
refuse "uninstall: service gone" systemctl is-active --quiet moley
refuse "uninstall lifts a persistent kill switch" nft list table inet moley

echo "linux system mode: $pass checks passed"
