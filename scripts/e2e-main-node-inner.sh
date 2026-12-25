#!/bin/sh
# Runs inside the container started by scripts/e2e-main-node.sh (systemd +
# systemd-resolved, binaries in /usr/local/bin). See that script.
set -eu
L=/usr/local/bin/localdns
fail() {
	echo "FAIL: $*"
	journalctl -u localdns-server -u localdns-agent --no-pager | tail -40
	exit 1
}
wait_for() { # wait_for <seconds> <description> <command…>
	n=$1 what=$2
	shift 2
	for _ in $(seq $((n * 5))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done
	fail "timed out: $what"
}
healthy() { $L status | grep -q 'applied, healthy' && $L status | grep -q 'main node:.* — connected'; }

IP=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1)
echo "== main node (hardened unit, user localdns) at $IP"
useradd --system --home-dir /var/lib/localdns --no-create-home --shell /usr/sbin/nologin localdns
install -d -m 700 -o localdns -g localdns /var/lib/localdns
printf 'self_name = "hub"\nself_ip = "%s"\n' "$IP" > /var/lib/localdns/server.conf
chown localdns:localdns /var/lib/localdns/server.conf
systemctl daemon-reload
systemctl enable --now localdns-server
wait_for 10 "join token" test -s /var/lib/localdns/join.token
TOKEN=$($L server token --data-dir /var/lib/localdns)
wait_for 10 "server answers" $L names ls
$L names add fedora-laptop "$IP" --comment "stands in for the laptop" >/dev/null

echo "== install the agent on the main node, server on loopback, no --ip"
$L install --server 127.0.0.1:7053 --join-token "$TOKEN"
wait_for 15 "agent applied, healthy" healthy
$L status | tee /tmp/status.txt
grep -q "name:.*hub.lan → $IP (the main node's own record" /tmp/status.txt || fail "agent not linked to hub"
grep -q "own name:.*hub.lan → $IP (the agent on the main node is linked to it)" /tmp/status.txt || fail "server section"
grep -q 'nodes: *1 (1 online)' /tmp/status.txt || fail "duplicate node"
grep -q 'state dir: */var/lib/localdns-agent' /tmp/status.txt || fail "agent state dir"
grep -q 'systemd-resolved (mode auto)' /tmp/status.txt || fail "backend"
grep -q '^warnings:' /tmp/status.txt && fail "unexpected warnings"
test "$(stat -c '%U %a' /var/lib/localdns)" = "localdns 700" || fail "server data dir changed"
ls /var/lib/localdns | grep -q 'agent.json' && fail "agent wrote into the server's data dir"

echo "== the OS resolver: glibc (getent), resolved, Go (Caddy) via the 127.0.0.53 stub"
cat /etc/resolv.conf
getent hosts fedora-laptop.lan | grep -q "^$IP " || fail "getent fedora-laptop.lan"
getent hosts fedora-laptop | grep -q "^$IP " || fail "getent bare fedora-laptop"
getent hosts hub.lan | grep -q "^$IP " || fail "getent hub.lan"
resolvectl query fedora-laptop.lan | grep -q "$IP" || fail "resolvectl"
cat > /tmp/Caddyfile <<EOF
{
	admin off
	auto_https off
}
:8081 {
	respond "backend ok"
}
:8080 {
	reverse_proxy fedora-laptop.lan:8081
}
:8082 {
	reverse_proxy fedora-laptop:8081
}
EOF
caddy run --config /tmp/Caddyfile --adapter caddyfile >/tmp/caddy.log 2>&1 &
CADDY=$!
wait_for 10 "caddy proxies to fedora-laptop.lan" sh -c 'curl -fsS http://127.0.0.1:8080/ | grep -q "backend ok"'
curl -fsS http://127.0.0.1:8082/ | grep -q "backend ok" || fail "caddy bare upstream name"
echo "caddy: reverse_proxy fedora-laptop.lan:8081 and fedora-laptop:8081 → backend ok"
kill $CADDY

echo "== a changed IP reaches the resolver"
$L names add fedora-laptop 192.0.2.77 >/dev/null
wait_for 20 "new IP via getent" sh -c 'getent hosts fedora-laptop.lan | grep -q "^192.0.2.77 "'

echo "== main node restart with a new self_name: one record, renamed, still linked"
printf 'self_name = "gateway"\nself_ip = "%s"\n' "$IP" > /var/lib/localdns/server.conf
systemctl restart localdns-server
wait_for 20 "agent follows the rename" sh -c "$L status | grep -q 'name:.*gateway.lan → $IP (the main node'"
$L nodes ls | tee /tmp/nodes.txt
test "$(grep -c '^gateway (main, agent)' /tmp/nodes.txt)" = 1 || fail "nodes ls"
test "$(wc -l </tmp/nodes.txt)" = 2 || fail "more than one node"
getent hosts gateway | grep -q "^$IP " || fail "getent gateway"

echo "== a clean stop removes the drop-in quickly (no wait on the resolved restart)"
start=$(date +%s)
systemctl stop localdns-agent
test $(($(date +%s) - start)) -lt 8 || fail "agent stop took $(($(date +%s) - start))s"
journalctl -u localdns-agent --no-pager | grep -q 'removing system DNS changes' && fail "error removing DNS changes on stop"
test -e /etc/systemd/resolved.conf.d/localdns.conf && fail "drop-in left after stop"
wait_for 10 "resolved forgets 127.0.0.153" sh -c '! resolvectl dns | grep -q 127.0.0.153'
systemctl start localdns-agent
wait_for 15 "agent back" healthy

echo "== uninstall --purge keeps the main node's name and files"
$L uninstall --purge
test -e /var/lib/localdns-agent && fail "agent state dir left"
test -e /etc/systemd/resolved.conf.d/localdns.conf && fail "resolved drop-in left"
for f in state.json join.token admin.token tls.key server.conf; do
	test -e /var/lib/localdns/$f || fail "server file $f deleted"
done
$L nodes ls | grep -q '^gateway (main) ' || fail "main node name gone after uninstall"

echo "== reinstall without --server: discovery finds the main node on this machine"
$L install --join-token "$TOKEN"
wait_for 20 "agent applied, healthy (discovery)" healthy
$L status | tee /tmp/status.txt
grep -q 'main node: .*(discovered\|remembered)' /tmp/status.txt || fail "not discovered"
grep -q "name:.*gateway.lan → $IP (the main node's own record" /tmp/status.txt || fail "not linked after discovery"
getent hosts fedora-laptop.lan | grep -q '^192.0.2.77 ' || fail "getent after reinstall"
$L uninstall --purge >/dev/null

echo "PASS"
