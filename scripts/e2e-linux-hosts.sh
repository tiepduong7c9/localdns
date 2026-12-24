#!/bin/sh
# Linux end-to-end test of hosts mode, run inside a throwaway container:
#
#   GOOS=linux GOARCH=$(docker version -f '{{.Server.Arch}}') CGO_ENABLED=0 go build -o dist/localdns-linux ./cmd/localdns
#   docker run --rm --cap-add SYS_ADMIN -v "$PWD/dist/localdns-linux:/localdns:ro" \
#       -v "$PWD/scripts/e2e-linux-hosts.sh:/e2e.sh:ro" alpine:latest sh /e2e.sh
#
# SYS_ADMIN is only needed to unmount Docker's bind-mounted /etc/hosts (an
# atomic rename cannot replace a mount point); on a real machine it is a file.
# Everything happens inside the container; nothing touches the host.
set -eu
L=/localdns
fail() { echo "FAIL: $*"; exit 1; }

cp /etc/hosts /tmp/hosts.orig
umount /etc/hosts
cp /tmp/hosts.orig /etc/hosts
printf '10.0.0.9 printer # foreign entry\n' >> /etc/hosts
cp /etc/hosts /tmp/hosts.before

mkdir -p /tmp/srv
printf 'register_self = false\n' > /tmp/srv/server.conf
$L server -data-dir /tmp/srv -listen 127.0.0.1:7053 2>/tmp/server.log &
sleep 1
TOKEN=$($L server token --data-dir /tmp/srv)
$L names add test-vm1 192.168.1.31 --data-dir /tmp/srv
$L names add media.plex 192.168.1.21 --data-dir /tmp/srv

start_agent() {
	$L agent -server 127.0.0.1:7053 -join-token "$TOKEN" -name box -ip 10.9.9.9 2>>/tmp/agent.log &
	AGENT=$!
	# Wait for this process to report the integration applied (a block left
	# by a crashed run is already there, so the file alone proves nothing).
	for _ in $(seq 50); do
		$L status 2>/dev/null | grep -q "running (pid $AGENT)" &&
			$L status | grep -q 'applied, healthy' && grep -q 'test-vm1.lan' /etc/hosts && return 0
		sleep 0.1
	done
	cat /tmp/agent.log; fail "agent did not apply the hosts block"
}

echo "== start agent (root, mode auto → hosts on a system without systemd-resolved)"
start_agent
cat /etc/hosts
getent hosts test-vm1      | grep -q '^192.168.1.31' || fail "bare name"
getent hosts test-vm1.lan  | grep -q '^192.168.1.31' || fail "fqdn"
getent hosts box           | grep -q '^10.9.9.9'     || fail "own name"
getent hosts media.plex.lan | grep -q '^192.168.1.21' || fail "multi-label"
sleep 1
$L status | tee /tmp/status.txt
grep -q 'os:.*hosts (mode auto) — applied, healthy' /tmp/status.txt || fail "status"

echo "== map change reaches /etc/hosts"
$L names add plex 192.168.1.20 --data-dir /tmp/srv
for _ in $(seq 30); do getent hosts plex >/dev/null && break; sleep 0.1; done
getent hosts plex | grep -q '^192.168.1.20' || fail "new name"

echo "== clean stop removes the block, file otherwise unchanged"
kill -TERM $AGENT; wait $AGENT || true
cmp /etc/hosts /tmp/hosts.before || { cat /etc/hosts; fail "hosts not restored"; }
getent hosts test-vm1 >/dev/null && fail "name still resolves after stop"

echo "== crash keeps the block; status shows it; --cleanup removes it"
start_agent
kill -KILL $AGENT; wait $AGENT 2>/dev/null || true
grep -q 'test-vm1.lan' /etc/hosts || fail "block gone after crash"
$L status | tee /tmp/status.txt
grep -q 'leftover system DNS changes' /tmp/status.txt || fail "leftovers not shown"
$L agent --cleanup
cmp /etc/hosts /tmp/hosts.before || fail "cleanup did not restore hosts"

echo "== crash, then restart reconciles (no duplicate block)"
start_agent
kill -KILL $AGENT; wait $AGENT 2>/dev/null || true
start_agent
[ "$(grep -c 'BEGIN localdns' /etc/hosts)" = 1 ] || fail "duplicate block"
kill -TERM $AGENT; wait $AGENT || true
cmp /etc/hosts /tmp/hosts.before || fail "hosts not restored after restart"

echo "PASS: linux hosts-mode e2e"
