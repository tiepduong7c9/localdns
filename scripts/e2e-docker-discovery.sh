#!/bin/sh
# End-to-end test of main-node discovery (M5) with real UDP broadcast on a
# throwaway Docker bridge network. Run from the repo root on a machine with
# Docker:
#
#   sh scripts/e2e-docker-discovery.sh
#   E2E_REDISCOVER=1 sh scripts/e2e-docker-discovery.sh   (adds the ~2.5 min server-move test)
#
# Containers: the main node, a rogue main node (other certificate) that also
# answers, and agents in discovery mode. Everything happens inside Docker's
# own network; the host's network settings are not touched. The network and
# containers are removed at the end.
set -eu
NET=localdns-m5-e2e
SUBNET=172.29.53
IMG=alpine:latest
BIN="$PWD/dist/localdns-linux"
fail() { echo "FAIL: $*"; exit 1; }

cleanup() {
	docker rm -f ldm5-server ldm5-server2 ldm5-rogue ldm5-agent >/dev/null 2>&1 || true
	docker volume rm ldm5-data ldm5-rogue-data >/dev/null 2>&1 || true
	docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

echo "== build linux binary"
ARCH=$(docker version -f '{{.Server.Arch}}')
GOOS=linux GOARCH="$ARCH" CGO_ENABLED=0 go build -o "$BIN" ./cmd/localdns

docker network create --subnet "$SUBNET.0/24" "$NET" >/dev/null
docker volume create ldm5-data >/dev/null

# server NAME IP VOLUME-OR-DIR: a main node with discovery on 0.0.0.0:7054.
server() {
	docker run -d --name "$1" --hostname "$1" --network "$NET" --ip "$2" -v "$BIN:/localdns:ro" -v "$3:/data" "$IMG" \
		sh -c 'printf "register_self = false\n" > /data/server.conf && exec /localdns server -data-dir /data' >/dev/null
}
server ldm5-server "$SUBNET.10" ldm5-data
server ldm5-rogue "$SUBNET.30" ldm5-rogue-data

TOKEN=""
for _ in $(seq 50); do
	TOKEN=$(docker exec ldm5-server /localdns server token --data-dir /data 2>/dev/null) && break
	sleep 0.2
done
[ -n "$TOKEN" ] || fail "no join token"
for _ in $(seq 50); do
	docker logs ldm5-server 2>&1 | grep -q 'discovery responder listening' &&
		docker logs ldm5-rogue 2>&1 | grep -q 'discovery responder listening' && break
	sleep 0.2
done

echo "== localdns discover (broadcast from a third container)"
docker run --rm --network "$NET" -v "$BIN:/localdns:ro" "$IMG" /localdns discover --join-token "$TOKEN" --wait 3s | tee dist/ldm5-discover.txt
grep -q "^$SUBNET.10:7053 .* yes *yes *← chosen" dist/ldm5-discover.txt || fail "real server not chosen"
grep -q "^$SUBNET.30:7053 .* no " dist/ldm5-discover.txt || fail "rogue server not listed as mismatch"
grep -q "sent to:.*$SUBNET.255:7054 (eth0), 255.255.255.255:7054" dist/ldm5-discover.txt || fail "broadcast targets"

echo "== agent without server finds the main node"
docker run -d --name ldm5-agent --hostname box --network "$NET" -v "$BIN:/localdns:ro" "$IMG" \
	/localdns agent -state-dir /s -join-token "$TOKEN" -mode off -listen 127.0.0.153:5335 >/dev/null
wait_status() {
	for _ in $(seq 100); do
		docker exec ldm5-agent /localdns status --state-dir /s 2>/dev/null | grep -q "$1" && return 0
		sleep 0.2
	done
	docker exec ldm5-agent /localdns status --state-dir /s || true
	docker logs ldm5-agent 2>&1 | tail -20
	fail "agent status never showed: $1"
}
wait_status "main node: *$SUBNET.10:7053 (discovered) — connected"
docker exec ldm5-agent /localdns status --state-dir /s
docker exec ldm5-server /localdns nodes ls --data-dir /data | grep -q '^box ' || fail "box not registered"
docker exec ldm5-rogue /localdns nodes ls --data-dir /data | grep -q 'box' && fail "box registered with the rogue"
docker exec ldm5-agent /localdns resolve box --dns 127.0.0.153:5335 | grep -q "$SUBNET" || fail "own name"

echo "== restart: the remembered address is used"
docker restart ldm5-agent >/dev/null
wait_status "main node: *$SUBNET.10:7053 (remembered) — connected"
docker exec ldm5-server /localdns status --data-dir /data | tee dist/ldm5-srv.txt
grep -q 'discovery: *udp 0.0.0.0:7054' dist/ldm5-srv.txt || fail "server discovery status"

if [ "${E2E_REDISCOVER:-}" = 1 ]; then
	echo "== main node moves to another IP (same data); agent rediscovers after ~2 min"
	docker rm -f ldm5-server >/dev/null
	docker rm -f ldm5-rogue >/dev/null
	server ldm5-server2 "$SUBNET.20" ldm5-data
	for _ in $(seq 900); do
		docker exec ldm5-agent /localdns status --state-dir /s 2>/dev/null | grep -q "main node: *$SUBNET.20:7053 (discovered) — connected" && break
		sleep 0.2
	done
	docker exec ldm5-agent /localdns status --state-dir /s | tee dist/ldm5-moved.txt
	grep -q "main node: *$SUBNET.20:7053 (discovered) — connected" dist/ldm5-moved.txt || fail "no switch to the moved server"
	docker logs ldm5-agent 2>&1 | grep -q 'registered' && [ "$(docker logs ldm5-agent 2>&1 | grep -c 'msg=registered')" -le 1 ] || fail "agent re-registered instead of keeping its key"
fi

echo "PASS"
