#!/bin/sh
# End-to-end test of "main node + agent on the same machine" with real
# systemd and systemd-resolved, in a throwaway Debian container:
#
#   sh scripts/e2e-main-node.sh
#
# It builds a small image (debian:13 + systemd, systemd-resolved, curl; a
# Caddy binary copied from the caddy:2-alpine image), boots systemd in a
# privileged container, installs the main node with the repo's unit
# (packaging/systemd/localdns-server.service), then runs
# scripts/e2e-main-node-inner.sh inside: `localdns install` against
# 127.0.0.1 and by discovery, the link to the main node's own name, getent
# and Caddy resolving .lan upstreams through the resolved stub, uninstall
# keeping the main node's files. Everything happens inside the container
# (privileged only for systemd and to replace Docker's /etc/resolv.conf
# mount); nothing touches the host's network settings. Removed at the end
# unless KEEP=1.
set -eu
cd "$(dirname "$0")/.."
ARCH=$(docker version -f '{{.Server.Arch}}')
WORK=$(mktemp -d)
NAME=localdns-e2e-main
IMAGE=localdns-e2e-main:local
cleanup() {
	[ "${KEEP:-0}" = 1 ] || docker rm -f "$NAME" >/dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap cleanup EXIT

GOOS=linux GOARCH="$ARCH" CGO_ENABLED=0 go build -o "$WORK/localdns" ./cmd/localdns
cid=$(docker create caddy:2-alpine)
docker cp "$cid:/usr/bin/caddy" "$WORK/caddy" >/dev/null
docker rm "$cid" >/dev/null
cp packaging/systemd/localdns-server.service scripts/e2e-main-node-inner.sh "$WORK/"

cat > "$WORK/boot.sh" <<'EOF'
#!/bin/sh
# Docker bind-mounts /etc/resolv.conf; on a real Ubuntu/Debian machine with
# systemd-resolved it is a symlink to the stub file. Recreate that.
umount /etc/resolv.conf 2>/dev/null || true
ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
exec /lib/systemd/systemd
EOF

cat > "$WORK/Dockerfile" <<'EOF'
FROM debian:13
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        systemd systemd-sysv systemd-resolved dbus curl ca-certificates iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && systemctl enable systemd-resolved
COPY localdns caddy /usr/local/bin/
COPY localdns-server.service /etc/systemd/system/
COPY e2e-main-node-inner.sh boot.sh /
STOPSIGNAL SIGRTMIN+3
CMD ["/bin/sh", "/boot.sh"]
EOF

docker build -q -t "$IMAGE" "$WORK" >/dev/null
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --hostname localdns --privileged --cgroupns=private \
	--tmpfs /run --tmpfs /run/lock "$IMAGE" >/dev/null

for _ in $(seq 60); do
	state=$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)
	case "$state" in running | degraded) break ;; esac
	sleep 1
done
echo "systemd: $state"
docker exec "$NAME" sh /e2e-main-node-inner.sh
