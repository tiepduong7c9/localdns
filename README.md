# localdns

Stable names for the machines on your LAN — like Tailscale MagicDNS, but
local only: no cloud, no relays, no tunnel.

```
ssh root@test-vm1        # bare name
ssh root@test-vm1.lan    # full name
open http://plex.lan     # custom name defined by the admin
```

**Status:** M1 + M2 done — the main node (`localdns server`: registry, HTTPS
API, tokens, admin CLI, Docker image) and the agent (`localdns agent`: joins,
registers its hostname and LAN IP, heartbeats, follows IP changes, keeps the
name map in sync and cached on disk, `localdns status`). The local DNS
responder, OS integration and discovery come in M3–M5, so names do not resolve
on the machine yet. See [docs/DESIGN.md](docs/DESIGN.md).

## How it works

- A **main node** (a Synology NAS with a static IP, in Docker) runs `localdns server`
  and holds the registry of names → IPs.
- Every other machine runs `localdns agent` (M2+). The agent registers its hostname
  and LAN IP, keeps the full name map in sync (changes arrive in seconds), caches
  it on disk, and answers `*.lan` lookups from a tiny DNS server on loopback.
- The OS is pointed at that responder (macOS `/etc/resolver` + search domain,
  Linux systemd-resolved), or a managed block is written to `/etc/hosts`.
- Agents find the main node by UDP broadcast if no address is configured.
  A join token is always required; the API is HTTPS with a self-signed
  certificate pinned through the token.

## Build and test

Go 1.27+, standard library only.

```
go test ./...
go build -o localdns ./cmd/localdns
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o localdns-linux-amd64 ./cmd/localdns
```

## Run the main node locally (try it out)

```
./localdns server -data-dir ./data -listen 127.0.0.1:7053 &
./localdns names add plex 192.168.1.20 --comment "media server" --data-dir ./data
./localdns names ls --data-dir ./data
./localdns status --data-dir ./data
./localdns server token --data-dir ./data     # join token for agents (keep it secret)
```

Then run an agent against it, unprivileged, with its own state dir. On the
same machine as the server the detected IP would be loopback (rejected), so
pin a LAN-style IP with `-ip`:

```
cat > agent.conf <<EOF
server     = "127.0.0.1:7053"
join_token = "$(./localdns server token --data-dir ./data)"
EOF
chmod 600 agent.conf
./localdns agent -config agent.conf -state-dir ./agent-state -ip 192.168.1.11 &
./localdns status --state-dir ./agent-state --data-dir ./data   # agent + main node
```

On a real agent machine, put `server`, `join_token` (and optionally `name`) in
`/etc/localdns/agent.conf`; the agent keeps its identity in `agent.json` (0600),
the last map in `map.json` and its live status in `status.json` in its state dir.

The data dir holds `state.json`, `tls.crt`/`tls.key`, `join.token` and
`admin.token`. Admin commands read `admin.token` from it; from another machine
use `--server <nas-ip> --admin-token-file <file>` (or `LOCALDNS_ADMIN_TOKEN`).

## Synology (Docker, Container Manager)

`Dockerfile` + `docker-compose.yml` in this repo: copy the repo to e.g.
`/volume1/docker/localdns`, create a Container Manager project from that folder,
and it builds and starts the server with host networking and `./data` as the
data volume. Details, permissions and admin via `docker exec`: DESIGN.md §12.
