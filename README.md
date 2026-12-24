# localdns

Stable names for the machines on your LAN — like Tailscale MagicDNS, but
local only: no cloud, no relays, no tunnel.

```
ssh root@test-vm1
ssh root@test-vm1.lan
open http://plex.lan
```

Bare names (`test-vm1`) and full names (`test-vm1.lan`) both work; `plex` is a
custom name defined by the admin.

**Status:** M1–M4 done — the main node (`localdns server`: registry, HTTPS
API, tokens, admin CLI, Docker image), the agent (`localdns agent`: joins,
registers its hostname and LAN IP, heartbeats, follows IP changes, keeps the
name map in sync and cached on disk, `localdns status`), the agent's DNS
responder on loopback (`localdns resolve`) and the OS integration with
`localdns install` / `uninstall` (M4: macOS and Linux). Discovery (no `server`
needed) comes in M5. See [docs/DESIGN.md](docs/DESIGN.md); the macOS
real-machine test is in [docs/TESTING-M4.md](docs/TESTING-M4.md).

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

Go 1.27+. One dependency: `golang.org/x/net/dns/dnsmessage` (DNS wire format).

```
go test ./...
go build -o localdns ./cmd/localdns
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o localdns-linux-amd64 ./cmd/localdns
```

All OS-integration tests run against a temp directory and a fake command
runner; nothing touches the machine's DNS. `scripts/e2e-linux-hosts.sh` runs a
real agent in hosts mode inside a throwaway Docker container (see its header).

## Install the agent on a machine (macOS, Linux with systemd)

Get the join token with `localdns server token` on the main node, then:

```
sudo ./localdns install --server 192.168.1.10 --join-token "ldj1-…"
localdns status
ping test-vm1.lan
ssh root@test-vm1
sudo localdns uninstall
```

`status` should show `os: … applied, healthy`. `uninstall` stops the agent and
undoes every change; `uninstall --purge` also deletes the config and the node
identity.

`install` writes `/etc/localdns/agent.conf` (0600), copies the binary to
`/usr/local/bin/localdns`, installs a launchd daemon
(`/Library/LaunchDaemons/localdns.agent.plist`, log `/var/log/localdns.log`) or a
systemd unit (`localdns-agent.service`) and starts it. Run without root, it and
`uninstall` / `agent --cleanup` only print what they would change and the exact
`sudo` command; they never call sudo themselves.

The running agent (as root) points the OS at its responder — `mode = auto`:

| System | What the agent changes (removed again on stop) |
|---|---|
| macOS | `/etc/resolver/lan` (→ 127.0.0.1 port 5335) + dynamic-store key `State:/Network/Service/localdns/DNS` (search domain `lan`, searched first; in memory only) |
| Linux + systemd-resolved | `/etc/systemd/resolved.conf.d/localdns.conf` (`DNS=127.0.0.153`, `Domains=lan`), then reloads resolved |
| other Linux (`mode = hosts`) | a `# BEGIN localdns … # END localdns` block in `/etc/hosts`, kept in sync with the map |

Every change is recorded in `applied.json` in the state dir before it is made,
so a crashed agent's leftovers are cleaned up on the next start, by
`sudo localdns agent --cleanup`, or by `uninstall`. Files localdns did not write
(no `# managed by localdns` first line) are never changed or deleted. In hosts
mode the block is removed on a clean stop and kept after a crash
(`keep_hosts_on_stop = true` keeps it on stop too). `mode = off` changes nothing.

**VPNs and bare names (macOS).** The full name (`name.lan`) always works. A
bare name is looked up through the search list, and the domains of the
*primary* resolver come first. If a VPN such as Tailscale is the primary
resolver, its domain (`….ts.net`) is searched before `lan`, so a bare name that
exists in both (typically the same machine name) resolves through the VPN.
localdns does not try to take over the primary resolver; `localdns status`
shows a `warn search order` line in this case. Workarounds: use `name.lan`, add
`lan` as a search domain in the VPN's DNS settings (Tailscale admin console →
DNS), or avoid identical machine names. (`search_first = true`, the default,
still puts `lan` before other non-primary search domains.)

## Run the main node locally (try it out)

```
./localdns server -data-dir ./data -listen 127.0.0.1:7053 &
./localdns names add plex 192.168.1.20 --comment "media server" --data-dir ./data
./localdns names ls --data-dir ./data
./localdns status --data-dir ./data
./localdns server token --data-dir ./data
```

The last command prints the join token for agents (keep it secret).

Then run an agent against it, unprivileged, with its own state dir (an
unprivileged agent never changes system DNS; it says so in its log and status). On the
same machine as the server the detected IP would be loopback (rejected), so
pin a LAN-style IP with `-ip`. The DNS responder listens on `127.0.0.1:5335`
on macOS and `127.0.0.153:53` on Linux (port 53 needs root, so pass e.g.
`-listen 127.0.0.153:5335` when trying it unprivileged):

```
cat > agent.conf <<EOF
server     = "127.0.0.1:7053"
join_token = "$(./localdns server token --data-dir ./data)"
EOF
chmod 600 agent.conf
./localdns agent -config agent.conf -state-dir ./agent-state -ip 192.168.1.11 &
./localdns status --state-dir ./agent-state --data-dir ./data
./localdns resolve plex --state-dir ./agent-state
dig @127.0.0.1 -p 5335 plex.lan
```

`status` shows the agent, the main node and the DNS listener; `resolve` and
`dig` both answer `plex.lan. 10 IN A 192.168.1.20`.

`localdns resolve <name>` asks the agent's responder directly (it finds the
address in the agent's status), adds the suffix to bare names and explains
NXDOMAIN / NODATA / REFUSED. The responder answers only for `*.lan` (A records;
other types get an empty answer, unknown names NXDOMAIN) and refuses everything
else. `dig` and `nslookup` bypass macOS's resolver routing, so they always need
`@127.0.0.1 -p 5335`.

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
