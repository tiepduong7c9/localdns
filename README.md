# localdns

[![CI](https://github.com/tiepduong7c9/localdns/actions/workflows/ci.yml/badge.svg)](https://github.com/tiepduong7c9/localdns/actions/workflows/ci.yml)

Stable names for the machines on your LAN — like Tailscale MagicDNS, but
local only: no cloud, no relays, no tunnel.

```
ssh root@test-vm1
ssh root@test-vm1.lan
open http://plex.lan
```

Bare names (`test-vm1`) and full names (`test-vm1.lan`) both work; `plex` is a
custom name defined by the admin.

## Quick install (agent, macOS and Linux)

With a main node running (see "How it works" below), run this on a new
machine:

```
curl -fsSL https://get.tiepduong.dev/localdns | sh
```

It asks three questions; press Enter at each to take the default:

```text
Join token [blank = approve on the main node]:
Main node address [blank = find it automatically]:
localdns: found a main node at 192.168.1.220 (you confirm it with the approval code).
Name for this machine [fedora-vm]:
localdns: installing the agent v0.4.0 as fedora-vm, main node 192.168.1.220 (…); joining by approval (…)
```

then asks for your sudo password and shows a code:

```text
Waiting for approval on the main node. Code: 482-913
```

On the main node, check that the same code is listed and approve it:

```
sudo localdns pending
sudo localdns approve 482913
```

The new machine then asks:

```text
Approved by the main node. Did you approve code 482-913 on your main node? [y/N]
```

Answer `y` only if you just approved that code; it prints
`Approved as fedora-vm.lan. Installing…` and finishes. Any other answer
installs nothing, pins nothing, and shows the certificate fingerprint of
whatever it talked to (it may have been a fake main node). `sudo localdns deny 482913` refuses a request; requests expire
after 10 minutes; Ctrl-C on the new machine withdraws it and installs
nothing. Approve only the code the new machine shows: if `approve` says no
request with that code is waiting, the new machine is talking to something
else; cancel it there. How the code protects the certificate pin:
[docs/DESIGN.md §18](docs/DESIGN.md#18-join-by-approval-after-v030).

If the main node is not found (this machine's firewall can drop the reply,
as firewalld on Fedora does), it asks for the main node's IP. Run the same
command again later to upgrade; it keeps the settings.

A join token works too and needs no approval: paste it at the first
question. On the main node, `sudo localdns server join-command` prints the
command, the approval steps, the join token to paste, and a non-interactive
form for scripts:

```
curl -fsSL https://get.tiepduong.dev/localdns | sh -s -- --join-token 'ldj1-…' --server 192.168.1.220 --name fedora-vm
```

`https://get.tiepduong.dev/localdns` is the project's install address; it
redirects to [install.sh](install.sh) of the latest release, which also
works directly:

```
curl -fsSL https://github.com/tiepduong7c9/localdns/releases/latest/download/install.sh | sh
```

The script detects the OS (macOS, Linux) and CPU (amd64, arm64), downloads
the release archive and `SHA256SUMS`, stops if the checksum does not match,
and runs `sudo localdns install` with your answers and arguments
(`--join-token`, `--server`, `--name`, `--mode`, …; also
`LOCALDNS_TOKEN`, `LOCALDNS_SERVER`, `LOCALDNS_NAME`). It needs `curl` or
`wget`, `tar` and `sha256sum` or `shasum`. Reading a script before piping it
into a shell is good practice: open [install.sh](install.sh), or download it
first:

```
curl -fsSLo install.sh https://get.tiepduong.dev/localdns
less install.sh
sh install.sh
```

`--version v0.2.0` (or `LOCALDNS_VERSION`) installs a given release's
binary, but the questions come from the script you ran: the short address
runs the latest release's script. To test a pre-release, run that release's
own script, e.g.

```
curl -fsSL https://github.com/tiepduong7c9/localdns/releases/download/v0.4.0-rc.1/install.sh | sh
```

(install.sh prints a note pointing there when the versions differ). `--yes` asks nothing and uses
the defaults, `--approve` joins by approval without asking for a token (it
still needs a terminal for the confirmation), `--dry-run` downloads, checks and asks, then prints the install
command without running it. Join by approval needs a v0.4.0 or later main
node; `approval_join = false` in `server.conf` turns it off. Windows is not
supported yet.

**Status:** M1–M5 done — the main node (`localdns server`: registry, HTTPS
API, tokens, admin CLI, Docker image), the agent (`localdns agent`: joins,
registers its hostname and LAN IP, heartbeats, follows IP changes, keeps the
name map in sync and cached on disk, `localdns status`), the agent's DNS
responder on loopback (`localdns resolve`), the OS integration with
`localdns install` / `uninstall` (M4: macOS and Linux) and main-node discovery
by UDP broadcast, so no `server` address is needed (M5, `localdns discover`).
The main node can also run an agent itself (below), so services there, such
as an HTTPS reverse proxy, resolve `.lan` names too.
See [docs/DESIGN.md](docs/DESIGN.md); real-machine tests are in
[docs/TESTING-M4.md](docs/TESTING-M4.md), [docs/TESTING-M5.md](docs/TESTING-M5.md) and
[docs/TESTING-APPROVAL.md](docs/TESTING-APPROVAL.md) (join by approval).
HTTPS for LAN services with Caddy and a wildcard certificate:
[docs/HTTPS-CADDY.md](docs/HTTPS-CADDY.md).

## How it works

- A **main node** with a static IP (a Synology NAS in Docker, or a Proxmox LXC
  container, see below) runs `localdns server`
  and holds the registry of names → IPs.
- Every other machine runs `localdns agent` (M2+). The agent registers its hostname
  and LAN IP, keeps the full name map in sync (changes arrive in seconds), caches
  it on disk, and answers `*.lan` lookups from a tiny DNS server on loopback.
- The OS is pointed at that responder (macOS `/etc/resolver` + search domain,
  Linux systemd-resolved), or a managed block is written to `/etc/hosts`.
- Agents find the main node by UDP broadcast (port 7054) if no address is
  configured, and remember it. The API is HTTPS with a self-signed
  certificate, pinned through the join token or, for a machine joined by
  approval, through the 6-digit code the admin confirmed (DESIGN.md §18); a
  discovered server is used only if its certificate matches that pin.

## Download

Prebuilt static binaries for Linux and macOS (amd64 and arm64) are on the
[Releases page](https://github.com/tiepduong7c9/localdns/releases), one
`localdns_<version>_<os>_<arch>.tar.gz` per platform plus `SHA256SUMS`. For
example, version 0.1.0 on an Apple Silicon Mac:

```
curl -LO https://github.com/tiepduong7c9/localdns/releases/download/v0.1.0/localdns_0.1.0_darwin_arm64.tar.gz
curl -LO https://github.com/tiepduong7c9/localdns/releases/download/v0.1.0/SHA256SUMS
shasum -a 256 --ignore-missing -c SHA256SUMS
tar -xzf localdns_0.1.0_darwin_arm64.tar.gz
./localdns version
```

On Linux use `sha256sum --ignore-missing -c SHA256SUMS` for the check. Use
`darwin_amd64` on Intel Macs, `linux_amd64` or `linux_arm64` on Linux. A
binary downloaded with a browser on macOS is quarantined by Gatekeeper; the
`curl` download above is not. Then continue with "Install the agent" below.
(The "Quick install" script above does all of this for you.)

The main node's Docker image is `ghcr.io/tiepduong7c9/localdns` (linux/amd64
and linux/arm64), tagged with the release version (`0.1.0`, `0.1`) and
`latest`; `edge` follows the main branch. See "Synology" below.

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
`sh scripts/e2e-docker-discovery.sh` tests discovery with real broadcasts
between containers on a throwaway Docker network. `sh scripts/e2e-main-node.sh`
boots systemd and systemd-resolved in a throwaway container and runs the main
node and an agent side by side (install, `getent`, Caddy with `.lan`
upstreams, uninstall).

GitHub Actions (`.github/workflows`) runs gofmt, `go vet` and
`go test -race` on Linux and macOS for every push and pull request,
cross-builds all four release targets, and checks `install.sh` (shellcheck,
plus `scripts/test-install-sh.sh`: a dry run against fake releases, including
a checksum mismatch). Pushing a tag `vX.Y.Z` builds the release archives,
creates the GitHub Release with `install.sh` attached and publishes the
Docker image.

## Install the agent on a machine (macOS, Linux with systemd)

The quickest way is `curl -fsSL https://get.tiepduong.dev/localdns | sh`
("Quick install" above). By hand, either run `sudo ./localdns install` and
approve the code it shows on the main node (`localdns approve <code>`) and
answer `y` on the machine, or
get the join token with `localdns server token` on the main node, then:

```
sudo ./localdns install --join-token "ldj1-…"
localdns status
ping test-vm1.lan
ssh root@test-vm1
sudo localdns uninstall
```

Without `--server` the agent finds the main node by broadcast (below); add
`--server 192.168.1.10` to use a fixed address instead (discovery is then off).
`status` should show `main node: … (discovered) — connected` and
`os: … applied, healthy`. `uninstall` stops the agent and
undoes every change; `uninstall --purge` also deletes the config and the node
identity.

`install` writes `/etc/localdns/agent.conf` (0600), keeps the agent's state
in `/var/lib/localdns-agent` (Linux; agents installed by v0.1 keep
`/var/lib/localdns`) or `/Library/Application Support/localdns` (macOS), copies the binary to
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

### On the main node itself

The main node's machine can run an agent too, so programs there (a reverse
proxy such as Caddy, `ssh`, scripts) resolve `.lan` names. Install it with
the server's loopback address, as root on the main node:

```
localdns install --server 127.0.0.1:7053 --join-token "$(localdns server token)"
localdns status
```

No `--ip` is needed: with the server on loopback the agent registers the
machine's LAN address. It does not get a second name either: the server sees
the connection come from its own machine and links the agent to the main
node's own record (`self_name` / `self_ip` in `server.conf`), so there is one
name, no `-2` duplicate and no warning. `status` then shows the agent
(`name: … (the main node's own record …)`) and the main node (`own name: …
(the agent on the main node is linked to it)`); `nodes ls` marks the record
`(main, agent)`. `localdns uninstall` only unlinks it: the main node keeps
its name and its data dir is not touched. Details and the Proxmox steps:
[docs/DEPLOY-PROXMOX.md](docs/DEPLOY-PROXMOX.md) step 9.

## Finding the main node (discovery)

With `server` empty in `agent.conf`, the agent sends a small UDP query to port
7054 on every LAN interface's broadcast address (e.g. `192.168.1.255`) and to
`255.255.255.255`, three times one second apart, then backs off up to 60 s.
VPN, tunnel, container and loopback interfaces are skipped. The main node
answers with its API address and certificate fingerprint. The agent uses an
answer only if the fingerprint matches its join token **and** a TLS connection
pinned to that fingerprint succeeds, so a forged answer cannot redirect it. If
several main nodes with the same certificate answer, the lowest address wins
(and it is logged).

The address found is saved in `agent.json` and used directly on the next
start (`(remembered)` in `status`). The agent searches again only after the
main node has been unreachable for 2 minutes (and at least 4 requests failed);
it then switches only to a server with the same certificate, keeping its node
identity.

The main node answers only queries padded to at least the size of its answer
(no traffic amplification), rate-limits answers per sender and in total, and
ignores anything malformed. It listens on `0.0.0.0:7054`; set
`discovery = ""` in `server.conf` to turn it off, or `advertise = "IP[:port]"`
to hand out a fixed address.

**Firewalls on the agent's machine (Fedora, RHEL).** The main node answers a
broadcast with a unicast reply, which matches no outgoing connection, so a
stateful firewall such as firewalld drops it and discovery finds nothing
(while `localdns discover --target <main-node-IP>` works). Either install
that agent with `--server <main-node-IP>`, or allow the replies once:

```
sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source-port port="7054" protocol="udp" accept'
sudo firewall-cmd --reload
```

To see what answers on a LAN (changes nothing; run with sudo so it can read the
join token from `agent.conf`, or pass `--join-token`):

```
sudo localdns discover
```

It prints the addresses it broadcast to, the skipped interfaces and one line
per answer with `MATCH` (fingerprint equals the join token's) and `TLS`
(pinned connection works); the one an agent would use is marked `← chosen`.
`--target 192.168.1.10` asks one address directly instead of broadcasting.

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
unprivileged agent never changes system DNS; it says so in its log and status).
It runs on the server's machine, so it is linked to the main node's own
record (the machine's name and LAN address, `register_self`). The DNS
responder listens on `127.0.0.1:5335`
on macOS and `127.0.0.153:53` on Linux (port 53 needs root, so pass e.g.
`-listen 127.0.0.153:5335` when trying it unprivileged):

```
cat > agent.conf <<EOF
server     = "127.0.0.1:7053"
join_token = "$(./localdns server token --data-dir ./data)"
EOF
chmod 600 agent.conf
./localdns agent -config agent.conf -state-dir ./agent-state &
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

On a real agent machine, put `join_token` (and optionally `server` and `name`)
in `/etc/localdns/agent.conf`; the agent keeps its identity in `agent.json` (0600),
the last map in `map.json` and its live status in `status.json` in its state dir
(`/var/lib/localdns-agent` on Linux, separate from the server's data dir).

The data dir holds `state.json`, `tls.crt`/`tls.key`, `join.token` and
`admin.token`. Admin commands read `admin.token` from it; from another machine
use `--server <main-node-ip> --admin-token-file <file>` (or `LOCALDNS_ADMIN_TOKEN`).

## Synology (Docker, Container Manager)

No build and no source code on the NAS: Container Manager pulls the published
image `ghcr.io/tiepduong7c9/localdns:latest` (amd64 and arm64 NAS models).

1. In File Station create a folder, e.g. `/volume1/docker/localdns`, with a
   `data` subfolder, and put this repo's `docker-compose.yml` in it.
2. Create `data/server.conf` with at least the NAS's own address (use its real
   IP), for example `self_ip = "192.168.1.10"` and `self_name = "main-node"`, one
   setting per line.
3. Over SSH, give the data folder to the container's user (uid 65532) once:

   ```
   sudo chown -R 65532:65532 /volume1/docker/localdns/data
   ```

4. Container Manager → Project → Create, path `/volume1/docker/localdns`,
   "Use existing docker-compose.yml", and start it.
5. Get the join token for the agents:

   ```
   sudo docker exec localdns /localdns server token
   ```

To update later, run `sudo docker compose pull` and then
`sudo docker compose up -d` over SSH in that folder. Details, the
alternative of running as your DSM user instead of chown, and admin via
`docker exec`: DESIGN.md §12.

Host networking (`network_mode: host`, already set in the compose file) is
required: broadcasts never reach a container on Docker's bridge network, and
the API address it hands out would be the container's. If the DSM firewall is
on (Control Panel → Security → Firewall), allow 7053/tcp and 7054/udp from the
LAN. The real-LAN test procedure is in [docs/TESTING-M5.md](docs/TESTING-M5.md).

## Proxmox LXC (native, systemd)

The main node can also run as a plain binary under systemd, for example in a
small unprivileged Ubuntu or Debian container on Proxmox with a static IP.
The hardened unit file is `packaging/systemd/localdns-server.service`; the
step-by-step guide (template, container, firewall, user, data dir, checks,
backups) is [docs/DEPLOY-PROXMOX.md](docs/DEPLOY-PROXMOX.md).
