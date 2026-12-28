# M5 real-LAN test: discovery (main node + this Mac)

**Status:** partly run (2026-12-25) with the main node as a native systemd
service in a Proxmox LXC: `install` without `--server` found it by broadcast
and verified its certificate. Automated tests pass, including real broadcasts
between containers on a Docker bridge network (`scripts/e2e-docker-discovery.sh`).

The main node can be **Docker on the NAS** (step 1 below) or **native in a
Proxmox LXC container** ([DEPLOY-PROXMOX.md](DEPLOY-PROXMOX.md); then skip
step 1, get the token there, and in step 6 use
`localdns status --data-dir /var/lib/localdns`, `localdns server token --data-dir /var/lib/localdns`,
`systemctl stop localdns-server` / `systemctl start localdns-server` and
`journalctl -u localdns-server` in the container instead of the `docker` commands).
What the test checks: the main node receiving broadcasts, and macOS sending
them out of the right interface while Tailscale is connected.

About 15 minutes (plus 3 minutes of waiting in step 6). It installs the agent
on this Mac, which changes system DNS while it runs, like the M4 test;
`sudo localdns uninstall --purge` (step 7) undoes it.

The code blocks contain only commands (no `# comments`: zsh does not treat
them as comments when pasted). Replace `<MAIN-NODE-IP>` (the main node's IP), `<NAS-IP>` and `<nas-user>` with your
values. Mac commands run from the repo root.

## 1. Update the main node on the NAS

The compose file now pulls the published image
`ghcr.io/tiepduong7c9/localdns:latest` instead of building from source. Copy
the new `docker-compose.yml` into the NAS folder you used before (e.g.
`/volume1/docker/localdns`, with File Station or scp); leave the `data` folder
alone (it holds the certificate and tokens).

**A. The image is published** (a release tag was pushed, or `edge` for the
main branch; the GHCR package must be public). Over SSH on the NAS:

```sh
cd /volume1/docker/localdns && sudo docker compose pull && sudo docker compose up -d
```

**B. Not published yet:** build the image on the NAS from a copy of the
source under the same name, so compose uses it instead of pulling. From the
Mac, if SSH is enabled on the NAS:

```sh
rsync -av --exclude .git --exclude data --exclude dist ./ <nas-user>@<NAS-IP>:/volume1/docker/localdns/
```

Then over SSH on the NAS:

```sh
cd /volume1/docker/localdns && sudo docker build -t ghcr.io/tiepduong7c9/localdns:latest . && sudo docker compose up -d
```

Check that the discovery responder started (on the NAS, over SSH):

```sh
sudo docker logs localdns 2>&1 | grep -i discovery
sudo docker exec localdns /localdns status
```

Expected, in the log and at the end of `status`:

```text
... msg="discovery responder listening" addr=0.0.0.0:7054 advertise="auto (the address facing each agent) :7053"
discovery:     udp 0.0.0.0:7054 — 0 queries: 0 answered, 0 malformed, 0 ignored, 0 rate-limited
```

If the DSM firewall is on, allow 7054/udp (and 7053/tcp) from the LAN:
Control Panel → Security → Firewall → Edit Rules.

Copy the join token for the next steps:

```sh
sudo docker exec localdns /localdns server token
```

## 2. One discovery round from the Mac (changes nothing)

Paste the token between the quotes:

```sh
go build -o localdns ./cmd/localdns
TOKEN='ldj1-paste-the-token-here'
./localdns discover --join-token "$TOKEN"
```

Expected (addresses differ; `utun*` = Tailscale and other tunnels are skipped):

```text
sent to:   192.168.1.255:7054 (en0), 255.255.255.255:7054
skipped:   lo0 (loopback), utun0 (point-to-point), awdl0 (VPN/virtual), …
pinned:    <fingerprint> (from --join-token)

API                FROM               HOST  FINGERPRINT    MATCH  TLS
<MAIN-NODE-IP>:7053      <MAIN-NODE-IP>:7054      …     <fingerprint>  yes    yes  ← chosen
```

If it says `no answers`: see Troubleshooting at the end. Running it again
should give the same result; `status` on the main node now counts the queries.

## 3. Install the agent without --server

If the M4 agent is still installed, remove it first with
`sudo localdns uninstall --purge`. Then:

```sh
sudo ./localdns install --join-token "$TOKEN"
```

(The one-line install does the same from a release:
`curl -fsSL https://github.com/tiepduong7c9/localdns/releases/latest/download/install.sh | sh -s -- --join-token "$TOKEN"`;
`localdns server join-command --no-server` on the main node prints it.)

Expected among the output:

```text
note: no --server given: the agent will find the main node by UDP broadcast (port 7054),
  accept it only if its certificate matches the join token, and remember the address.
...
Found the main node at <MAIN-NODE-IP>:7053 (certificate verified).
```

## 4. Checks

```sh
localdns status
ping -c 1 "$(scutil --get LocalHostName | tr 'A-Z' 'a-z').lan"
```

Expected in `status`:

```text
main node:  <MAIN-NODE-IP>:7053 (discovered) — connected, last contact …
discovery:  found <MAIN-NODE-IP>:7053 … ago — udp 7054, 1 round this run
os:         macos-resolver (mode auto) — applied, healthy …
```

The ping resolves this Mac's own `.lan` name to its LAN IP. On the NAS,
`sudo docker exec localdns /localdns nodes ls` lists the Mac.

## 5. Restart: the remembered address is used

```sh
sudo launchctl kickstart -k system/localdns.agent
sleep 3
localdns status
```

Expected:

```text
main node:  <MAIN-NODE-IP>:7053 (remembered) — connected, …
discovery:  using the remembered address (no search needed) — udp 7054, 0 rounds this run
```

## 6. Main node away for 3 minutes (rediscovery)

On the NAS (or `systemctl stop localdns-server` in the LXC):

```sh
sudo docker stop localdns
```

Wait 3 minutes, then on the Mac:

```sh
localdns status
```

Expected (the agent searches after 2 minutes unreachable; names keep
resolving from the cache meanwhile):

```text
main node:  <MAIN-NODE-IP>:7053 (remembered) — unreachable since …
discovery:  main node unreachable, searching by broadcast — udp 7054, N rounds this run, next in …
              last result: main node not found: no answer to the broadcast …
```

Start the main node again on the NAS (or `systemctl start localdns-server` in the LXC):

```sh
sudo docker start localdns
```

Within about a minute `localdns status` on the Mac shows `connected` again,
and the log has `rediscovery found the same address`:

```sh
localdns status
grep -i discover /var/log/localdns.log | tail -5
```

## 7. Clean up (optional)

Keep the agent installed if you want to use it. To remove everything:

```sh
sudo localdns uninstall --purge
rm -f localdns
```

## Troubleshooting

- `discover` gets `no answers`, but `curl -k https://<MAIN-NODE-IP>:7053/v1/health`
  works: broadcasts do not reach the container. Check `network_mode: host` in
  `docker-compose.yml` (Container Manager → Project → localdns → YAML) and the
  DSM firewall (7054/udp). `./localdns discover --join-token "$TOKEN" --target <MAIN-NODE-IP>`
  sends a unicast query: if that answers, only broadcast is blocked.
- `MATCH no`: the token is from another server (or the NAS certificate was
  regenerated); get the token again with `server token`.
- `MATCH yes` but `TLS no`: something else answers on that address, or 7053/tcp
  is blocked.
- The Mac is on a second network (Ethernet + Wi-Fi): `discover` lists both
  broadcast addresses; the agent uses whichever answers with the right
  certificate.
