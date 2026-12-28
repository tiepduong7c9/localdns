# Deploy the main node in a Proxmox LXC container (native, systemd)

An alternative to Docker on the NAS: the main node runs as a plain binary
under systemd in a small unprivileged container (Ubuntu 24.04/26.04 or
Debian 12/13). It needs about 20 MB of RAM and no internet access after setup.

The code blocks contain only commands (no `# comments`: zsh does not treat
them as comments when pasted). Replace these values with yours:

- `<CTID>`: container ID, e.g. `120`
- `192.168.1.220/24`: the container's static IP and prefix
- `192.168.1.1`: your router (gateway and DNS)
- `<template>`: the template file name from step 1

Commands marked **Proxmox host** run in the Proxmox shell (Datacenter → node →
Shell, or SSH as root). Commands marked **container** run inside it
(`pct enter <CTID>` on the host, or the container's Console in the UI); they
run as root there, so no `sudo`.

## 1. Download a container template

In the UI: node → `local` storage → CT Templates → Templates → pick
`ubuntu-24.04-standard` (or 26.04, or `debian-12-standard`/`debian-13-standard`)
→ Download.

Or on the **Proxmox host**:

```sh
pveam update
pveam available --section system | grep -E 'ubuntu|debian'
```

Then download the one you want, using the exact name from the list:

```sh
pveam download local <template>
```

## 2. Create the container

In the UI: Create CT → Unprivileged container: on, Nesting: on → template from
step 1 → disk 2 GB → 1 core → 256 MB memory → Network: bridge `vmbr0`, IPv4
static `192.168.1.220/24`, gateway `192.168.1.1` → DNS: your router.
After creating it: Options → Start at boot: yes.

Or on the **Proxmox host** (the root password is asked interactively;
`--ssh-public-keys <file>` adds an SSH key instead or as well):

```sh
pct create <CTID> local:vztmpl/<template> --hostname main-node --unprivileged 1 --features nesting=1 --cores 1 --memory 256 --swap 256 --rootfs local-lvm:2 --net0 name=eth0,bridge=vmbr0,ip=192.168.1.220/24,gw=192.168.1.1 --nameserver 192.168.1.1 --onboot 1 --password
pct start <CTID>
```

A static IP matters: agents remember the main node's address, and an admin
on another machine uses it with `--server`. (Discovery still finds the
container if its address changes, after about 2 minutes.)

`nesting=1` lets systemd's sandboxing in the unit file work in an
unprivileged container; Proxmox turns it on by default for new unprivileged
containers in the UI.

## 3. Firewall (only if the Proxmox firewall is enabled)

The Proxmox firewall is off by default. If it is on for this container
(container → Firewall → Options → Firewall: Yes), add two rules under
container → Firewall → Add:

- Direction `in`, Action `ACCEPT`, Protocol `tcp`, Dest. port `7053` (API)
- Direction `in`, Action `ACCEPT`, Protocol `udp`, Dest. port `7054` (discovery broadcasts)

The same rules in `/etc/pve/firewall/<CTID>.fw` on the host:

```text
[RULES]
IN ACCEPT -p tcp -dport 7053 -log nolog
IN ACCEPT -p udp -dport 7054 -log nolog
```

The Ubuntu/Debian templates have no firewall active inside the container.

## 4. Put the binary into the container

**From a release** (once a version is tagged), in the **container**. Use
`arm64` instead of `amd64` on an ARM Proxmox host, and the version from the
Releases page:

```sh
apt-get update && apt-get install -y curl ca-certificates
cd /tmp && curl -LO https://github.com/tiepduong7c9/localdns/releases/download/v0.1.0/localdns_0.1.0_linux_amd64.tar.gz
curl -LO https://github.com/tiepduong7c9/localdns/releases/download/v0.1.0/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
tar -xzf localdns_0.1.0_linux_amd64.tar.gz localdns
install -m 755 localdns /usr/local/bin/localdns
```

**Or build it on the Mac** (repo root) and copy it to the Proxmox host:

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o dist/localdns-linux-amd64 ./cmd/localdns
scp dist/localdns-linux-amd64 root@<proxmox-host>:/root/localdns
```

then on the **Proxmox host**:

```sh
pct push <CTID> /root/localdns /usr/local/bin/localdns --perms 755
```

If the container has SSH with your key, `scp` straight to
`root@192.168.1.220:/usr/local/bin/localdns` works too (then
`chmod 755 /usr/local/bin/localdns` in the container).

Check, in the **container**:

```sh
localdns version
```

## 5. User, data dir and config

In the **container**:

```sh
useradd --system --home-dir /var/lib/localdns --no-create-home --shell /usr/sbin/nologin localdns
install -d -m 700 -o localdns -g localdns /var/lib/localdns
printf 'self_name = "main-node"\nself_ip = "192.168.1.220"\n' > /var/lib/localdns/server.conf
chown localdns:localdns /var/lib/localdns/server.conf
```

`self_ip` is the address registered for the main node's own name
(`main-node.lan` here); without it the server guesses from its interfaces.
`self_name` defaults to the hostname. `localdns` and `localhost` are reserved
names: with such a hostname, set another `self_name`, or the main node does
not register its own name (the journal shows `register_self failed`). Other keys (`suffix`, `node_expiry`, …)
are in DESIGN.md §10.

To rename the main node later, change `self_name` and run
`systemctl restart localdns-server`: its one record is renamed in place, so
the old name disappears from every agent's map (no `localdns nodes rm` needed).

The data dir holds the TLS key, the tokens and the registry; it must stay
owned by `localdns` and `0700`.

## 6. The systemd service

The unit file is in the repo: `packaging/systemd/localdns-server.service`.
Copy it like the binary (with `pct push <CTID> <file> /etc/systemd/system/localdns-server.service`),
or create it in the **container** with `nano /etc/systemd/system/localdns-server.service`
and paste the file's content. Then in the **container**:

```sh
systemctl daemon-reload
systemctl enable --now localdns-server
```

It runs as `localdns`, may write only to `/var/lib/localdns`, cannot gain
privileges, and is restarted if it crashes.

## 7. Checks

In the **container**:

```sh
systemctl status localdns-server
journalctl -u localdns-server -n 20
localdns status --data-dir /var/lib/localdns
```

Expected in the journal:

```text
... msg="discovery responder listening" addr=0.0.0.0:7054 ...
```

and in `status` a `discovery:` line `udp 0.0.0.0:7054 — …`.

The join token for agents:

```sh
localdns server token --data-dir /var/lib/localdns
```

Both commands read the tokens from the data dir; as root that works directly.
Then install the agent on each machine. The quickest way is the one-line
install with join by approval; this prints it, with the join token as the
alternative and the container's address:

```sh
localdns server join-command --data-dir /var/lib/localdns
```

```text
On the new machine (macOS or Linux), run:

  curl -fsSL https://get.tiepduong.dev/localdns | sh

press Enter at the join token question, and approve it here with:

  localdns pending
  localdns approve <code>

Main node address, if it is not found automatically: 192.168.1.220

Or paste this join token when asked (no approval needed):

  ldj1-…

Non-interactive (scripts):

  curl -fsSL https://github.com/tiepduong7c9/localdns/releases/download/v0.4.0/install.sh | sh -s -- --join-token ldj1-… --server 192.168.1.220
```

On the new Mac or Linux machine, run the short command, press Enter at the
token question, leave the address blank (it finds the container by
broadcast; if this machine's firewall blocks that, it asks for the IP),
accept or change the name and enter the sudo password. It shows a code such
as `482-913`. In the container:

```sh
localdns pending
localdns approve 482913
```

`pending` lists the code with the machine's name, hostname, OS and address;
approve only the code the new machine shows (`--name other-name` picks
another name, `localdns deny 482913` refuses it). Then answer `y` on the new
machine when it asks whether you approved that code; any other answer
installs nothing. Requests expire after 10
minutes. The server log has a line for every request, approval and denial:

```sh
journalctl -u localdns-server | grep 'join request'
```

and `localdns status` lists the recent decisions. To allow only join
tokens, add `approval_join = false` to `/var/lib/localdns/server.conf` and
restart the service.

The address shown is `advertise`, else `self_ip`, else the container's LAN
IPv4; `--server-addr <ip>` overrides it and `--no-server` leaves it out. See
README, "Quick install" and "Install the agent" (for the container itself see
step 9). From the Mac:

```sh
./localdns discover --join-token "$TOKEN"
```

## 8. Backups

Everything is in `/var/lib/localdns`. Back up the whole container with
Proxmox (Datacenter → Backup, or `vzdump <CTID>` on the host), or just the
data dir, in the **container**:

```sh
systemctl stop localdns-server
tar -C /var/lib -czf /root/localdns-data.tar.gz localdns
systemctl start localdns-server
```

Keep the backup private: it contains the TLS private key and the admin
token. Restoring the same data dir (owned by `localdns`, mode `0700`) keeps
the certificate, so agents and their join token keep working. A new data dir
means a new certificate: every agent then needs the new join token, and
machines that joined by approval must join again (`sudo localdns install`
after `sudo localdns uninstall --purge`).

## 9. Optional: an agent on the main node

Services in the container itself (for example a Caddy reverse proxy, see
[HTTPS-CADDY.md](HTTPS-CADDY.md)) can only resolve `.lan` names if an agent
runs there too. Install it next to the server, in the **container**:

```sh
TOKEN=$(localdns server token --data-dir /var/lib/localdns)
localdns install --server 127.0.0.1:7053 --join-token "$TOKEN"
localdns status
getent hosts fedora-laptop.lan
```

Without `--server` it also works (it finds the server on its own LAN
address by broadcast), but on the main node the fixed loopback address is
simpler. No `--ip` is needed either: with the server on loopback the agent
registers the container's LAN address.

The agent does not get a second name. The server sees that it connects from
the container's own address and links it to the main node's own record
(`self_name`, here `main-node.lan`, with `self_ip`): one record, no `-2`
duplicate, no warning. `localdns status` shows both halves:

```text
name:       main-node.lan → 192.168.1.220 (the main node's own record: name and IP from server.conf)
...
own name:   main-node.lan → 192.168.1.220 (the agent on the main node is linked to it)
```

and `localdns nodes ls` marks the record `(main, agent)`. Renaming the main
node (`self_name`) renames that one record and the agent follows.
`localdns uninstall` (also with `--purge`) only unlinks the agent: the main
node keeps its name, and the server's files are never touched.

**Upgrading.** The server and the agent share `/usr/local/bin/localdns`.
The one-line install without arguments upgrades that binary and restarts the
agent; the server picks up the new binary when it is restarted:

```sh
curl -fsSL https://get.tiepduong.dev/localdns | sh -s -- --yes
systemctl restart localdns-server
localdns version
```

The agent's `uninstall` still leaves the binary in place, because it was
there before the agent.

The agent keeps its state in `/var/lib/localdns-agent`, separate from the
server's `/var/lib/localdns` (which stays owned by `localdns`, `0700`). It
runs as root because it changes the container's resolver; in an
unprivileged container that root is mapped to an unprivileged host user, and
binding `127.0.0.153:53` works there.

Which resolver integration it uses is shown on the `os:` line of
`localdns status`:

- `systemd-resolved`: `/etc/resolv.conf` points at the resolved stub
  (`127.0.0.53`; Ubuntu templates). The agent adds a resolved drop-in, so
  glibc programs, `getent` and Go programs such as Caddy (they read
  `/etc/resolv.conf` and ask the stub) all resolve `name.lan` and bare
  names.
- `hosts`: no resolved stub (systemd-resolved not installed, or
  `/etc/resolv.conf` is a plain file naming the router, as Proxmox can write
  it). The agent then keeps a block in `/etc/hosts` in sync, which Caddy,
  `getent` and `ssh` read just as well. `ls -l /etc/resolv.conf` shows which
  case you have.

## Moving from the NAS container

To keep the existing certificate and tokens, stop the NAS container, copy
its `data` folder into `/var/lib/localdns` before step 6, then in the
**container**:

```sh
chown -R localdns:localdns /var/lib/localdns
chmod 700 /var/lib/localdns
```

In `server.conf`, replace the NAS values with `self_ip = "192.168.1.220"` and
`self_name = "main-node"`; the main node's old record (e.g. `nas`) is renamed,
not duplicated.
Agents that remembered the NAS address find the container by discovery
after about 2 minutes; agents with `server = <NAS-IP>` in `agent.conf` need
that line changed.

## Troubleshooting

- `status=226/NAMESPACE` in `systemctl status`: the sandboxing options need
  nesting. Turn on container → Options → Features → Nesting, then restart
  the container.
- `discovery: listen udp4 0.0.0.0:7054: bind: address already in use`:
  another server runs (e.g. started by hand). `ss -lunp | grep 7054` shows it.
- Agents find nothing, but `curl -k https://192.168.1.220:7053/v1/health`
  works from the Mac: check the Proxmox firewall (step 3), and that the Mac
  and the container are on the same subnet (broadcasts do not cross routers).
- One machine finds nothing while `localdns discover --target 192.168.1.220`
  works there: its own firewall drops the answer. A reply to a broadcast
  matches no outgoing connection, so firewalld (Fedora, RHEL) drops it.
  Install that agent with `--server 192.168.1.220`, or allow the replies on
  that machine:

  ```sh
  sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source-port port="7054" protocol="udp" accept'
  sudo firewall-cmd --reload
  ```
- `localdns status` says `admin token: … permission denied`: run it as root
  in the container (or as `localdns`: `runuser -u localdns -- localdns status --data-dir /var/lib/localdns`).
