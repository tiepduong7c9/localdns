# M4 real-machine test (macOS)

**Status:** verified on the user's Mac on 2026-12-24: `localdns status` showed
`macos-resolver — applied, healthy` with every check ok, and `localdns resolve
test-vm1`, `dscacheutil -q host -a name test-vm1.lan`, `ping test-vm1.lan` and
the bare `ping test-vm1` all resolved. The scutil dynamic-store search domain
works, so the `networksetup` fallback is not needed.

Known limitation (step 4): when a VPN such as Tailscale is the *primary*
resolver, its search domain comes before `lan`, so a bare name that also exists
in the VPN (e.g. `tieps-macbook-air`) resolves through the VPN. `name.lan`
always works. This was re-tested with `search_first` (low `SearchOrder`), which
cannot change it; `localdns status` shows it as a warning.

About 10 minutes. It changes system DNS settings on this Mac while the agent
runs; `sudo ./localdns uninstall --purge` (step 6) undoes all of it. A manual
cleanup list is at the end in case that fails.

The code blocks contain only commands (no `# comments`: zsh does not treat
them as comments when pasted). Run everything from the repo root, in two
terminals.

## 1. Build and start a test main node (terminal 1)

```sh
go build -o localdns ./cmd/localdns
mkdir -p .m4test && printf 'register_self = false\n' > .m4test/server.conf
./localdns server -data-dir .m4test -listen 127.0.0.1:7053
```

Leave it running. To use the NAS instead, skip this step; in step 2 use
`--server <NAS-IP>` with the token from `docker exec localdns /localdns server token`,
and drop `--ip`.

## 2. Add a test name and install the agent (terminal 2)

Replace `192.168.1.1` with the IP of a real device on your LAN (the router is
fine) so that `ping` gets replies; the first line of `ping` proves resolution
either way. `--ip` is only needed because the test server runs on this Mac.

```sh
./localdns names add test-vm1 192.168.1.1 --data-dir .m4test
TOKEN=$(./localdns server token --data-dir .m4test)
MYIP=$(ipconfig getifaddr en0 || ipconfig getifaddr en1)
echo "my IP: $MYIP"
sudo ./localdns install --server 127.0.0.1:7053 --join-token "$TOKEN" --ip "$MYIP"
```

Without `sudo`, `install` changes nothing and prints the exact command to re-run.

## 3. Checks

```sh
localdns status
```

Expected (besides `agent: running` and `main node: … connected`):

```text
os:  macos-resolver (mode auto) — applied, healthy
       ok   resolver file: /etc/resolver/lan
       ok   dynamic store: State:/Network/Service/localdns/DNS
       ok   routing: *.lan → 127.0.0.1:5335
       ok   search domain: lan (position 1 of N: lan, …)
       ok   search order: lan is searched first, …
```

With Tailscale (or another VPN that is the primary resolver) connected, the
summary reads `applied, healthy (1 warning)` and the last two lines look like:

```text
       ok   search domain: lan (position 2 of 2: tailad2226.ts.net, lan)
       warn search order: tailad2226.ts.net searched before lan (primary resolver's domains, …) — use name.lan
```

Then:

```sh
localdns resolve test-vm1
cat /etc/resolver/lan
scutil --dns | grep -E 'search domain|domain   : lan|port     : 5335'
dscacheutil -q host -a name test-vm1.lan
dscacheutil -q host -a name test-vm1
ping -c 2 test-vm1.lan
ping -c 2 test-vm1
ssh -o ConnectTimeout=3 root@test-vm1
```

Expected, in order:

```text
test-vm1.lan.  10  IN  A  192.168.1.1
nameserver 127.0.0.1 / port 5335 (after the "managed by localdns" line)
search domain[n] : lan, plus a resolver with "domain : lan" and "port : 5335"
ip_address: 192.168.1.1
ip_address: 192.168.1.1   (bare name, via the search domain)
PING test-vm1.lan (192.168.1.1)
PING test-vm1.lan (192.168.1.1)   (bare name)
ssh resolves test-vm1; it connects only if that device runs ssh
```

Notes:
- `dig` and `nslookup` skip the macOS resolver routing, so `dig test-vm1.lan`
  fails by design. `dig @127.0.0.1 -p 5335 test-vm1.lan` asks the agent directly.
- A name added now (`./localdns names add plex 192.168.1.2 --data-dir .m4test`)
  resolves within a few seconds.

## 4. VPNs and bare names (Tailscale)

Findings on this Mac (2026-12-24): Tailscale is the primary resolver, so
`tailad2226.ts.net` is searched before `lan`. Bare names that exist only on the
LAN (`test-vm1`) resolve through localdns; a bare name that also exists in
Tailscale (this Mac's own name) resolves to the Tailscale address. The full
`.lan` name always resolves through localdns. `search_first` (dynamic-store
`SearchOrder : 1000`) only orders `lan` among non-primary entries and cannot
change this; localdns does not try to become the primary resolver.

To see it, with Tailscale connected (use your own machine name from the `name:`
line of `localdns status`):

```sh
localdns status
scutil --dns | grep 'search domain'
ping -c 1 tieps-macbook-air
ping -c 1 tieps-macbook-air.lan
```

Expected: `applied, healthy (1 warning)` with a `warn search order` line;
`search domain[0] : tailad2226.ts.net` before `lan`; the bare ping resolves to
`tieps-macbook-air.tailad2226.ts.net (100.x)`, the `.lan` ping to the LAN IP.

Workarounds: use `name.lan`; or add `lan` as a search domain in the Tailscale
admin console (DNS settings), so it comes from the primary resolver too; or
avoid identical machine names on the LAN and in the tailnet.

## 5. Optional: crash recovery

Kill the agent the hard way; launchd restarts it within about 10 seconds and
it puts everything back:

```sh
sudo launchctl kill SIGKILL system/localdns.agent
sleep 12
localdns status
```

Expected: `os: … applied, healthy` again.

## 6. Undo everything

```sh
sudo ./localdns uninstall --purge
```

It stops the daemon (the agent removes its DNS changes on the way out), undoes
anything still recorded in `applied.json`, deregisters the node, removes the
plist and `/usr/local/bin/localdns`, and with `--purge` also
`/etc/localdns`, `/Library/Application Support/localdns` and `/var/log/localdns.log`.
Without `--purge` the config and node identity are kept for a re-install.

Verify:

```sh
ls /etc/resolver/lan
printf 'show State:/Network/Service/localdns/DNS\n' | scutil
sudo launchctl print system/localdns.agent 2>&1 | head -1
ping -c 1 test-vm1.lan
```

Expected: `No such file or directory`, `No such key`, then for the missing
service either `Could not find service …` or (as on this Mac) `Bad request.` —
both mean it is gone — and `cannot resolve test-vm1.lan`.

Then stop the test server (Ctrl-C in terminal 1) and remove its data:

```sh
rm -rf .m4test
```

## Manual cleanup (only if uninstall failed)

Each command is safe to run even if the item is already gone. Before removing
`/etc/resolver/lan`, check that its first line is `# managed by localdns`
(`head -1 /etc/resolver/lan`); if it is not, the file is not ours. `rmdir`
removes `/etc/resolver` only if it is empty.

```sh
sudo launchctl bootout system/localdns.agent
sudo rm -f /Library/LaunchDaemons/localdns.agent.plist
printf 'remove State:/Network/Service/localdns/DNS\n' | sudo scutil
head -1 /etc/resolver/lan
sudo rm -f /etc/resolver/lan
sudo rmdir /etc/resolver
sudo rm -f /usr/local/bin/localdns
sudo rm -rf /etc/localdns "/Library/Application Support/localdns" /var/log/localdns.log
sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder
```

In hosts mode only, also check `grep -n localdns /etc/hosts` and delete the
lines from `BEGIN localdns` to `END localdns` with `sudo nano /etc/hosts`.

Logs while testing: `tail -f /var/log/localdns.log`.
