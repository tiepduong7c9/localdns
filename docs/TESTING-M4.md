# M4 real-machine test (macOS)

**Status:** verified on the user's Mac on 2026-12-24: `localdns status` showed
`macos-resolver — applied, healthy` with every check ok, and `localdns resolve
test-vm1`, `dscacheutil -q host -a name test-vm1.lan`, `ping test-vm1.lan` and
the bare `ping test-vm1` all resolved. The scutil dynamic-store search domain
works, so the `networksetup` fallback is not needed.

Follow-up to re-test: **search order with Tailscale** (step 4). The first run
showed a bare name that also exists in Tailscale (`tieps-macbook-air`)
resolving through Tailscale's search domain first. The agent now puts `lan`
first (`search_first = true`, the default).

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
       ok   search order: lan is tried first, …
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
search domain[0] : lan   (first), plus a resolver with "domain : lan" and "port : 5335"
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

## 4. Search order with Tailscale (re-test of finding 1)

If you tested an earlier build, rebuild and re-run the install from step 2.
It keeps the existing config and adds `search_first = true`:

```sh
go build -o localdns ./cmd/localdns
sudo ./localdns install --server 127.0.0.1:7053 --join-token "$TOKEN" --ip "$MYIP"
```

With Tailscale connected, check that `lan` is now the first search domain and
that this Mac's own bare name (the `name:` line of `localdns status`, without
`.lan`; here `tieps-macbook-air`) resolves to its LAN IP, not its 100.x
Tailscale IP:

```sh
localdns status
scutil --dns | grep 'search domain'
printf 'show State:/Network/Service/localdns/DNS\n' | scutil
ping -c 1 tieps-macbook-air
```

Expected: the `search order` check is ok; `search domain[0] : lan` comes before
the `….ts.net` domain; the dynamic-store entry shows `SearchOrder : 1000`; ping
prints `PING tieps-macbook-air.lan (<LAN IP>)`.

If `search order` shows FAIL, please send the output of `scutil --dns | head -40`.
Workaround until then: use the full name (`tieps-macbook-air.lan`), which never
depends on search order. Setting `search_first = false` in
`/etc/localdns/agent.conf` (then `sudo ./localdns install …` again) restores the
earlier behaviour, where `lan` comes last.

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

Expected: `No such file or directory`, `No such key`, `Could not find service …`,
and `cannot resolve test-vm1.lan`.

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
