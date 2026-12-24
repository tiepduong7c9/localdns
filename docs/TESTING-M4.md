# M4 real-machine test (macOS)

About 10 minutes. It changes system DNS settings on this Mac while the agent
runs; `sudo ./localdns uninstall --purge` (step 5) undoes all of it. A manual
cleanup list is at the end in case that fails.

Run everything from the repo root. You need two terminals.

## 1. Build and start a test main node (terminal 1)

```sh
go build -o localdns ./cmd/localdns
mkdir -p .m4test && printf 'register_self = false\n' > .m4test/server.conf
./localdns server -data-dir .m4test -listen 127.0.0.1:7053
```

Leave it running. (To use the NAS instead, skip this step and in step 2 use
`--server <NAS-IP>` with the token from `docker exec localdns /localdns server token`,
and drop `--ip`.)

## 2. Add a test name and install the agent (terminal 2)

Pick the IP of a real device on your LAN for `test-vm1` (your router is fine)
so that `ping` gets replies. Resolution is proven by the first line of `ping`
either way.

```sh
./localdns names add test-vm1 192.168.1.1 --data-dir .m4test      # ← use a real LAN IP
TOKEN=$(./localdns server token --data-dir .m4test)
MYIP=$(ipconfig getifaddr en0 || ipconfig getifaddr en1)
echo "my IP: $MYIP"
sudo ./localdns install --server 127.0.0.1:7053 --join-token "$TOKEN" --ip "$MYIP"
```

(`--ip` is only needed because the test server runs on this Mac.)
Without `sudo`, `install` changes nothing and prints the exact command to re-run.

## 3. Checks

```sh
localdns status
```
Expect `agent: running`, `main node: … connected`, and

```
os:  macos-resolver (mode auto) — applied, healthy
       ok   resolver file: /etc/resolver/lan
       ok   dynamic store: State:/Network/Service/localdns/DNS
       ok   routing: *.lan → 127.0.0.1:5335
       ok   search domain: lan
```

```sh
localdns resolve test-vm1                      # test-vm1.lan. 10 IN A 192.168.1.1
cat /etc/resolver/lan                          # nameserver 127.0.0.1 / port 5335
scutil --dns | grep -E 'search domain|domain   : lan|port     : 5335'
dscacheutil -q host -a name test-vm1.lan       # ip_address: 192.168.1.1
dscacheutil -q host -a name test-vm1           # bare name, via the search domain
ping -c 2 test-vm1.lan                         # PING test-vm1.lan (192.168.1.1)
ping -c 2 test-vm1                             # PING test-vm1.lan (192.168.1.1)  ← bare name
ssh -o ConnectTimeout=3 root@test-vm1          # resolves; connects if the device runs ssh
ping -c 1 "$(hostname -s | tr 'A-Z' 'a-z').lan"  # this Mac's own name
```

Notes:
- `dig` and `nslookup` bypass the macOS resolver routing, so `dig test-vm1.lan`
  fails by design. `dig @127.0.0.1 -p 5335 test-vm1.lan` asks the agent directly.
- A name added now (`./localdns names add plex 192.168.1.2 --data-dir .m4test`)
  resolves within a few seconds.

**If `search domain` shows FAIL** (bare `ping test-vm1` fails but
`ping test-vm1.lan` works): macOS did not merge the dynamic-store search domain
into the global search list. Please send me the output of

```sh
scutil --dns | head -40
printf 'show State:/Network/Service/localdns/DNS\n' | scutil
```

The documented fallback is `networksetup -setsearchdomains <service> …`
(persistent, per network service, must merge with DHCP domains); it is not
implemented until we know the scutil route fails.

## 4. Optional: crash recovery

```sh
sudo launchctl kill SIGKILL system/localdns.agent   # simulate a crash
sleep 12; localdns status                            # launchd restarted it; os: applied, healthy
```

## 5. Undo everything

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
ls /etc/resolver/lan                                         # No such file
printf 'show State:/Network/Service/localdns/DNS\n' | scutil # No such key
sudo launchctl print system/localdns.agent 2>&1 | head -1    # Could not find service
ping -c 1 test-vm1.lan                                       # cannot resolve
```

Then stop the test server (Ctrl-C in terminal 1) and `rm -rf .m4test`.

## Manual cleanup (only if uninstall failed)

Each line is safe to run even if the item is already gone.

```sh
sudo launchctl bootout system/localdns.agent
sudo rm -f /Library/LaunchDaemons/localdns.agent.plist
printf 'remove State:/Network/Service/localdns/DNS\n' | sudo scutil
head -1 /etc/resolver/lan          # only if it says "# managed by localdns":
sudo rm -f /etc/resolver/lan
sudo rmdir /etc/resolver 2>/dev/null   # only removes it if empty
grep -n localdns /etc/hosts        # hosts mode only: delete the BEGIN…END localdns block with `sudo nano /etc/hosts`
sudo rm -f /usr/local/bin/localdns
sudo rm -rf /etc/localdns "/Library/Application Support/localdns" /var/log/localdns.log
sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder
```

Logs while testing: `tail -f /var/log/localdns.log`.
