# Real-LAN test: join by approval (before the release)

Join by approval (DESIGN.md §18) is not released yet, so
`curl -fsSL https://get.tiepduong.dev/localdns | sh` still runs the v0.3.0
script (no approval question), even with `LOCALDNS_VERSION` set: that
variable picks the binary only. To test a pre-release through install.sh,
run that release's own script:

```sh
curl -fsSL https://github.com/tiepduong7c9/localdns/releases/download/v0.4.0-rc.1/install.sh | sh
```

This test uses binaries built from the branch instead: the
main node in the Proxmox LXC (192.168.1.220) gets the new server, and a test
machine (here the Fedora VM `fedora-vm`, Linux amd64) joins without a token.
Nothing on this Mac changes.

## 1. Build on the Mac (repo root, on the branch)

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "-X main.version=v0.4.0-test" -o dist/localdns-linux-amd64 ./cmd/localdns
scp dist/localdns-linux-amd64 root@192.168.1.220:/root/localdns.new
scp dist/localdns-linux-amd64 <user>@<fedora-vm-ip>:/tmp/localdns
```

(If the container has no SSH, copy through the Proxmox host as in
DEPLOY-PROXMOX step 4.)

## 2. Update the main node (in the container)

The server and the agent there share `/usr/local/bin/localdns`:

```sh
install -m 755 /root/localdns.new /usr/local/bin/localdns
systemctl restart localdns-server
localdns version
localdns status
```

`status` now has a line `join by approval: on, none waiting`.

## 3. Join the test machine without a token

On the Fedora VM, in a terminal, if it already runs an agent, remove it
first (it then leaves the main node):

```sh
sudo localdns uninstall --purge
```

Then:

```sh
chmod 755 /tmp/localdns
sudo /tmp/localdns install --server 192.168.1.220 --name fedora-vm
```

Expected:

```text
Waiting for approval on the main node. Code: ddd-ddd

  Approve it on the main node with: localdns approve dddddd — then answer y here.
```

Leave it waiting.

## 4. Approve it on the main node (in the container)

```sh
localdns pending
```

Check that the code, the name `fedora-vm`, the hostname and the address
(the VM's LAN IP in both IP and FROM) are what the VM shows. Then, with the
code from the VM:

```sh
localdns approve 123456
```

Expected on the main node: `Approved 123-456: fedora-vm.lan → <VM IP>` and
the certificate fingerprint.

## 5. Confirm on the VM

The VM now asks:

```text
Approved by the main node. Did you approve code 123-456 on your main node? [y/N]
```

Type `y` and Enter. Expected: `Approved as fedora-vm.lan. Installing…`,
the same fingerprint as on the main node, then the normal install output.

## 6. Checks on the VM

```sh
localdns status
sudo grep join_token /etc/localdns/agent.conf
sudo grep pinned_fp /var/lib/localdns-agent/agent.json
getent hosts hub.lan
```

Expected: `status` says `joined: by approval` and `connected`;
`join_token` is empty; `pinned_fp` is the main node's fingerprint;
`hub.lan` resolves.

Restart the agent; it must reconnect with the pinned certificate alone:

```sh
sudo systemctl restart localdns-agent
sleep 3
localdns status
```

## 7. Answer n: nothing is installed

On the VM:

```sh
sudo localdns uninstall --purge
sudo /tmp/localdns install --server 192.168.1.220 --name fedora-vm
```

Approve the code in the container as in step 4, then answer `n` on the VM.

Expected on the VM: `Not confirmed: nothing was pinned, saved or
installed.`, a warning naming the address and certificate fingerprint it
talked to, and `localdns status` finds no agent. In the container:

```sh
localdns nodes ls
```

`fedora-vm` is not listed (the VM removed the record again).

## 8. Deny, cancel, discovery

On the VM, ask again, this time by broadcast (leave out `--server`; on
Fedora, firewalld may drop the answer: then this step fails with a hint,
which is fine, and you can do the deny part with `--server 192.168.1.220`):

```sh
sudo /tmp/localdns install --name fedora-vm
```

In the container, refuse it:

```sh
localdns pending
localdns deny 123456
```

Expected on the VM: an error saying the admin denied the request, and
nothing installed (`localdns status` finds no agent).

Start it once more and press Ctrl-C while it waits:

```sh
sudo /tmp/localdns install --server 192.168.1.220 --name fedora-vm
```

Expected: `cancelled: the join request was withdrawn; nothing was
installed`, and `localdns pending` in the container lists nothing.

## 9. The main node's record of it (in the container)

```sh
localdns status
journalctl -u localdns-server --since "30 min ago" | grep 'join request'
```

Expected: `recent joins` with the approvals and the denial, and log lines
for every request, reveal (with its code), approval, denial and withdrawal.

## 10. Back to normal

Install the VM's agent again as you prefer (steps 3 to 5, or the join
token), and later upgrade both machines from the release once it is out.
