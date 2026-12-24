# localdns

Stable names for the machines on your LAN — like Tailscale MagicDNS, but
local only: no cloud, no relays, no tunnel.

```
ssh root@test-vm1        # bare name
ssh root@test-vm1.lan    # full name
open http://plex.lan     # custom name defined by the admin
```

**Status:** design phase — no code yet. See [docs/DESIGN.md](docs/DESIGN.md).

## How it works (planned)

- A **main node** (e.g. a Synology NAS with a static IP) runs `localdns server`
  and holds the registry of names → IPs.
- Every other machine runs `localdns agent`. The agent registers its hostname
  and LAN IP, keeps the full name map in sync (changes arrive in seconds), caches
  it on disk, and answers `*.lan` lookups from a tiny DNS server on loopback.
- The OS is pointed at that responder (macOS `/etc/resolver` + search domain,
  Linux systemd-resolved), or a managed block is written to `/etc/hosts`.
- Agents find the main node by UDP broadcast if no address is configured.
  A join token is always required.

Written in Go; single static binaries for macOS and Linux (amd64/arm64).
Windows later.
