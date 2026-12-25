# HTTPS for LAN services with Caddy and a wildcard certificate

localdns gives machines stable `.lan` names, but browsers only trust HTTPS
certificates for real domains. This guide puts a Caddy reverse proxy on the
main node that serves `https://<service>.home.example.com` for everything on
the LAN with one Let's Encrypt wildcard certificate, obtained through the
DNS-01 challenge at Cloudflare, so nothing has to be reachable from the
internet. Once the main node also runs a localdns agent, Caddy reaches the
backends by their `.lan` names instead of IP addresses.

```
browser ──https──▶ Caddy on the main node (192.168.1.220, *.home.example.com cert)
                      │  reverse_proxy fedora-laptop.lan:80
                      ▼
                   Caddy on the laptop, port 80 (only the main node may connect)
                      │  reverse_proxy 127.0.0.1:8080
                      ▼
                   the app (podman, published on 127.0.0.1 only)
```

Replace these placeholders with yours:

- `example.com`: your domain, managed by Cloudflare DNS
- `home.example.com`: the subdomain for LAN services (`*.home.example.com`)
- `192.168.1.220`: the main node's LAN address
- `fedora-laptop` / `192.168.1.11`: a machine with a service on it
- `app`: the service's name

The code blocks contain only commands (no `# comments`: zsh does not treat
them as comments when pasted). Commands on the main node run as root there
(for example in a Proxmox container, see [DEPLOY-PROXMOX.md](DEPLOY-PROXMOX.md)).

## 1. Public DNS: a wildcard record pointing at the LAN

In the Cloudflare dashboard → your domain → DNS → Records → Add record:

- Type `A`, Name `*.home`, IPv4 address `192.168.1.220`
- Proxy status: **DNS only** (grey cloud). Cloudflare's proxy cannot reach a
  private address, and the traffic must stay on the LAN.

Every `<anything>.home.example.com` now resolves to the main node, from any
DNS resolver. The address is private, so the services stay reachable only
from inside the LAN; publishing it reveals nothing else.

**DNS rebinding protection.** Some routers and DNS filters (dnsmasq with
`stop-dns-rebind`, e.g. OpenWrt; Fritz!Box; pfSense/OPNsense with Unbound;
some Pi-hole setups) drop public answers that contain private addresses. If
`dig app.home.example.com` returns nothing on the LAN but works with
`dig @1.1.1.1 app.home.example.com`, add `home.example.com` as an exception
(OpenWrt: DHCP and DNS → Filter → Domain whitelist / `rebind_domain`;
Fritz!Box: Home Network → Network → Network Settings → DNS rebind protection;
Unbound: `private-domain: "home.example.com"`).

**`.dev` and other HSTS-preloaded domains.** Browsers only use HTTPS for
`.dev`, `.app` and a few others; `http://` URLs are upgraded or refused. With
this setup that is no problem, but plain-HTTP tests must use `curl`, not a
browser.

## 2. A Cloudflare API token for Caddy

Cloudflare → My Profile → API Tokens → Create Token → Custom token:

- Permissions: `Zone` → `DNS` → `Edit`, and `Zone` → `Zone` → `Read`
- Zone Resources: Include → Specific zone → `example.com`

Copy the token; it is shown once. Caddy uses it only to create and remove the
`_acme-challenge` TXT records during certificate issuance and renewal.

## 3. Caddy with the Cloudflare DNS plugin (main node)

Install Caddy from its official apt repository (Debian/Ubuntu):

```sh
apt-get install -y debian-keyring debian-archive-keyring apt-transport-https curl
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | tee /etc/apt/sources.list.d/caddy-stable.list
chmod o+r /usr/share/keyrings/caddy-stable-archive-keyring.gpg /etc/apt/sources.list.d/caddy-stable.list
apt-get update
apt-get install -y caddy
```

The packaged binary has no DNS providers. Replace it with one that includes
the Cloudflare module, then hold the package so `apt upgrade` does not put the
plain binary back:

```sh
caddy add-package github.com/caddy-dns/cloudflare
apt-mark hold caddy
caddy list-modules | grep cloudflare
```

The last command prints `dns.providers.cloudflare`. To update Caddy later,
run `caddy upgrade` (it keeps added packages) and `systemctl restart caddy`.

## 4. The token as a root-only environment file

Create the file empty with mode 0600, then put the token in it:

```sh
install -m 600 -o root -g root /dev/null /etc/caddy/cloudflare.env
nano /etc/caddy/cloudflare.env
```

Its content is one line, `CF_API_TOKEN=` followed by the token. systemd reads
the file as root before starting Caddy as the `caddy` user, so it can stay
root-only. Hand it to the service with a drop-in:

```sh
mkdir -p /etc/systemd/system/caddy.service.d
printf '[Service]\nEnvironmentFile=/etc/caddy/cloudflare.env\n' > /etc/systemd/system/caddy.service.d/cloudflare.conf
systemctl daemon-reload
```

## 5. The wildcard site (main node)

`/etc/caddy/Caddyfile`:

```
*.home.example.com {
	tls {
		dns cloudflare {env.CF_API_TOKEN}
	}

	@test host test.home.example.com
	handle @test {
		respond "ok"
	}

	@app host app.home.example.com
	handle @app {
		reverse_proxy 192.168.1.11:80 {
			flush_interval -1
		}
	}

	handle {
		abort
	}
}
```

One site block covers every name under `*.home.example.com`, so Caddy asks
for a single wildcard certificate (and certificate transparency logs show
only `*.home.example.com`, not your service names). Each service is a named
matcher (`@name host …`) plus a `handle` block; the final `handle { abort }`
closes the connection for any name you have not configured. `test` answers
`ok` from Caddy itself: use it to check certificates and DNS before any
backend exists. `flush_interval -1` passes responses through without
buffering, which streaming apps (server-sent events, LLM chat UIs) need.

Check the file before (re)loading it. In a shell, the token is not in the
environment, so load the env file first, otherwise `validate` fails on the
empty `{env.CF_API_TOKEN}`:

```sh
set -a; . /etc/caddy/cloudflare.env; set +a
caddy validate --config /etc/caddy/Caddyfile
systemctl reload caddy
journalctl -u caddy -n 30
```

The journal shows `certificate obtained successfully` for
`*.home.example.com` after a few seconds (DNS-01 waits for the TXT record).
From any machine on the LAN:

```sh
curl https://test.home.example.com
```

prints `ok`.

## 6. A backend on another machine (Fedora example)

The app listens on loopback only, and a small Caddy on the same machine
forwards to it, matching on the host name. The main node's Caddy keeps the
original `Host` header when proxying, so the backend Caddy sees
`app.home.example.com`.

Publish the container on loopback only:

```sh
podman run -d --name app -p 127.0.0.1:8080:8080 <image>
```

`/etc/caddy/Caddyfile` on the laptop (plain HTTP: the main node terminates
TLS):

```
http://app.home.example.com {
	reverse_proxy 127.0.0.1:8080 {
		flush_interval -1
	}
}
```

Allow port 80 only from the main node in firewalld:

```sh
sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="192.168.1.220" port port="80" protocol="tcp" accept'
sudo firewall-cmd --reload
sudo systemctl enable --now caddy
```

With SELinux enforcing (Fedora's default), Caddy runs confined and may not
open connections to the app; the symptom is a 502 and an AVC denial in
`sudo ausearch -m avc -ts recent`. Allow web servers to make network
connections:

```sh
sudo setsebool -P httpd_can_network_connect 1
```

`curl -H 'Host: app.home.example.com' http://127.0.0.1/` on the laptop
should reach the app, and `https://app.home.example.com` works from the LAN.

## 7. Use `.lan` names for the backends

With a fixed IP in `reverse_proxy 192.168.1.11:80`, a new DHCP lease on the
laptop breaks the route. Once the main node runs a localdns agent
([DEPLOY-PROXMOX.md](DEPLOY-PROXMOX.md) step 9, or README "On the main node
itself"), and the laptop runs one too, use its name instead:

```
	@app host app.home.example.com
	handle @app {
		reverse_proxy fedora-laptop.lan:80 {
			flush_interval -1
		}
	}
```

Check that the main node resolves it, then reload Caddy:

```sh
getent hosts fedora-laptop.lan
set -a; . /etc/caddy/cloudflare.env; set +a
caddy validate --config /etc/caddy/Caddyfile
systemctl reload caddy
```

Caddy is a Go program: it reads `/etc/resolv.conf`, asks the
systemd-resolved stub (`127.0.0.53`), which forwards `.lan` to the agent; in
hosts mode it reads the agent's block in `/etc/hosts`. It resolves the
upstream name when it opens a connection, and localdns answers with a 10 s
TTL, so after the laptop changes address new connections go to the new one
within seconds, without touching the Caddyfile. The laptop's firewall rule
above names the main node's address, which is static, so it keeps working.
(`scripts/e2e-main-node.sh` tests exactly this: Caddy with `.lan` upstreams
on a main node with an agent.)

## 8. macOS: Chrome says ERR_ADDRESS_UNREACHABLE

Since macOS 15, apps need the **Local Network** permission to connect to
LAN addresses. If `curl https://test.home.example.com` works in Terminal but
Chrome shows `ERR_ADDRESS_UNREACHABLE`, open System Settings → Privacy &
Security → Local Network, turn on Google Chrome (and other browsers you use),
then quit and restart the browser.

## Troubleshooting

- `caddy validate` fails with an empty or missing API token: the env file is
  not loaded in that shell (step 5), or the variable name in the file does not
  match `{env.CF_API_TOKEN}`.
- No certificate, journal shows Cloudflare `403` / `Invalid access token`:
  check the token's permissions and zone (step 2).
- The name does not resolve on the LAN, but `dig @1.1.1.1` works: DNS
  rebinding protection (step 1).
- 502 from the main node: the backend is down, its firewall does not allow the
  main node, or (with a `.lan` upstream) the name does not resolve on the main
  node: `getent hosts fedora-laptop.lan` and `localdns status` there.
- 502 from the laptop's Caddy: SELinux (step 6) or the app is not listening on
  `127.0.0.1:8080` (`ss -ltnp | grep 8080`).
