# turnstile-gate

A single-file, zero-dependency Go reverse proxy that puts a **Cloudflare Turnstile** check in front of a self-hosted service.
Requests that have not passed the check never reach the service behind it; once passed, a signed cookie lets the visitor straight through.

It is meant for **web interfaces whose code you cannot change**, such as Synology DSM, QNAP QTS, router admin pages and the login pages of self-hosted services, and it **does not need your traffic to go through the Cloudflare proxy or Tunnel**.

<p align="center">
  <img src="docs/images/gate-light.png" width="48%" alt="Verification page (light)">
  <img src="docs/images/gate-dark.png" width="48%" alt="Verification page (dark)">
</p>

## Features

- **Lightweight**: a single static binary of about 8 MB, a `scratch` image, some ten-odd MB of memory, Go standard library only
- **No Cloudflare in the path**: Turnstile only decides whether the visitor is human; your traffic does not go through Cloudflare
- **Runs on a router**: `amd64`, `arm64` and `arm/v7` images, with a deployment example for MikroTik RouterOS v7 containers
- **Built-in HTTPS**: reads an imported PEM certificate and reloads it when the files change, without a restart
- **Secure defaults**: server-side `siteverify`, HMAC-signed cookie, token domain check, open redirect protection, the gate cookie is never forwarded to the upstream, and the upstream certificate can be verified by domain
- **Automatic blocking**: IPs that forge cookies or forge or replay tokens are blocked, longer for repeat offenders, and a MikroTik router can drop them at the edge; humans do not trigger it (see [Blocking](docs/blocking.md))

## How it works

1. The browser connects without a valid cookie → redirected to the verification page `/__gate`
2. The Turnstile widget on the page talks to Cloudflare in the browser and, if the visitor is judged human, returns a one-time token
3. The browser submits the token to `/__gate/verify`
4. The gate verifies the token with Cloudflare using the Secret Key (and checks that the token was issued on this domain)
5. Passed → issues the `__gate` cookie (`HttpOnly`, `Secure`, `SameSite=Lax`, signed with HMAC-SHA256) → forwards to the upstream

Non-browser requests (XHR, API) without a cookie get `401` directly and never receive HTML.

> **It stops bots, not people.** A person gets through with one click, so account security still depends on the password and 2FA of the upstream service. See [Security model](docs/security.md) for details and a diagram.

## Quick start

### 1. Create a Turnstile key

Cloudflare dashboard → **Turnstile** → **Add widget**. Set Hostname to the domain you will use (it does not have to be hosted on Cloudflare; a DDNS domain works too). Note the **Site Key** and **Secret Key**.

### 2. Run

```bash
docker run -d --name turnstile-gate -p 8443:8443 \
  -v "$PWD/cert:/cert:ro" \
  -e TURNSTILE_SITEKEY=0x4AAAA... \
  -e TURNSTILE_SECRET=0x4AAAA... \
  -e GATE_KEY="$(openssl rand -hex 32)" \
  -e UPSTREAM=https://192.168.1.10:5001 \
  -e UPSTREAM_SERVER_NAME=your-domain \
  -e ALLOWED_HOSTS=your-domain \
  ghcr.io/sinnoken/turnstile-gate:latest
```

`UPSTREAM_SERVER_NAME` lets the gate connect to the upstream by IP while verifying its certificate against the domain (for example when DSM already uses a Let's Encrypt certificate for that domain). If the upstream only has a self-signed certificate, use `UPSTREAM_INSECURE=1` instead (no verification, so impersonation on the LAN goes unnoticed).

### 3. Expose it

Forward WAN port `443` on the router to port `8443` on this host, and **do not expose the port of the upstream service itself**. Opening `https://your-domain/` should show the verification page first.

All settings are in [Configuration](docs/configuration.md).

> Keep `GATE_KEY` fixed; if it changes on every restart, everyone's cookie becomes invalid.

## Documentation

| Topic | Document |
|---|---|
| Environment variables and endpoints | [Configuration](docs/configuration.md) |
| Who gets blocked, for how long, how to unblock | [Blocking](docs/blocking.md) |
| What it stops and what it does not, FAQ | [Security model and FAQ](docs/security.md) |
| Running it on a MikroTik router | [MikroTik RouterOS v7 container](docs/deploy-mikrotik.md) |
| Running it with Docker / NAS Container Manager | [`deploy/docker-compose.yml`](deploy/docker-compose.yml) |
| Automatic certificates from Synology DSM | [Certificate sync](docs/cert-sync-dsm.md) |
| Building it yourself, changing the code | [Developer documentation](docs/dev/development.md) |

Images are published to `ghcr.io/sinnoken/turnstile-gate`; [Releases](https://github.com/sinnoken/turnstile-gate/releases) also contain tar files for RouterOS.

## Limitations

- **Not authentication**: it stops automation, not people; paid solving services get through as well. Keep 2FA on the upstream.
- **No DDoS protection, no hidden IP**: the gate is directly exposed. If you need these, use the Cloudflare proxy or Tunnel (and set `TRUST_CF_HEADER=1`).
- **Non-browser clients** (mobile apps, WebDAV, sync tools) cannot pass the verification page; let them through with `BYPASS_PREFIXES` (which means no protection) or use a VPN.
- **When the cookie expires**, API requests from single-page apps that are already open (such as DSM) get `401`; reload the page.
- The gate itself does no rate limiting; leave that to the router firewall ([example](docs/deploy-mikrotik.md#rate-limiting)).

## License

[MIT](LICENSE)

The heading font of the verification page is [Chiron GoRound TC](https://github.com/chiron-fonts/chiron-go-round-tc), licensed under SIL OFL 1.1 (see [web/fonts/OFL.txt](web/fonts/OFL.txt)).

This project is not affiliated with Cloudflare, Synology or MikroTik; all trademarks belong to their owners.
