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

```
                     ┌──────── Cloudflare (human check only) ────────┐
                     │                                               │
        (2) challenge runs in the browser,             (4) siteverify (server to server)
            returns a token                                          │
                     │                                               │
browser ──(1) HTTPS──→ turnstile-gate ──(5) forwarded only if passed──→ upstream (DSM etc.)
        ←── page ────    │  (3) token submitted                        (not exposed)
                         └─ issues an HMAC-signed cookie; passes until it expires
```

1. The browser connects without a valid cookie → redirected to the verification page `/__gate`
2. The Turnstile widget on the page talks to Cloudflare in the browser and, if the visitor is judged human, returns a one-time token
3. The browser submits the token to `/__gate/verify`
4. The gate verifies the token with Cloudflare using the Secret Key (and checks that the token was issued on this domain)
5. Passed → issues the `__gate` cookie (`HttpOnly`, `Secure`, `SameSite=Lax`, signed with HMAC-SHA256) → forwards to the upstream

Non-browser requests (XHR, API) without a cookie get `401` directly and never receive HTML.

> **It stops bots, not people.** A person gets through with one click, so account security still depends on the password and 2FA of the upstream service. See [Security model](docs/security.md).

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

> Keep `GATE_KEY` fixed; if it changes on every restart, everyone's cookie becomes invalid.

## Configuration

Everything is set through environment variables. This table is the only description of them; other documents and example files contain example values and link here.

| Variable | Required | Default | Description |
|---|:-:|---|---|
| `TURNSTILE_SITEKEY` | ✅ | | Turnstile Site Key |
| `TURNSTILE_SECRET` | ✅ | | Turnstile Secret Key |
| `GATE_KEY` | ✅ | | Key that signs the cookie; `openssl rand -hex 32` is recommended |
| `UPSTREAM` | ✅ | | Upstream address, e.g. `https://192.168.1.10:5001` |
| `UPSTREAM_INSECURE` | | off | `1` = do not verify the upstream certificate (when it is self-signed) |
| `UPSTREAM_SERVER_NAME` | | | Verify the upstream certificate against this domain name (when `UPSTREAM` uses an IP but the certificate is for a domain, e.g. a Let's Encrypt certificate on DSM). `UPSTREAM_INSECURE` is ignored when this is set |
| `ALLOWED_HOSTS` | | no check | Allowed domains, comma-separated, case-insensitive, ignoring the port and a trailing `.`. Any other `Host` gets `421`. In HTTPS mode it also enables strict SNI: if the SNI is not listed (e.g. scanners connecting by IP), the handshake is aborted and no certificate is sent. **Strongly recommended** |
| `LISTEN` | | `:8443` | Listen address |
| `CERT_FILE` / `KEY_FILE` | | `/cert/fullchain.pem` / `/cert/privkey.pem` | PEM certificate and private key. When neither is set, these two files under `/cert` are used if present; if they are not found, the gate listens over HTTP |
| `SESSION_HOURS` | | `12` | Hours the cookie stays valid after verification |
| `BYPASS_PREFIXES` | | | Path prefixes that skip verification, comma-separated, e.g. `/webdav/` (ending with `/` is recommended). Paths containing a `..` segment after decoding (e.g. `/webdav/%2e%2e/...`) are not let through |
| `TRUST_CF_HEADER` | | off | `1` = trust `CF-Connecting-IP`. **Enable only behind the Cloudflare proxy or Tunnel**; when directly exposed this header can be forged |
| `GOMEMLIMIT` | | `48MiB` | Soft memory limit of the Go runtime (default set by the image) |
| `LOG_LEVEL` | | `info` | `debug`, `info`, `warn`, `error` (case-insensitive; any other value makes startup fail). `debug` logs every request, so use it only while troubleshooting |
| `BLOCKLIST_LISTEN` | | disabled | Listen address for the blocklist JSON (`GET /blocklist.json`) that a router pulls, e.g. `172.17.0.2:9090`. **Internal addresses only**; never forward it to the internet |

### Endpoints

| Path | Description |
|---|---|
| `GET /__gate` | Verification page |
| `POST /__gate/verify` | Receives the token, calls siteverify, issues the cookie (body limit 8 KB) |
| `GET /__gate/h.woff2` | Heading font of the verification page |
| Anything else | Valid cookie → forwarded; otherwise browsers are redirected to the verification page and other requests get `401`. A `Host` not in `ALLOWED_HOSTS` gets `421` |
| `GET /blocklist.json` | Blocklist, served only on the separate `BLOCKLIST_LISTEN` address (format in [Blocklist JSON](docs/blocking.md#blocklist-json)) |

Requests sent to the upstream carry `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host`; WebSocket is forwarded normally.

### Blocking

- **Blocked**: only IPs that are certainly not human, i.e. those that send a malformed `__gate` cookie, or an empty, forged or other-site Turnstile token; repeat offenders are blocked longer (see [Block duration](docs/blocking.md#block-duration)).
- **Not blocked**: no cookie, an expired cookie, a rotated `GATE_KEY`, or a mismatched SNI or `Host`; private IPs (connections from your home LAN) are never blocked.
- **When blocked**: connections are closed right away (or get `403`). With `BLOCKLIST_LISTEN` set, the router can drop them at the edge.
- **False positives**: restarting the container clears the block table; on the router also delete the address-list entries. Steps in [Unblocking](docs/blocking.md#unblocking-false-positives); to see who is blocked, see [Finding out who is blocked](docs/blocking.md#finding-out-who-is-blocked).

## Deployment guides

- [MikroTik RouterOS v7 container](docs/deploy-mikrotik.md): network isolation, NAT and rate limiting in one go
- [Sync the Let's Encrypt certificate automatically from Synology DSM](docs/cert-sync-dsm.md)
- Ordinary Docker / NAS Container Manager: [`deploy/docker-compose.yml`](deploy/docker-compose.yml)

All user documentation is listed in [docs/README.md](docs/README.md).

## Building

To build the binary or image yourself:

```bash
# Local
CGO_ENABLED=0 go build -ldflags="-s -w" -o turnstile-gate .

# Multi-arch image
docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7 -t turnstile-gate .

# tar for RouterOS
docker buildx build --platform linux/arm64 -o type=docker,dest=turnstile-gate-arm64.tar .
```

Pushes to `main` (except changes only in `docs/`) make GitHub Actions publish `ghcr.io/sinnoken/turnstile-gate:latest`. Pushing a `v*` tag also publishes a versioned image (e.g. `:1.0.0`, useful for [rolling back](docs/deploy-mikrotik.md#rolling-back)) and creates a [Release](https://github.com/sinnoken/turnstile-gate/releases) with tar files that RouterOS can import directly for `arm64`, `armv7` and `amd64`, plus SHA-256 checksums.

To change the code or send a PR, see the [developer documentation](docs/dev/development.md).

## Limitations

- **Not authentication**: it stops automation, not people; paid solving services get through as well. Keep 2FA on the upstream.
- **No DDoS protection, no hidden IP**: the gate is directly exposed. If you need these, use the Cloudflare proxy or Tunnel (and set `TRUST_CF_HEADER=1`).
- **Non-browser clients** (mobile apps, WebDAV, sync tools) cannot pass the verification page; let them through with `BYPASS_PREFIXES` (which means no protection) or use a VPN.
- **When the cookie expires**, API requests from single-page apps that are already open (such as DSM) get `401`; reload the page.
- The gate itself does no rate limiting; leave that to the router firewall ([example](docs/deploy-mikrotik.md#rate-limiting)).

## FAQ

See [Security model and FAQ](docs/security.md): Why not put Turnstile directly into the DSM login page? Do I still need this with Tunnel? Are there cross-site problems?

## License

[MIT](LICENSE)

The heading font of the verification page is [Chiron GoRound TC](https://github.com/chiron-fonts/chiron-go-round-tc), licensed under SIL OFL 1.1 (see [web/fonts/OFL.txt](web/fonts/OFL.txt)).

This project is not affiliated with Cloudflare, Synology or MikroTik; all trademarks belong to their owners.
