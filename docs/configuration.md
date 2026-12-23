# Configuration

Everything is set through environment variables.

## Environment variables

| Variable | Required | Default | Description |
|---|:-:|---|---|
| `TURNSTILE_SITEKEY` | ✅ | | Turnstile Site Key |
| `TURNSTILE_SECRET` | ✅ | | Turnstile Secret Key |
| `GATE_KEY` | ✅ | | Key that signs the cookie; `openssl rand -hex 32` is recommended. A key shorter than 32 characters only logs a warning at startup, but can be guessed offline by anyone who passed verification once |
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

## Endpoints

| Path | Description |
|---|---|
| `GET /__gate` | Verification page |
| `POST /__gate/verify` | Receives the token, calls siteverify, issues the cookie (body limit 8 KB) |
| `GET /__gate/h.woff2` | Heading font of the verification page |
| Anything else | Valid cookie → forwarded; otherwise browsers are redirected to the verification page and other requests get `401`. A `Host` not in `ALLOWED_HOSTS` gets `421` |
| `GET /blocklist.json` | Blocklist, served only on the separate `BLOCKLIST_LISTEN` address (format in [Blocklist JSON](blocking.md#blocklist-json)) |

Requests sent to the upstream carry `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host`; WebSocket is forwarded normally.
