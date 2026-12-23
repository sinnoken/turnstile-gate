# Security model and FAQ

## What turnstile-gate stops and what it does not

| Threat | Result | Notes |
|---|:-:|---|
| Bots doing mass scans, credential stuffing or brute force | ✅ | Main purpose |
| Scanners sweeping IP addresses | ✅ | With `ALLOWED_HOSTS` set the TLS handshake is aborted (strict SNI), so they get neither certificate nor domain; not added to the block table |
| Bots forging cookies, or forging or replaying tokens | ✅ | The IP is blocked automatically, longer for repeat offenders; the router can drop it at the edge. See [Blocking](blocking.md) |
| Slow scans that change IP every time | ⚠️ | Not blocked as long as they do none of the above (better to miss a bot than to block a person); left to the verification page and router rate limiting |
| Automated attacks on upstream vulnerabilities | ✅ mostly | The upstream is not exposed, so unverified requests cannot reach it. NAS ransomware such as DeadBolt and eCh0raix relied on mass scans for exposed NAS devices |
| Real browser + AI / paid solving | ⚠️ | Turnstile can be solved for a fee; someone targeting you specifically can get through |
| Upstream vulnerabilities after verification | ❌ | Keep the upstream updated |
| DDoS | ❌ | The gate is directly exposed; the bandwidth can be saturated |
| Phished credentials | ❌ | Use 2FA |
| Infected LAN computer encrypting the NAS over SMB | ❌ | Does not pass through the gate |
| Other entry points (QuickConnect, ports opened by UPnP) | ❌ | They bypass the gate; turn them off |

**In one sentence: Turnstile decides whether it is a human, not whether it is you.** Authentication is up to the upstream's password and 2FA.

## Request flow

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

## Recommended layers

| Layer | What it stops | Priority |
|---|---|---|
| Expose a single port only | Scans of other services | Required |
| turnstile-gate | Automated bots | Required |
| Upstream 2FA, default admin disabled, auto block | Humans / leaked credentials | Required |
| Snapshots (optionally immutable) + off-site backup | Failure of everything above, ransomware | Required |
| Router rate limiting | Flooding the gate | Recommended |
| Automatic blocking + router drop (`gate-block`) | Further attempts from IPs known to be bots | Recommended |
| Container network isolation | A compromised gate | Recommended (especially on a router) |
| Cloudflare proxy / Tunnel | DDoS, hides the IP | Optional |
| Not exposed at all, Tailscale / VPN instead | Almost everything | Best when only you and people you know use it |

## Security details by design

- **Always verified on the server**: the token is checked with `siteverify` and the returned `hostname` is compared, so tokens issued on other sites do not work.
- **Unforgeable cookie**: `<expiry>.<HMAC-SHA256>`, signed with `GATE_KEY` and compared in constant time.
- **Cookie attributes**: `HttpOnly`, `Secure`, `SameSite=Lax`; not forwarded to the upstream.
- **Open redirect protection**: `next` only accepts same-site relative paths. Anything with control characters (TAB, newline etc.) is rejected; the path is first cleaned the way `http.Redirect` does it (`/./\evil.com` → `/\evil.com`) and then checked again, and anything starting with `//` or `/\` becomes `/`.
- **Only answers for its own domain**: with `ALLOWED_HOSTS` set, in HTTPS mode an SNI that is not listed (scanners connecting by IP) aborts the TLS handshake without sending the certificate (strict SNI, like nginx's `ssl_reject_handshake on`); requests with an unlisted `Host` get `421` and see neither the verification page nor the upstream. Neither counts as a blocking event. Limits: the TCP handshake still succeeds, and the domain is public anyway in Certificate Transparency logs.
- **Automatic blocking**: the trade-off is **better to miss a bot than to block a person**. Only things a human would never do count as events, so slow scans or scans that change IP every time are not caught; private IPs are never blocked, so you cannot lock yourself out from the LAN; the block table lives in memory only, is bounded, and is cleared by a restart (a restart undoes a false positive, at the cost of also resetting repeat offender records). Events, durations and limits are in [blocking.md](blocking.md).
- **Router integration without credentials**: the router pulls the gate's `/blocklist.json` (listening on an internal address only), so the container never gets any RouterOS credentials; entries on the router all have a timeout and expire on their own when the list cannot be pulled, so no permanent block is left behind. See [Two-layer blocking](blocking.md#two-layer-blocking).
- **Paths that skip verification**: `BYPASS_PREFIXES` only lets a path through if it has no `..` segment after decoding; encoded escapes such as `/webdav/%2e%2e/webapi/...` have to be verified.
- **Upstream certificate**: with `UPSTREAM_SERVER_NAME` set, the upstream certificate is verified against that domain. If someone on the LAN impersonates the upstream IP the connection fails (502) and credentials are not sent to them. `UPSTREAM_INSECURE=1` does no verification at all; use it only when the upstream has a self-signed certificate and you accept this risk.
- **Source IP**: the TCP connection address by default. `CF-Connecting-IP` is used only with `TRUST_CF_HEADER=1`, so it cannot be forged when the gate is directly exposed (otherwise an attacker could put someone else's IP into the block table, or evade blocking). For the effect on blocking see [TRUST_CF_HEADER](blocking.md#trust_cf_header).
- **Logs**: JSON with automatically escaped fields, so user strings cannot forge another line; cookie values and tokens are not logged. Levels and messages are in [Logs](blocking.md#logs).
- **Minimal image**: based on `scratch` with only the binary and CA certificates, running as non-root (UID 65534).

## FAQ

### Why not put Turnstile directly into the DSM login page?

Turnstile has two halves: the front-end widget produces a token, and **the back end must verify that token**. DSM's login API (`/webapi/entry.cgi`) is fixed by Synology and does not verify tokens; even with a modified front-end page a bot could simply call the API, and a DSM update would overwrite the change.

turnstile-gate verifies **in front of** DSM: requests that have not passed never reach DSM, and DSM needs no changes.

### Do I need Cloudflare Tunnel or the proxy?

No. Turnstile is a separate service and the site does not have to go through Cloudflare. The two solve different problems:

| | Tunnel only | turnstile-gate only |
|---|---|---|
| No open port, hidden IP, DDoS protection | ✅ | ❌ |
| Stops bots that know the URL | ❌ (Tunnel only forwards, it does not filter) | ✅ |

If you already use Tunnel, Cloudflare's WAF Managed Challenge or Access gives a similar result; the value of turnstile-gate is that it works without going through Cloudflare, or that you can fully customize the verification flow. If you put it behind Tunnel, set `TRUST_CF_HEADER=1`.

### Are there cross-site (CORS / third-party cookie) problems?

No. The Turnstile widget is designed to be embedded in any site; the token goes to the same domain; `siteverify` is server to server; the pass cookie is a first-party cookie and is not affected by browsers blocking third-party cookies. `SameSite=Lax` lets links from other sites work normally, while background requests from other sites do not carry the cookie.

### Is the gate a CDN?

No. It runs on your own device and still shows your home IP. It hides the **upstream service**, not your IP; it stops bots but does not absorb traffic.

### What about mobile apps?

Apps such as DS File and Synology Photos cannot handle the verification page. Options:

1. Let specific paths through with `BYPASS_PREFIXES` (those paths then have no protection)
2. **Recommended**: connect the apps through Tailscale / VPN

### `GATE_KEY` leaked, or want everyone to verify again?

Restart with a new `GATE_KEY`; all existing cookies become invalid immediately. Old cookies are treated as "signature mismatch": the gate clears them and asks the user to verify once more. This is **not a blocking event and blocks nobody**.

`GATE_KEY` must be a random value only you know; never reuse a string from an example or document. The steps for MikroTik are in [Rotating GATE_KEY](deploy-mikrotik.md#rotating-gate_key).
