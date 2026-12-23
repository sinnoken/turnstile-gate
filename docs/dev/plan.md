# Development plan: turnstile-gate

Current behavior of the gate: for blocking see [docs/blocking.md](../blocking.md), for features see the [README](../../README.md), for environment variables see [docs/configuration.md](../configuration.md), for deployment see [docs/deploy-mikrotik.md](../deploy-mikrotik.md). For principles and prohibitions see [development.md](development.md#principles). For the decoy login page (optional) see [decoy.md](decoy.md).

## 1. Scope

| Item | Content | Section |
|---|---|---|
| Post-launch review | Decide from production logs whether to adjust blocking | §3 |
| Conditional items | Done only when the deployment or CI changes | §4 |
| Optional | Automatic cookie renewal, Spamhaus DROP, decoy login page | §5 |

---

## 2. Background and constraints

```
                      ┌────── blocklist pulled every minute (B) ───────┐
                      ▼                                                │
Internet ─443─→ MikroTik RB5009 (raw drop, dst-nat)                    │
                      └→ container turnstile-gate 172.17.0.2:8443 ─────┤ :9090 blocklist JSON
                           (TLS, Turnstile, HMAC cookie, block decision A)
                           └─HTTPS─→ Synology DSM (internal NAS:5001)
```

- Home environment; the container runs on an RB5009 (arm64) with limited memory and storage (`GOMEMLIMIT=48MiB`).
- The DSM domain is a Synology DDNS name; the certificate comes from Let's Encrypt on DSM and is pushed to the router by a DSM scheduled task.
- **The gate is exposed directly to the internet**, without the Cloudflare proxy or Tunnel; only Turnstile uses Cloudflare.

## 3. Post-launch review

After running for two weeks with the default `LOG_LEVEL=info`, collect statistics on the `event`, `blocked` and `table` logs from `/log` (for how to query, see "Finding out who is blocked" in [docs/blocking.md](../blocking.md)), and decide item by item:

| Item | What to look at | Decision and action |
|---|---|---|
| `verify_fail` false positives | Distribution of `signal` and `errors`, and reports from real people | The Cloudflare docs describe `invalid-input-response` as "invalid or has expired": if an expired token from a real person returns this code, reclassify it as a weak signal. If weak signals clearly cause false positives, change them to log only. If other strong-signal codes cause false positives, check the submit flow of the verification page |
| Table size | `entries` in the hourly `table` log | If it stays close to 50,000, shrink the structure: use `uint32` keys for IPv4 and `uint32` seconds for times, about 40-50 bytes per entry |
| Blocklist truncation | `blocklist truncated` warn | If frequent, output only the most recently added entries, or pull in pages |
| Latency of B | `dropped` for blocked IPs in the first minute (requires briefly enabling `debug`) | Shorten the pull interval only if this causes load |
| Repeat offender records cleared | How often the gate restarts | If upgrades are frequent and repeat offender records are often cleared, write the block table periodically to a mounted disk |
| Slow scanners | Sources that are not blocked but keep appearing | Consider low-weight events only after logs prove they cause no false positives |

Acceptance: every item has a conclusion (keep or change); items to change are written as new items in this document.

## 4. Conditional items

| Condition | Action |
|---|---|
| Port 80 is opened or an HTTP→HTTPS redirect is added | Add HSTS (`max-age=31536000`); remove DSM's own HSTS when proxying |
| User input or third-party content is added to the verification page | Full CSP: use a hash or nonce for inline scripts, and list the Turnstile and font sources |
| Switching to an own domain that is not on the public suffix list | Rename the cookie to `__Host-gate` (everyone verifies again once); `stripGateCookie` removes both names |
| The upstream software needs to be hidden | Delete the upstream `Server` header in `ModifyResponse` |
| Slow request bodies hold connections on the verification endpoint | Set a 10-second read deadline in `verify` with `http.ResponseController` |
| CI breaks after `ubuntu-latest` moves to a new version | Pin `runs-on` to `ubuntu-24.04` |
| A new govulncheck version is itself broken | Temporarily go back to `go install golang.org/x/vuln/cmd/govulncheck@<known good version that supports the current Go>` |

## 5. Optional (low priority)

| Item | Action | Acceptance criteria |
|---|---|---|
| Automatic cookie renewal | When a valid cookie has less than half of its lifetime left, add a new `Set-Cookie` to the proxied response (same `SESSION_HOURS`) | Requests with more than half of the lifetime left are not renewed; with less than half left, the response carries a new cookie and the upstream `Set-Cookie` is not affected |
| Spamhaus DROP | A router schedule periodically pulls the DROP list into an address-list with timeouts, dropped in raw prerouting; the gate is not involved | IPs on the list are dropped in raw when coming from WAN; when a pull fails, existing entries expire on their normal timeout |
| Decoy login page | See [decoy.md](decoy.md) | See decoy.md §5 |
