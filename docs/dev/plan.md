# Development plan: turnstile-gate

Current behavior of the gate: for blocking see [docs/blocking.md](../blocking.md), for features see the [README](../../README.md), for environment variables see [docs/configuration.md](../configuration.md), for deployment see [docs/deploy-mikrotik.md](../deploy-mikrotik.md). For the decoy login page (optional) see [decoy.md](decoy.md).

## 1. Scope

| Item | Content | Section |
|---|---|---|
| Deployment settings check | Settings for DSM, certificate schedule, remote access and monitoring | §3 |
| Post-launch review | Decide from production logs whether to adjust blocking | §4 |
| Conditional items | Done only when the deployment or CI changes | §5 |
| Optional | Automatic cookie renewal, Spamhaus DROP, decoy login page | §6 |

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
- The DSM domain is `ninja218j.myds.me` (Synology DDNS); the certificate comes from Let's Encrypt on DSM and is pushed to the router by a DSM scheduled task.
- **The gate is exposed directly to the internet**, without the Cloudflare proxy or Tunnel; only Turnstile uses Cloudflare.

### 2.1 Principles

- **Light, lean, effective**; do not add complexity for theoretical risks; adjust based on real data.
- Turnstile only stops bots and does not authenticate users; authentication is left to the DSM password and 2FA.
- **Better to miss a bot than to block a person**: block only IPs that are "definitely not a person".
- The block table holds only IPs that **actively did something**; noise from blind scans and wrong domains is left to strict SNI, the `Host` check and router rate limiting.
- Thresholds, durations and limits are hard-coded constants, not environment variables.
- Do not use CrowdSec, Anubis, ALTCHA or AbuseIPDB.
- Documents and code comments are written in **English**.

### 2.2 Do not do

- Do not add events that "a person can also trigger" (for example, requests without a cookie).
- Do not give the container RouterOS API credentials (RouterOS cannot grant access to address-list only).
- Do not forward DSM ports 80, 5000 or 5001 directly to the outside; that bypasses the gate.
- Do not enable `TRUST_CF_HEADER` by default when directly exposed; it lets attackers forge the source IP.
- Do not add third-party Go packages; keep to the standard library, a single `main.go` and a single binary (CI tools such as `govulncheck` do not count as dependencies).
- Do not change the cookie format without a transition period: the old format must be classified as `badsig` (cleared, not counted as an event) for at least one `SESSION_HOURS`; otherwise everyone's old cookies are treated as `malformed` and everyone gets blocked.

## 3. Deployment settings check

Check the following against "5. DSM settings" and "Recommended settings" in [docs/deploy-mikrotik.md](../deploy-mikrotik.md), and against [docs/cert-sync-dsm.md](../cert-sync-dsm.md):

| # | Item |
|:-:|---|
| 1 | The DSM certificate is a `*.ninja218j.myds.me` wildcard certificate that also lists the domain itself; it uses DNS-01, and port 80 is not opened to the outside |
| 2 | A DSM scheduled task runs `dsm-push-cert.sh` daily as root and sends email only on abnormal termination |
| 3 | DSM has `172.17.0.2` in its trusted proxies; QuickConnect and UPnP are off; Synology DDNS does not update AAAA (AAAA points to the router, see "IPv6" in [docs/deploy-mikrotik.md](../deploy-mikrotik.md)) |
| 4 | WireGuard on the RB5009 can connect back home; mobile apps (DS File, Photos) use this path |
| 5 | External monitoring (UptimeRobot or similar) checks that `https://<domain>/__gate` is reachable and checks certificate expiry |
| 6 | Split DNS: `/ip/dns/static` has `<domain>` → NAS IP |
| 7 | `/system/ntp/client` is enabled |

Acceptance: all of the above are confirmed; where the result differs from the documents, change the documents or `deploy/`.

## 4. Post-launch review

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

## 5. Conditional items

| Condition | Action |
|---|---|
| Port 80 is opened or an HTTP→HTTPS redirect is added | Add HSTS (`max-age=31536000`); remove DSM's own HSTS when proxying |
| User input or third-party content is added to the verification page | Full CSP: use a hash or nonce for inline scripts, and list the Turnstile and font sources |
| Switching to an own domain that is not on the public suffix list | Rename the cookie to `__Host-gate` (everyone verifies again once); `stripGateCookie` removes both names |
| The upstream software needs to be hidden | Delete the upstream `Server` header in `ModifyResponse` |
| Slow request bodies hold connections on the verification endpoint | Set a 10-second read deadline in `verify` with `http.ResponseController` |
| CI breaks after `ubuntu-latest` moves to a new version | Pin `runs-on` to `ubuntu-24.04` |
| A new govulncheck version is itself broken | Temporarily go back to `go install golang.org/x/vuln/cmd/govulncheck@<known good version that supports the current Go>` |

## 6. Optional (low priority)

| Item | Action | Acceptance criteria |
|---|---|---|
| Automatic cookie renewal | When a valid cookie has less than half of its lifetime left, add a new `Set-Cookie` to the proxied response (same `SESSION_HOURS`) | Requests with more than half of the lifetime left are not renewed; with less than half left, the response carries a new cookie and the upstream `Set-Cookie` is not affected |
| Spamhaus DROP | A router schedule periodically pulls the DROP list into an address-list with timeouts, dropped in raw prerouting; the gate is not involved | IPs on the list are dropped in raw when coming from WAN; when a pull fails, existing entries expire on their normal timeout |
| Decoy login page | See [decoy.md](decoy.md) | See decoy.md §5 |

## 7. Development and verification

```bash
gofmt -l . && go vet ./...
go test -race ./...
CGO_ENABLED=0 GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o gate-arm64 .
```

- `go test` needs no environment variables; time can be injected, and siteverify is mocked with `httptest.Server`.
- `go test -race` needs cgo (gcc); if the local Windows machine does not have it, run `go test ./...` and leave `-race` to CI.
- Git Bash converts arguments and environment variables that start with `/`, such as `/b/` and `next=/x`, to Windows paths; prefix the command with `MSYS_NO_PATHCONV=1`.
- `sed -i` in Git Bash strips CRLF; `main.go`, Dockerfile and README are CRLF, so edit them with an editor or `perl -pi`, and afterwards confirm that the CR count equals the LF count.
- Check the CSS and JavaScript of the verification page in a real browser; curl cannot reveal styling errors.
- Local end-to-end: use `python -m http.server` as a fake upstream, run the gate with `LISTEN=:8095`, and simulate with `curl -H "Host: ..."`; to simulate public IPs, temporarily set `TRUST_CF_HEADER=1` and add `CF-Connecting-IP` (this goes through the handler layer; the listener layer is covered by unit tests).
- Use 7.24+ syntax for RouterOS commands, and check the official manual before writing them.
