# Blocking

The gate only blocks IPs that are **certainly not human**: the client must actively do something a person would never do. The principle is **better to miss a bot than to block a person**. Noise from blind scans and wrong domains is left to strict SNI, the `Host` check and the router's rate limits, and does not take up space in the block table.

## What gets blocked

| Event | Trigger | Action | Why a person never triggers it |
|---|---|---|---|
| `bad_cookie` | **All** `__gate` cookies in the request are malformed: no `.`, the expiry is not a number, or the signature is not 64 hex characters | Block immediately, return `403` | Cookies issued by the gate are always well-formed, even after `GATE_KEY` changes |
| `verify_fail` (`signal=strong`) | The token is empty (`empty-token`); siteverify error code `invalid-input-response` or `bad-request`; the token's hostname does not match (`hostname-mismatch`) | Block immediately | The verification page submits the form automatically only after Turnstile passes, so a person's submission from that page always has a token; submissions started by another website are [not counted](#what-does-not-get-blocked); the other cases are forged tokens or tokens generated on another site |
| `verify_fail` (`signal=weak`) | siteverify error code `timeout-or-duplicate` | Within 10 minutes, the 1st is only logged; the 2nd blocks | A token older than 5 minutes or submitted twice (Back button) happens occasionally, but not repeatedly |

When there are several `__gate` cookies with the same name, any valid one lets the request through. If at least one is expired or has a signature mismatch, the request is treated as "verify again". Only when **all are malformed** does it count as `bad_cookie`.

## What does not get blocked

| Case | Action | Reason |
|---|---|---|
| SNI not in `ALLOWED_HOSTS` (HTTPS mode; a missing SNI counts too) | Abort the TLS handshake without sending the certificate; logged only at `debug` | Scanners that sweep by IP come from many sources and already get nothing at the handshake stage; blocking them would only grow the table and make it more likely that people behind CGNAT are blocked along with them |
| `Host` not in `ALLOWED_HOSTS` | Return `421 Misdirected Request`; logged only at `debug` | Mostly HTTP/2 connection reuse (the browser puts different domains with the same IP and certificate on one connection); `421` makes the browser retry on a new connection |
| siteverify error code `missing-input-secret`, `invalid-input-secret` or `internal-error`, or Cloudflare is unreachable | Logged at `error` | A gate misconfiguration or a Cloudflare problem, not the user's fault |
| A verification submitted from another website (`Sec-Fetch-Site` is present and not `same-origin`) | Return `403`; not logged | Any website can make a visitor's browser send this request, so it says nothing about the visitor. Browsers that do not send the header (for example Safari before 16.4) are not covered |
| Cookie signature mismatch (`GATE_KEY` was changed) or expired cookie | Clear the cookie, then redirect to the verification page or return `401` | After a key change everyone verifies once more and is **not blocked** |
| Requests without a cookie (including an empty `__gate=`), favicon, DSM background APIs | Not logged | People generate these too |

Errors on the Turnstile widget side (for example `110200`, domain not authorized) produce no token and submit no form, so they never become events.

## Block duration

| Nth time within 7 days | Duration |
|:-:|---|
| 1 | 1 hour |
| 2 | 24 hours |
| ≥ 3 | 7 days |

- The 7-day window starts from the most recent block: once more than 7 days have passed since the last block, the count resets to zero.
- Further events during a block do not increase the penalty.
- The `verify_fail` that triggers the block is still redirected to the verification page as usual (`?err=1`) and the connection is closed; the block takes effect from the next request or connection.
- **Block unit**: a single address for IPv4; the whole `/64` prefix for IPv6 (for example `2001:db8:1:2::/64`), because one client can change addresses freely within its own `/64`. When any address in a `/64` triggers an event, the whole `/64` is blocked and counted together. Both the gate (A) and the router (B) use this unit. The cost is that other devices in the same `/64` are blocked too; the risk is the same as with IPv4 NAT/CGNAT (several devices at home, public Wi-Fi, the exits of a VPN or iCloud Private Relay).
- **Private, loopback and link-local IPs are never blocked**: for IPv4, for example `192.168.x.x`, `10.x.x.x`, `172.16.x.x` to `172.31.x.x`, `127.0.0.1`, `169.254.x.x`; for IPv6, `fc00::/7` (ULA), `fe80::/10` (link-local), `::1`, and private IPv4 in IPv4-mapped form (`::ffff:192.168.x.x` etc.). Events are still logged, but do not block. Testing from home over the LAN will not lock you out. CGNAT addresses (`100.64.0.0/10`) are not included.
- Thresholds and durations are constants in the code, not environment variables.

## Two-layer blocking

| | Gate (A) | Router (B, optional) |
|---|---|---|
| Role | **Decides**: events, repeat offenders and durations are all determined here | **Enforces**: only drops packets according to the list |
| Method | Connections from blocked IPs are closed right at `Accept()`, with no TLS handshake; the keep-alive connection that triggered the block gets `403` and is closed | Pulls `/blocklist.json` every minute, writes it to the address-list `gate-block` with timeouts, and drops in raw prerouting |
| Takes effect | At the moment of the event | After a delay of up to about 1 minute |
| Gate restart | The block table is cleared (it exists only in memory) | address-list entries stay until their timeout |

If B breaks (script error, gate not responding), A keeps working. All address-list entries have a timeout, so when a new list cannot be pulled they simply expire and never leave a permanent block. The router does not need to give the container any RouterOS credentials. For the router setup, see [deploy-mikrotik.md](deploy-mikrotik.md#blocklist-router-side).

### Block table limits

- The block table is limited to 50,000 entries (about 10 to 12 MB, within `GOMEMLIMIT=48MiB`). SNI and `Host` mismatches are not added to the table, so normal use stays far below the limit.
- When the table is full and an IP has to be added: first evict one entry that is not currently blocked and only holds a repeat-offender or `verify_fail` record (the one blocked longest ago goes first). Only when every entry is currently blocked is the addition dropped, with one `table full` warn line; after that, additions are dropped directly, without scanning or logging again, until the earliest block expires. This ensures the latest attackers still get blocked.
- Expired entries are cleaned up every 10 minutes. One `table` line is logged every hour (total entries, currently blocked entries); adjust the limit if it stays close to full for a long time.

## Blocklist JSON

Enabled only when `BLOCKLIST_LISTEN` is set (example: `172.17.0.2:9090`; for the variable, see [Configuration](configuration.md)). If it is not set, nothing listens.

```
GET /blocklist.json      Cache-Control: no-store; GET only
```

```json
{"generated":"2026-10-31T09:00:00Z","items":[
  {"ip":"203.0.113.50","ttl":3540,"event":"bad_cookie","strike":1},
  {"ip":"198.51.100.7","ttl":86100,"event":"verify_fail","strike":2},
  {"ip":"2001:db8::/64","ttl":3540,"event":"bad_cookie","strike":1}
]}
```

| Field | Description |
|---|---|
| `items` | **Only entries that are currently blocked**; repeat-offender records are not output |
| `ip` | A single address for IPv4; a `/64` prefix for IPv6 (including the `/64`). The router writes it to the `/ip` or `/ipv6` address-list depending on whether it contains `:` |
| `ttl` | Remaining seconds (integer); the router uses it directly as the address-list `timeout` |
| `event`, `strike` | For people to read, written to the address-list comment; the router makes no decisions based on them |

RouterOS `/tool/fetch output=user` reads back at most 64512 bytes (63 KiB); anything beyond that is **truncated without an error** (RouterOS manual, `/tool/fetch` and the Fetch guide). The list is therefore limited to 700 entries (code constant `blocklistMax`, calculated from the longest IPv6 entry so that a full list is still smaller than 64512 bytes). Beyond that, only the `blocklistMax` entries with the longest `ttl` are output, and one `blocklist truncated` warn line is logged (fields `items`, `max`). Non-GET requests get `405` and other paths get `404`; when no IP is blocked, `items` is an empty array `[]`.

## Logs

The level is set with `LOG_LEVEL` (see [Configuration](configuration.md)). Logs are written to stdout as JSON (`log/slog`), and RouterOS writes them to `/log` (`topics~"container"`). Every field is named and user-supplied strings are escaped automatically; cookie values and tokens are not logged.

| `LOG_LEVEL` | What is logged |
|---|---|
| `debug` | Every request (`request`), connections dropped by the listener (`dropped`), handshakes with an SNI mismatch (`sni rejected`), other TLS handshake failures (`http: TLS handshake error ...`), `Host` mismatches (`misdirected`) |
| `info` (default) | Events (`event`), startup (`start`, `blocklist`), shutdown (`shutdown`), certificate loading (`certificate loaded`), one line per hour with the table size (`table`) |
| `warn` | Blocks (`blocked`, with `duration` as `1h0m0s`, `24h0m0s` or `168h0m0s`), table full and nothing can be added (`table full`), blocklist truncated (`blocklist truncated`), both `UPSTREAM_SERVER_NAME` and `UPSTREAM_INSECURE` set (`UPSTREAM_SERVER_NAME is set, ignoring UPSTREAM_INSECURE`), `GATE_KEY` too short (`GATE_KEY is short and may be guessed`) |
| `error` | siteverify connection or configuration errors (`siteverify`), upstream errors (`upstream`; when the client itself disconnected, only logged at `debug`), certificate reload failure (`reload cert failed, keep old`), exit after a startup failure (`config`, `listen`, `load cert`, `blocklist listen`, `blocklist serve`, `serve`; the cause is in the `err` field) |

The `ip` field of `blocked` and `table full` is the block unit (a `/64` prefix for IPv6); the `ip` of `event`, `request`, `dropped`, `misdirected`, `sni rejected` and `siteverify` is the client's actual address.

At the default level, being scanned does not flood `/log`: requests without a cookie and SNI or `Host` mismatches are not logged. Turn on `debug` only briefly while troubleshooting.

```json
{"time":"...","level":"INFO","msg":"event","event":"verify_fail","signal":"weak","ip":"203.0.113.50","host":"nas.example.com","ua":"...","errors":["timeout-or-duplicate"]}
{"time":"...","level":"WARN","msg":"blocked","ip":"203.0.113.50","event":"verify_fail","signal":"strong","strike":2,"duration":"24h0m0s"}
{"time":"...","level":"INFO","msg":"table","entries":184,"blocked":37}
{"time":"...","level":"ERROR","msg":"siteverify","err":"context deadline exceeded"}
```

## Finding out who is blocked

```
# Gate log: events and blocks
/log/print where topics~"container" message~"\"msg\":\"(event|blocked)\""

# Router address-list (the comment is gate: <event> #<strike>); IPv6 /64s are under /ipv6
/ip/firewall/address-list/print where list=gate-block
/ipv6/firewall/address-list/print where list=gate-block

# Read the gate's list directly (only on the router; 9090 is not open to other hosts)
:put ([/tool/fetch url="http://172.17.0.2:9090/blocklist.json" output=user as-value]->"data")
```

On a regular Docker host: `docker logs turnstile-gate 2>&1 | grep -E '"msg":"(event|blocked)"'`.

## Unblocking (false positives)

Both layers need to be handled:

1. **Gate**: restarting the container clears the block table (repeat-offender counts are reset as well).

   ```
   /container/stop [find comment="gate"]
   /container/start [find comment="gate"]
   ```

2. **Router**: remove the address-list entry, otherwise it is still dropped in raw until the next round.

   ```
   /ip/firewall/address-list/remove [find list=gate-block address=203.0.113.50]
   /ipv6/firewall/address-list/remove [find list=gate-block address=2001:db8:1:2::/64]
   # Remove all
   /ip/firewall/address-list/remove [find list=gate-block]
   /ipv6/firewall/address-list/remove [find list=gate-block]
   ```

Order: restart the gate first, then remove the router entries. The other way round, the router pulls them back from the gate within the next minute.

## TRUST_CF_HEADER

With `TRUST_CF_HEADER=1` (for the variable, see [Configuration](configuration.md)), the source of the TCP connection is a Cloudflare node, and blocking it would block everyone. Therefore:

- The listener layer **does not block**; the handler decides based on `CF-Connecting-IP` instead, and blocked IPs get `403`.
- The router also sees Cloudflare nodes as the source. The real IPs in the list never connect to the router directly, so router-side blocking has no effect and does not need to be set up.

Do not enable `TRUST_CF_HEADER` when the gate is exposed directly: an attacker can forge `CF-Connecting-IP` to put someone else's IP in the block table, fill the block table with large numbers of fake IPs, or use a private IP to avoid being blocked.
