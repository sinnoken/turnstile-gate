# Development plan: decoy login page (optional)

Add one more way of handling requests on top of blocking ([docs/blocking.md](../blocking.md)): **let scanners and credential stuffing tools hit a fake login page, collect the accounts they submit, and waste a few seconds of their time.**

---

## 1. Goals

| Goal | Description |
|---|---|
| Collect intelligence | Which paths they hit, which tools they use (UA, field names), which accounts they try |
| Identify scanners accurately | Anything that hits a path "a person would never hit" is a scanner |
| Waste their time | Delay every POST by 1-3 seconds |

### Non-goals

- **It does not need to look real**: one generic page in the gate's own style, not imitating Synology, WordPress or any other product (credential stuffing tools hit known paths blindly and do not check what the page looks like; being recognized as a honeypot does not matter).
- **It is not a tarpit**: the connection ends after the response.
- **It does not strike back**: no zip bombs or malicious content, and no connections initiated back to the other side.

### Principles

- Follow [Principles](development.md#principles) and [Do not do](development.md#do-not-do).
- About 60 lines, implemented inside the gate (no separate service or firewall rules); keep a single `main.go` and use only the standard library.
- **Better to miss a bot than to block a person**: any path that a person might trigger must not be a decoy.
- Parameters and lists are hard-coded constants.

## 2. Not doing

| Approach | Reason |
|---|---|
| Recording IPs that only do SYN scans | Half-open connections end in the kernel and `Accept()` never sees them; SYN sources can be forged, which would flood the block table and block real people |
| Router `psd` (port scan detection) | Slow scans get around it, many users behind NAT are easily misjudged, and the source can likewise be forged |
| Tarpit (holding connections open) | It consumes the RB5009's own goroutines, sockets and conntrack; modern scanners have short timeouts and are not affected. If really needed, use RouterOS `action=tarpit` |
| Multiple templates imitating real products | Requires maintaining several templates and failure response formats, raises trademark and copyright issues, and yields about the same amount of intelligence |
| Fake fingerprints (fake `Server` header, error pages imitating other products) | Contradicts "it does not need to look real"; Go does not send a `Server` header by default |
| Returning fake file content for `/.env`, `/.git/config` | Returning the same login page for all decoy paths is leaner; reconsider when logs prove these paths are hit often (§6) |

## 3. Design

### 3.1 Request flow and decision order

```
TLS handshake
  │ SNI not in ALLOWED_HOSTS ──→ abort handshake (strict SNI)
  ▼
Request
  │
  ▼
Host check (ALLOWED_HOSTS) ── mismatch ──→ 421 (not counted as an event)
  │
  ▼
Valid cookie? ── yes ──→ proxy to upstream          ← must come before the decoy decision
  │ no
  ▼
Decoy path? Or IP in decoy state?
  ├─ no ───→ normal flow (BYPASS_PREFIXES / verification page / 401)
  └─ yes ──→ decoy slot available?
              ├─ no ───→ Close() (same as blocked)
              └─ yes ──→ GET  → login page
                         POST → log → delay 1-3 s → login page + "帳號或密碼錯誤" (wrong account or password)
                         and mark the IP as decoy (except private IPs)
```

- **A valid cookie is always let through first**: otherwise a logged-in user who hits one of these paths would be misdirected into the decoy.
- Scanners that only sweep IPs blindly are already stopped at the TLS layer by strict SNI; the decoy only handles scanners that **already know the domain** (the domain is public in Certificate Transparency logs).

### 3.2 Decoy paths

Pick only **technologies this deployment does not use**, and match by prefix.

| ✅ Allowed | ❌ Not allowed |
|---|---|
| Paths of PHP, WordPress, phpMyAdmin, `.env`, `.git`, Spring Actuator and various IoT routers | Paths the upstream really serves (DSM: `/webapi/`, `/webman/`, `/scripts/` etc.) |
| | Paths that overlap with `BYPASS_PREFIXES` |
| | Paths that are too generic and that a person might hit, such as `/`, `/login`, `/admin` |

> **Counterexample**: `/webapi/entry.cgi` is a Synology endpoint that credential stuffing tools often hit, but the DSM web interface also calls it constantly after login; when the cookie expires, an already open DSM page hits it with the expired cookie, and a family member's IP would be marked.

**Starting list (about 30-50 entries; complete it from the reference sources during implementation):**

```
/wp-  /xmlrpc.php  /.env  /.git/  /phpmyadmin  /pma/  /vendor/phpunit
/actuator  /cgi-bin/  /boaform/  /HNAP1  /owa/  /solr/  /.aws/  /config.json
```

| Reference source | Use |
|---|---|
| SecLists (`danielmiessler/SecLists`, MIT) `Discovery/Web-Content/`, for example `quickhits.txt`, `CMS/` | Starting list |
| nuclei-templates (ProjectDiscovery) | Currently popular attack targets |
| GreyNoise, public honeypot reports | Scan paths actually observed across the internet |
| **Your own logs** | **Most accurate**; adjust from these after launch (§5) |

The list is hard-coded. To update it: change the code → rebuild the image → `repull`.

### 3.3 Login page

- One `html/template`: account field, password field, button. Reuse the CSS of the verification page (light/dark).
- The title is just "Sign in", **with no product name or trademark**.
- After a POST, return the same page with "帳號或密碼錯誤" (wrong account or password) added. Whatever is submitted fails, with HTTP `200`.

### 3.4 POST handling

| Item | Design |
|---|---|
| Body limit | `http.MaxBytesReader` 4 KB; return `413` when exceeded |
| Format | Accept `application/x-www-form-urlencoded` and JSON; for anything else log only the size |
| Account field | Look for `user`, `username`, `log`, `account`, `email`, `login` in order and use the first one found |
| Password field | Look for `pass`, `password`, `pwd`, `passwd` in order |
| Delay | `time.Sleep(1s + rand(0..2s))`, counted while the slot is held |

### 3.5 Logging

```json
{"level":"INFO","msg":"decoy","ip":"203.0.113.50","method":"POST","path":"/wp-login.php",
 "ua":"python-requests/2.31","fields":["log","pwd","wp-submit"],
 "user":"admin","pass_sha256":"5e88…","pass_len":8,"body_bytes":96}
```

| Field | Description |
|---|---|
| `user` | Logged as is (truncated to 64 characters) |
| `pass_sha256`, `pass_len` | **Store only the hash and length, never the plaintext** (credentials used for stuffing are often real leaked data; the hash still allows counting how many times the same password is tried) |
| `fields` | Form field names, used to identify the tool |
| GET is also logged | Without `user` / `pass_*` |

- Output through the slog JSON handler (escapes automatically); control characters are also filtered out so that malicious characters cannot affect the terminal used to view the logs.
- Logs leave through RouterOS `/log` (`logging=yes`); when central storage is needed, the router forwards them to syslog (`/system/logging/action` `target=remote`), and the gate does not need to know about syslog.

### 3.6 Resource limits

| Resource | Limit | When exceeded |
|---|---|---|
| Decoy requests handled concurrently | 64 (`chan struct{}` as a semaphore) | `Close()` |
| Lifetime of a single request | Delay ≤ 3 seconds + write, plus `http.TimeoutHandler` at 10 seconds | Abort |
| Response size | Page of about 2 KB | — |
| Concurrent connections per IP | Router rate limiting ([deploy-mikrotik.md](../deploy-mikrotik.md#rate-limiting)) | Handled by the firewall |

Estimate: 64 × a few KB + goroutines ≈ 1-2 MB, within `GOMEMLIMIT=48MiB`. The worst case is the same as blocking (`Close()` when the slots are full).

### 3.7 Integration with blocking

| Blocking ([docs/blocking.md](../blocking.md)) | Change |
|---|---|
| Events in ["What gets blocked"](../blocking.md#what-gets-blocked) | Add `decoy_hit`: a decoy path was hit (alongside `bad_cookie` and `verify_fail`) |
| Block table `offender` | Add a `decoy` expiry time (alongside `until`). An IP that enters decoy state sees only the login page afterwards, whatever path it hits |
| Decoy duration | 24 hours, with no repeat offender escalation (the purpose is to collect intelligence, not to punish) |
| Private IP rule in ["Block duration"](../blocking.md#block-duration) | Likewise never marked; a private IP that hits a decoy path just gets `404` and does not enter the decoy |
| Listener-layer blocking (["Two-layer blocking"](../blocking.md#two-layer-blocking) A) | Unchanged. **Blocked** IPs still get `Close()` at the listener layer; only IPs in **decoy** state reach the handler |

## 4. Risks

| Risk | Handling |
|---|---|
| **A real person is misdirected and enters their real DSM password** | The most serious risk. (1) Only the password hash is stored (2) A valid cookie is let through first (3) Decoy paths exclude paths the upstream uses (4) Private IPs do not enter the decoy |
| Credentials used for stuffing are often **real leaked data** | Store only the hash, so a log leak does not become a second leak |
| Attacker-controlled strings enter the logs | JSON escaping + control character filtering; `user` is truncated |
| The decoy is flooded | 64 slots, 4 KB body, 10-second timeout; falls back to `Close()` when full |
| Real people behind CGNAT are marked along with the offender | Only hitting a decoy path causes marking, and people do not hit those; decoy duration is 24 hours |

## 5. Implementation plan

| Order | Item | Acceptance criteria |
|:-:|---|---|
| 1 | Decoy path list and prefix matching | The list contains no DSM paths; `/wp-login.php` and `/.env` match, `/webapi/entry.cgi` and `/` do not |
| 2 | Decision order | Hitting a decoy path with a valid cookie → proxied to upstream; without a cookie → decoy page |
| 3 | Login page and POST handling | Any POST returns "帳號或密碼錯誤" (wrong account or password) with a delay of 1-3 seconds; a 5 KB body returns `413` |
| 4 | Logging | Logs contain `user`, `pass_sha256`, `pass_len` and **no plaintext password**; control characters are filtered out |
| 5 | Slot limit | The 65th concurrent request gets `Close()` |
| 6 | State machine integration | After hitting a decoy, the IP sees the login page on any path; it recovers after 24 hours; a private IP hitting a decoy just gets `404` |
| 7 | `gate_test.go` | Covers 1-6 (`now` can be injected, and the delay can be set to 0 in tests) |
| 8 | Documentation | Add a section on the decoy to `docs/blocking.md`; one line in the README features |

**Adjusting the list after launch:** run with `LOG_LEVEL=debug` for one to two weeks, collect statistics on request paths that have "no cookie and are not part of the normal flow", add the common ones to the list and remove those that never appear. The info level does not log these requests ([docs/blocking.md "Logs"](../blocking.md#logs)).

### Checks for every decoy list update

- [ ] No entry is a path that `UPSTREAM` actually serves
- [ ] No overlap with `BYPASS_PREFIXES`
- [ ] The decision order is still: Host check → valid cookie → decoy → normal flow
- [ ] No overly generic paths such as `/`, `/login`, `/admin`

## 6. Revisit later

- **The decoy slots are often full**: first confirm that router-side blocking ([docs/blocking.md "Two-layer blocking"](../blocking.md#two-layer-blocking) B) is working, instead of raising the slot limit.
- **Reports of real people being sent to the decoy page**: immediately check whether the list includes an upstream path by mistake, and shorten the decoy duration.
- **Logs show many POSTs concentrated on certain endpoints**: those endpoints could return a failure format closer to the original product so that tools try a few more times. First confirm that the intelligence is worth this maintenance cost.
- **`/.env` and `/.git/config` are hit often**: consider returning fake file content.
- **After multiple domains / multiple upstreams (`ROUTES`) are implemented**: the decoy list must exclude paths used by **all** upstreams, not only DSM.
