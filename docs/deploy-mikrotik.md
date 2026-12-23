# Deploy to MikroTik RouterOS v7

Run turnstile-gate in a container on the router to protect a Synology DSM (or any web service) on the LAN.
This guide uses the RB5009 (arm64) as the example. Configuration file: [`deploy/mikrotik-gate.rsc`](../deploy/mikrotik-gate.rsc).

```
Internet ──443──→ MikroTik (raw drop, dst-nat) ──→ container 172.17.0.2 / fd17::2:8443 ──HTTPS──→ NAS:5001
                     │      ▲                        │
                     │      └─ pull blocklist/min ── :9090
                     └ firewall: rate limiting       └ can only reach NAS:5001, internet 443, router DNS
```

## Prerequisites

| Item | Description |
|---|---|
| RouterOS | v7 with the `container` package installed |
| Architecture | `arm64` (RB5009, hAP ax, CCR2004…), `arm/v7`, `x86`. **MIPS models (hEX, RB750Gr3) do not support container** |
| External storage | A USB drive is recommended, for the image, the container root directory and the certificate |
| Certificate | PEM certificate for your domain (`fullchain.pem`, `privkey.pem`). For automatic sync, see [cert-sync-dsm.md](cert-sync-dsm.md) |
| Turnstile | Site Key and Secret Key (add your domain to Hostname) |
| IPv6 firewall | `/ipv6/firewall/filter` must have forward and input rules (the factory default firewall is enough); the configuration file inserts its rules at the top. Without any rules, the import stops right away and changes nothing. Import it the same way even if the WAN has no IPv6, see [IPv6](#ipv6) |

## Steps

### 1. Enable the container feature

```
/system/device-mode/update container=yes
```

When prompted, confirm within the time limit by pressing the physical reset button once (or with a cold reboot).

### 2. Get the image

By default the router pulls `ghcr.io/sinnoken/turnstile-gate:latest` directly from GHCR (multi-arch; RouterOS picks the right one automatically), so there is nothing to download separately.
The GHCR package must be set to **Public** so that the router can download it anonymously.

If the router cannot reach GHCR, use a tar instead: download `turnstile-gate-<arch>.tar` for your architecture from [Releases](https://github.com/sinnoken/turnstile-gate/releases), upload it to the root of the external disk, and change `/container/add remote-image=$image check-certificate=yes` in the rsc to `file="$disk/turnstile-gate-arm64.tar"`. You can also build it yourself:

```bash
docker buildx build --platform linux/arm64 -o type=docker,dest=turnstile-gate-arm64.tar .
```

### 3. Edit and import the configuration

Edit the variables at the top of `mikrotik-gate.rsc`:

```
:local nasIP   "192.168.88.10"
:local domain  "nas.example.com"
:local disk    "usb1"
:local image   "ghcr.io/sinnoken/turnstile-gate:latest"
:local siteKey "0x4AAAA..."
:local secret  "0x4AAAA..."
:local gateKey ""
```

`domain` is the domain users connect to; it is used for `UPSTREAM_SERVER_NAME` and `ALLOWED_HOSTS`. `siteKey`, `secret` and `gateKey` are used for `TURNSTILE_SITEKEY`, `TURNSTILE_SECRET` and `GATE_KEY` respectively. For what each variable does, see [Configuration](configuration.md).

If `gateKey` is left empty, the import generates a random 64-character hex key with `:rndstr` and stores it in the container environment variables (`/container/envs/print where key=GATE_KEY`). To set your own, enter the output of `openssl rand -hex 32`; it is used as is.
When left empty, every re-import generates a new key and everyone has to verify once more. To keep the existing key, put it back in `gateKey` before re-importing.

Upload the file, then import it:

```
/import mikrotik-gate.rsc
```

The configuration file creates:

| Item | Content |
|---|---|
| Container network | `br-ct` bridge (`172.17.0.1/24`, `fd17::1/64`), `veth-gate` (`172.17.0.2`, `fd17::2`) |
| NAT | WAN `443` → `172.17.0.2:8443`; IPv6 WAN `443` → `[fd17::2]:8443`, masquerade for the container's outbound IPv6 |
| forward rules | Rate limiting; the container can only reach `NAS:5001` and internet `443` (IPv6: only internet `443`); of the new IPv6 connections coming in from the WAN, only those forwarded to the gate are accepted |
| input rules | The container can only query the router's DNS (IPv4); everything else is dropped |
| User | `gatecert` (NAS IP only, file transfer permissions only), used by DSM to push the certificate |
| container | envs (including `BLOCKLIST_LISTEN=172.17.0.2:9090`), mount `<disk>/gate/cert` → `/cert`, start on boot |
| Blocklist | script `gate-blocklist`, scheduler `gate-blocklist` that runs every minute, raw rules in `/ip` and `/ipv6` (drop address-list `gate-block` on port 443); forward blocks other hosts from connecting to 9090, input accepts the blocklist replies. See [Blocklist](#blocklist-router-side) |

The comment of every item contains `gate` (scripts have no comment and are identified by the name `gate-blocklist`), so you can find them later with `find comment~"gate"`.

> Do **not** add `br-ct` to the `LAN` interface list, otherwise the default firewall trusts the container as part of the LAN.

### 4. Add the certificate and start

Create `usb1/gate/cert/` and put `fullchain.pem` and `privkey.pem` in it. For long-term use, set up [automatic push from DSM](cert-sync-dsm.md); for a first test you can export manually from DSM:

1. **Control Panel → Security → Certificate** → select the domain certificate → **Action → Export certificate**, then unzip the file.
2. In the unzipped folder, run (WSL or Git Bash):

   ```bash
   { cat ECC-cert.pem; echo; cat ECC-chain.pem; } > fullchain.pem
   cp ECC-privkey.pem privkey.pem
   openssl x509 -in fullchain.pem -noout -subject              # must be your domain
   openssl x509 -in fullchain.pem -noout -pubkey | openssl sha256
   openssl pkey -in privkey.pem -pubout | openssl sha256       # the two hashes must be identical
   ```

   If the zip has no `ECC-*` files (dual certificates not enabled), use `cert.pem`, `chain.pem` and `privkey.pem` instead.

3. Upload `fullchain.pem` and `privkey.pem` to `usb1/gate/cert/` with **Files** in WinBox / WebFig.

> **Common mistakes**
> - **Do not use the `fullchain.pem` in the zip**: with dual certificates it contains only the intermediate and root certificates, not the domain certificate.
> - **Do not leave out the `echo` in the middle**: DSM's cert file does not end with a newline, so a plain `cat` puts `END`/`BEGIN` on the same line and the first certificate cannot be read.
> - **cert, chain and privkey must be from the same set**: `ECC-*` with `ECC-*`, `RSA-*` (= `cert.pem`/`privkey.pem` without a prefix) with `RSA-*`; do not mix them.

Then:

```
/container/print            # wait until status becomes stopped (download and extraction finished)
/container/start [find comment="gate"]
/log/print where topics~"container"
```

`"msg":"certificate loaded"` and `"msg":"start","mode":"https"` mean it worked (logs are JSON, see [blocking.md](blocking.md#logs)).

### 5. DSM settings

- **Control Panel → Security → Trusted Proxies** (the name may differ by DSM version): add `172.17.0.2` so that DSM reads `X-Real-IP`.
  Otherwise DSM sees all connections as coming from the gate, and once Auto Block triggers, **everyone is blocked**.
- **Control Panel → Security → Certificate**: the certificate used by DSM itself (5001) must be a valid certificate for `domain` (for example from Let's Encrypt).
  The gate connects to DSM by `nasIP` but verifies the certificate against `domain` (`UPSTREAM_SERVER_NAME`); a self-signed certificate or one for another domain makes every request return 502.
- Turn off QuickConnect and UPnP on both the router and DSM, and make sure 5000/5001 are not exposed to the internet.

## Rate limiting

The program itself does no rate limiting; the router handles it before packets enter the container:

```
# At most 20 concurrent connections per source IP
chain=forward dst-address=172.17.0.2 dst-port=8443 connection-state=new connection-limit=20,32 action=drop
# At most 30 new connections per minute per source IP (burst 60)
chain=forward dst-address=172.17.0.2 dst-port=8443 connection-state=new dst-limit=30/1m,60,src-address/10m action=accept
chain=forward dst-address=172.17.0.2 dst-port=8443 connection-state=new action=drop
```

IPv6 has the same three rules (`dst-address=fd17::2`). The connection limit is counted per `/64` (`connection-limit=20,64`), matching the gate's block unit; `dst-limit` has no prefix length setting, so the new connection rate is still counted per address.

Browsers reuse connections with keep-alive, so normal use does not reach the limits.

## IPv6

IPv6 works the same way as IPv4: the container only has the internal ULA address `fd17::2`, the router forwards IPv6 443 from the WAN to the gate with dst-nat, and outbound container traffic leaves with the router's address through masquerade (NAT66). The source the gate sees is the client's real IPv6 address, and blocks are per `/64` (see [blocking.md](blocking.md#block-duration)). The gate still connects to DSM over IPv4 (`UPSTREAM`), and DSM itself is not exposed over IPv6.

- **DNS**: point the domain's AAAA to the **IPv6 address of the router's WAN** (the global address in `/ipv6/address/print where interface=<WAN interface>`). If the ISP prefix changes, use a DDNS that can update the router's address.
- **Synology DDNS must not update the AAAA**: if the AAAA points to the NAS, IPv6 clients connect directly to the NAS and bypass the gate. Turn off IPv6 address updates in the DSM DDNS settings, or make sure the AAAA is not the NAS address.
- **Blocking direct access from the internet to the NAS is the job of the router's IPv6 firewall**: the configuration file adds no extra rules for it. The factory default IPv6 firewall (last forward rule `drop everything else not coming from LAN`) already blocks it; if you changed the default firewall, check yourself that of the new connections from the WAN, only those forwarded to the gate are accepted.
- **dst-nat only matches the router's own addresses** (`dst-address-type=local`): IPv6 has no NAT, so 443 to the global address of a LAN host is not intercepted.
- **br-ct sends no RAs** (`advertise=no`): the container only has the fixed `fd17::2`, so the firewall rules can match it.
- **WAN without IPv6**: the rules are created all the same and are simply unused; if the ISP enables IPv6 later, you only need to set the AAAA.

Check (from an external IPv6 network, for example a mobile network):

```
curl -6 -sI https://<your-domain>/__gate                       # returns 200
/ipv6/firewall/nat/print stats where comment~"gate"            # dst-nat packets increase
/log/print where topics~"container" message~"\"msg\":\"event\""   # when an event triggers, ip is the client's IPv6
```

### Add IPv6 to a deployed router

For routers deployed with an older configuration file: first stop the container, add the IPv6 addresses and update the image:

```
/container/stop [find comment="gate"]
/ipv6/address/add address=fd17::1/64 interface=br-ct advertise=no comment="gate"
/interface/veth/set [find name="veth-gate"] address=172.17.0.2/24,fd17::2/64 gateway6=fd17::1
/container/repull [find comment="gate"]
/container/print                      # wait until status is back to stopped
/container/start [find comment="gate"]
```

Then paste the following (paste the whole block at once; the `:local` variables only work inside the `{ }`):

```
{
/ipv6/firewall/nat/add chain=dstnat in-interface-list=WAN dst-address-type=local \
    protocol=tcp dst-port=443 action=dst-nat to-address=fd17::2 to-ports=8443 \
    comment="gate: WAN443->gate"
/ipv6/firewall/nat/add chain=srcnat src-address=fd17::/64 out-interface-list=WAN \
    action=masquerade comment="gate: container masquerade"
:local f6Top [:pick [/ipv6/firewall/filter/find chain=forward dynamic=no] 0]
/ipv6/firewall/filter/add place-before=$f6Top chain=forward action=drop \
    dst-address=fd17::2 protocol=tcp dst-port=8443 connection-state=new \
    connection-limit=20,64 comment="gate: per-/64 max 20 conns"
/ipv6/firewall/filter/add place-before=$f6Top chain=forward action=accept \
    dst-address=fd17::2 protocol=tcp dst-port=8443 connection-state=new \
    dst-limit=30/1m,60,src-address/10m comment="gate: per-IP 30 new conn/min"
/ipv6/firewall/filter/add place-before=$f6Top chain=forward action=drop \
    dst-address=fd17::2 protocol=tcp dst-port=8443 connection-state=new \
    comment="gate: over rate limit"
/ipv6/firewall/filter/add place-before=$f6Top chain=forward action=accept \
    src-address=fd17::2 out-interface-list=WAN protocol=tcp dst-port=443 \
    comment="gate: container -> internet 443 (siteverify)"
/ipv6/firewall/filter/add place-before=$f6Top chain=forward action=drop \
    src-address=fd17::/64 connection-state=new \
    comment="gate: container isolation"
:local i6Top [:pick [/ipv6/firewall/filter/find chain=input dynamic=no] 0]
/ipv6/firewall/filter/add place-before=$i6Top chain=input action=drop \
    src-address=fd17::/64 comment="gate: no router access"
/ipv6/firewall/raw/add chain=prerouting in-interface-list=WAN src-address-list=gate-block \
    protocol=tcp dst-port=443 action=drop comment="gate: blocklist"
}
```

Finally, replace the `gate-blocklist` script so that IPv6 `/64`s are written to `/ipv6/firewall/address-list`:

```
/system/script/remove [find name="gate-blocklist"]
```

Then paste the `/system/script/add name=gate-blocklist source={ ... }` part from [Add the blocklist to a deployed router](#add-the-blocklist-to-a-deployed-router) (the scheduler calls it by name and does not need to be recreated). Run `/system/script/run gate-blocklist` to confirm there is no warning, then test with the "Check" commands above.

## Blocklist (router side)

The gate decides which IPs to block (for events and durations, see [blocking.md](blocking.md)); the router only drops them at the outermost layer according to the list: no conntrack, no NAT, never reaching the container, and the blocks survive container restarts and `repull`.

`mikrotik-gate.rsc` adds:

| Item | Content |
|---|---|
| env | `BLOCKLIST_LISTEN=172.17.0.2:9090` (see [Configuration](configuration.md)), listens only on the container subnet. The WAN only forwards 443, so 9090 is not reachable from the internet |
| script `gate-blocklist` | Pulls the list with `/tool/fetch`, parses the JSON with `:deserialize`, and writes each IP to the address-list `gate-block` (IPv6 `/64`s, whose `ip` contains `:`, go to `/ipv6/firewall/address-list`; others go to `/ip/firewall/address-list`), with `timeout` = remaining seconds and comment = `gate: <event> #<strike>`; if the entry already exists, its timeout is updated |
| scheduler `gate-blocklist` | Runs every 1 minute |
| raw rule `gate: blocklist` | One each in `/ip/firewall/raw` and `/ipv6/firewall/raw`: `chain=prerouting in-interface-list=WAN src-address-list=gate-block protocol=tcp dst-port=443 action=drop`. Only 443, so that a blocked address can still use the VPN and replies to connections from the LAN still come in |
| forward rule `gate: blocklist router only` | Blocks other LAN hosts from connecting to `172.17.0.2:9090` (the router's own pull uses output and is not affected). Can be removed if not needed |
| input rule `gate: blocklist replies` | Accepts packets the container sends back to the router (`gate: no router access` drops all input from the container subnet) |

- Pull or parse failure: that round only logs one `gate-blocklist: ...` warning line, existing entries expire by their timeout, and it retries the next minute. While the container is stopped there is one line per minute; for longer maintenance, you can first run `/system/scheduler/disable gate-blocklist`.
- Router reboot: address-list entries with a timeout are dynamic and disappear; the gate's block table is still there and the next round restores them.
- List size: the gate already limits the number of entries so that `/tool/fetch` can read all of it, and nothing needs adjusting on the router; for the limit and the reason, see [Blocklist JSON](blocking.md#blocklist-json).
- The raw rule is added at the end of prerouting; if you already have raw rules with `action=accept` that match first, move `gate: blocklist` to the top (check `/ip` and `/ipv6` separately).
- The scheduler cannot be used when device-mode is `home` (RouterOS manual, Scheduler guide); check with `/system/device-mode/print`.

For lookups and unblocking, see [blocking.md](blocking.md#finding-out-who-is-blocked).

### Add the blocklist to a deployed router

For routers deployed with an older configuration file, first add the env and update the image:

```
/container/stop [find comment="gate"]
/container/envs/add list=gate key=BLOCKLIST_LISTEN value="172.17.0.2:9090"
/container/repull [find comment="gate"]
/container/print                      # wait until status is back to stopped
/container/start [find comment="gate"]
```

Then paste the following (directly into the terminal, or save it as a `.rsc` and `/import` it):

```
/ip/firewall/filter/add place-before=[find comment="gate: no router access"] chain=input     action=accept src-address=172.17.0.2 protocol=tcp src-port=9090     connection-state=established,related comment="gate: blocklist replies"
/ip/firewall/filter/add place-before=[find comment="gate: container isolation"] chain=forward     action=drop dst-address=172.17.0.2 protocol=tcp dst-port=9090     comment="gate: blocklist router only"
/system/script/add name=gate-blocklist source={
    :onerror e in={
        :local r [/tool/fetch url="http://172.17.0.2:9090/blocklist.json" output=user as-value]
        :local j [:deserialize from=json value=($r->"data")]
        :foreach it in=($j->"items") do={
            :local ip ($it->"ip")
            :local t [:totime (($it->"ttl") . "s")]
            :local c ("gate: " . ($it->"event") . " #" . ($it->"strike"))
            :if ([:tostr $ip] ~ ":") do={
                :local id [/ipv6/firewall/address-list/find list=gate-block address=$ip]
                :if ([:len $id] = 0) do={
                    /ipv6/firewall/address-list/add list=gate-block address=$ip timeout=$t comment=$c
                } else={
                    /ipv6/firewall/address-list/set $id timeout=$t comment=$c
                }
            } else={
                :local id [/ip/firewall/address-list/find list=gate-block address=$ip]
                :if ([:len $id] = 0) do={
                    /ip/firewall/address-list/add list=gate-block address=$ip timeout=$t comment=$c
                } else={
                    /ip/firewall/address-list/set $id timeout=$t comment=$c
                }
            }
        }
    } do={ :log warning "gate-blocklist: $e" }
}
/system/scheduler/add name=gate-blocklist interval=1m on-event=gate-blocklist comment="gate"
/ip/firewall/raw/add chain=prerouting in-interface-list=WAN src-address-list=gate-block \
    protocol=tcp dst-port=443 action=drop comment="gate: blocklist"
```

For the IPv6 raw rule and the other IPv6 settings, see [Add IPv6 to a deployed router](#add-ipv6-to-a-deployed-router).

Check:

```
/system/script/run gate-blocklist
/log/print where message~"gate-blocklist"             # no warning means it works
/ip/firewall/address-list/print where list=gate-block  # has entries only when someone is blocked
/ipv6/firewall/address-list/print where list=gate-block
/ip/firewall/raw/print stats where comment~"gate"      # the packets counter increases
/ipv6/firewall/raw/print stats where comment~"gate"
```

## Connecting from home

The NAT rules (IPv4 and IPv6) only match `in-interface-list=WAN`, so connections to the domain from home are not forwarded. At home, use the NAS LAN IP directly, or add hairpin NAT yourself.

## Updating the image

`remote-image` is pulled only once, when the container is created, and is not updated automatically afterwards. When `main` has a new `:latest`:

```
/container/stop [find comment="gate"]
/container/repull [find comment="gate"]
/container/print                      # wait until status is back to stopped (download and extraction finished)
/container/start [find comment="gate"]
```

The envs, mounts, network and start on boot are all kept; only the image is replaced. If the new version needs new envs, adjust `/container/envs` after `stop` and before `start` (for the blocklist, see the [earlier section](#add-the-blocklist-to-a-deployed-router)). For example, routers deployed with an older configuration file need:

```
/container/envs/remove [find list="gate" key="UPSTREAM_INSECURE"]
/container/envs/add list=gate key=UPSTREAM_SERVER_NAME value="your-domain"
/container/envs/add list=gate key=ALLOWED_HOSTS        value="your-domain"
```

Routers deployed with an older configuration file should also stop the container on a missing certificate instead of serving plain HTTP, and limit the blocklist rule to 443 (older rules drop every packet from a blocked address, including VPN connections):

```
/container/envs/add list=gate key=CERT_FILE value="/cert/fullchain.pem"
/container/envs/add list=gate key=KEY_FILE  value="/cert/privkey.pem"
/ip/firewall/raw/set   [find comment="gate: blocklist"] protocol=tcp dst-port=443
/ipv6/firewall/raw/set [find comment="gate: blocklist"] protocol=tcp dst-port=443
```

If `SESSION_HOURS` and `GOMEMLIMIT` are the same as the defaults in [Configuration](configuration.md), you can remove them and leave them unset.

After the update, check that `/log/print where topics~"container"` has `"msg":"start"`, then open the verification page once from the internet and log in to DSM.

### Rolling back

The image of every [Release](https://github.com/sinnoken/turnstile-gate/releases) has a version tag (for example `:1.0.0`). If a new version has problems, pull the previous version again by specifying it:

```
/container/stop [find comment="gate"]
/container/repull [find comment="gate"] remote-image="ghcr.io/sinnoken/turnstile-gate:1.0.0"
/container/print                      # wait until status is back to stopped
/container/start [find comment="gate"]
```

After a fixed version is released, switch back the same way by specifying `:latest`.

## Rotating GATE_KEY

If `GATE_KEY` leaked or you want everyone to verify again (for the effects, see the [security model FAQ](security.md#gate_key-leaked-or-want-everyone-to-verify-again)), switch to a new random key:

```
/container/stop [find comment="gate"]
/container/envs/set [find list="gate" key="GATE_KEY"] value=[:rndstr length=64 from="0123456789abcdef"]
/container/start [find comment="gate"]
```

## Troubleshooting

| Symptom | Possible cause |
|---|---|
| Parameter error during import | This configuration file uses RouterOS 7.24+ syntax (`list=`, `envlists=`, `mountlists=`, `memory-high=`); older versions use different parameter names (`name=`, `envlist=`, `mounts=`, `ram-high=`). Adjust according to the error message |
| Image pull fails (status stays at error or is stuck at downloading) | The GHCR package is not Public; the router itself has a DNS or outbound connection problem; not enough space on the external disk |
| The container stops right after starting and the log has `load cert` | The certificate files do not exist or the path is wrong |
| The log has `private key does not match public key` | The first certificate in `fullchain.pem` is not the domain certificate, or cert and key are not from the same set. Check with `openssl x509 -in fullchain.pem -noout -subject` and merge again as in [step 4](#4-add-the-certificate-and-start) |
| The log has `permission denied` | The image runs as UID 65534 and the mounted files lack permissions. You can remove `USER 65534` from the Dockerfile and rebuild |
| The verification page appears but always fails, and the log has `"msg":"siteverify"` (`ERROR`) | The container cannot reach the internet: check that masquerade covers `172.17.0.0/24` and that DNS works (`allow-remote-requests=yes` in `/ip/dns`) |
| The Turnstile widget shows an error | This domain has not been added in the Turnstile dashboard |
| TLS handshake fails when connecting by IP or with another domain (the browser shows a connection reset, `openssl s_client` gets no certificate) | Normal: strict SNI only accepts `ALLOWED_HOSTS`. Connect with the domain, or check `domain` for typos |
| Connections get `421 misdirected request` | `Host` is not in `ALLOWED_HOSTS` (for example, the SNI is correct but `Host` is something else). Check `domain` for typos; browsers automatically retry on a new connection when they get a 421 |
| You are blocked yourself (the connection is closed right away, or returns `403 forbidden`) | See [blocking.md](blocking.md#unblocking-false-positives): restart the container and remove the `gate-block` entries |
| The log has a `gate-blocklist: ...` warning | The container is not running, `BLOCKLIST_LISTEN` is not set, or the `gate: blocklist replies` input rule is missing (the pull times out). Test manually with `/tool/fetch url="http://172.17.0.2:9090/blocklist.json" output=user` |
| IPv6 does not connect (`curl -6` times out) but IPv4 works | The AAAA does not point to the IPv6 address of the router's WAN (or is still the NAS address, see [IPv6](#ipv6)); the ISP prefix changed but the AAAA was not updated; if `gate: WAN443->gate` in `/ipv6/firewall/nat/print stats` has no counts, check that the WAN interface is in the `WAN` interface list |
| Only IPv6 clients fail after passing verification, and the log has `"msg":"siteverify"` | The container's outbound IPv6 does not work: `gate: container masquerade` (NAT66) is missing, or the veth has no `gateway6=fd17::1`. Check the address and gateway6 with `/interface/veth/print` |
| The import shows "The IPv6 firewall has no forward/input rules" | The router has no IPv6 firewall rules. Create them first (at least forward and input rules; see the IPv6 part of Building Advanced Firewall in the RouterOS manual), then import |
| Connecting with the domain at home fails or is slow (the device has IPv6) | Split DNS only has an A record: the device gets the public AAAA, first tries IPv6 to the router's WAN address, fails, and only then falls back to IPv4. At home, connect with the NAS LAN IP instead, or make the AAAA resolve to the NAS on the LAN |
| 502 Bad Gateway | The `UPSTREAM` address is wrong, or the forward rules do not accept traffic from the container to NAS:5001 |
| 502 Bad Gateway and the log has `x509` or `failed to verify certificate` | DSM 5001 is not using a valid certificate for `domain` (self-signed, another domain or expired), or `domain` has a typo; a wrong router clock also makes certificate verification fail, so check with `/system/clock/print` and enable `/system/ntp/client` |

## Recommended settings

| Item | Description |
|---|---|
| WireGuard fallback | Enable WireGuard on the router (`/interface/wireguard`). It lets you connect home for repairs when the gate fails or you are blocked yourself; mobile apps that cannot pass the verification page, such as DS File and Synology Photos, use it too |
| External monitoring | Use a service such as UptimeRobot to check that `https://<your-domain>/__gate` is reachable and when the certificate expires. The verification page needs no cookie, and `200` means it works; this catches failed certificate pushes early |
| Split DNS | `/ip/dns/static/add name=<your-domain> address=<NAS IP>`: connecting with the domain at home goes directly to the NAS, with no hairpin NAT needed. **This affects the whole LAN**: every device that uses the router's DNS resolves to the NAS LAN IP and connects directly to DSM, bypassing the gate (LAN traffic does not go through the gate anyway) |
| NTP | Make sure `/system/ntp/client` is enabled. The RB5009 has no clock battery, and a wrong time breaks cookie and certificate verification |

## Removal

```
/container/stop [find comment="gate"]
/container/remove [find comment="gate"]
/container/envs/remove [find list="gate"]
/container/mounts/remove [find list="gate-cert"]
/ip/firewall/filter/remove [find comment~"gate"]
/ip/firewall/nat/remove [find comment~"gate"]
/ip/firewall/raw/remove [find comment~"gate"]
/ip/firewall/address-list/remove [find list="gate-block"]
/ipv6/firewall/filter/remove [find comment~"gate"]
/ipv6/firewall/nat/remove [find comment~"gate"]
/ipv6/firewall/raw/remove [find comment~"gate"]
/ipv6/firewall/address-list/remove [find list="gate-block"]
/system/scheduler/remove [find name="gate-blocklist"]
/system/script/remove [find name="gate-blocklist"]
/user/remove [find name="gatecert"]
/user/group/remove [find name="cert-push"]
/interface/bridge/port/remove [find interface="veth-gate"]
/interface/veth/remove [find name="veth-gate"]
/ip/address/remove [find interface="br-ct"]
/ipv6/address/remove [find interface="br-ct" comment="gate"]
/interface/bridge/remove [find name="br-ct"]
```
